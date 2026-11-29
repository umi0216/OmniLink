package app

import (
	"context"
	"net/http"
	"sync"
	"time"

	"stunturn/internal/security"
)

// Online sessions and policy/peer workers are siblings. Reconnecting a
// coordinator must not cancel an independently working business connection.
func (m *ClientManager) maintainUnified(ctx context.Context, state clientIdentity, generation uint64) error {
	client, err := security.PinnedClient(state.GatewayURL, state.Pin)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	headers := http.Header{"Authorization": {"Bearer " + state.Token}, "X-Node-ID": {state.NodeID}}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); m.maintainPeers(ctx, state, client, headers) }()
	defer wg.Wait()
	defer cancel()
	type session struct {
		pin  string
		stop context.CancelFunc
	}
	sessions := map[string]session{}
	for ctx.Err() == nil {
		current := m.snapshot()
		if current.Token != state.Token {
			return nil
		}
		endpoints := append([]CoordinatorEndpoint(nil), current.Coordinators...)
		endpoints = append(endpoints, CoordinatorEndpoint{URL: current.GatewayURL, Pin: current.Pin})
		limit := m.config.CoordinatorConnections
		if limit == 0 {
			limit = 2
		}
		wanted := map[string]string{}
		allowed := map[string]string{}
		for _, endpoint := range endpoints {
			allowed[endpoint.URL] = endpoint.Pin
		}
		m.mu.RLock()
		for url, session := range sessions {
			if m.online[url] && allowed[url] == session.pin {
				wanted[url] = session.pin
			}
		}
		m.mu.RUnlock()
		if len(wanted) < limit && current.GatewayURL != "" {
			wanted[current.GatewayURL] = current.Pin
		}
		for _, endpoint := range endpoints {
			if len(wanted) >= limit {
				break
			}
			if endpoint.URL != "" {
				wanted[endpoint.URL] = endpoint.Pin
			}
		}
		for url, session := range sessions {
			if pin, ok := wanted[url]; !ok || pin != session.pin {
				session.stop()
				delete(sessions, url)
			}
		}
		for url, pin := range wanted {
			if _, ok := sessions[url]; ok {
				continue
			}
			link, stop := context.WithCancel(ctx)
			sessions[url] = session{pin: pin, stop: stop}
			endpointState := state
			endpointState.GatewayURL = url
			endpointState.Pin = pin
			wg.Add(1)
			go func() { defer wg.Done(); m.onlineSession(link, endpointState, generation) }()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
	return nil
}

func (m *ClientManager) onlineSession(ctx context.Context, state clientIdentity, generation uint64) {
	client, err := security.PinnedClient(state.GatewayURL, state.Pin)
	if err != nil {
		return
	}
	defer client.CloseIdleConnections()
	headers := http.Header{"Authorization": {"Bearer " + state.Token}, "X-Node-ID": {state.NodeID}}
	pathsDone := make(chan struct{})
	go func() { defer close(pathsDone); m.maintainPaths(ctx, state, client, headers) }()
	defer func() { <-pathsDone }()
	for ctx.Err() == nil {
		_ = m.serveLink(ctx, state, generation)
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

func (m *ClientManager) onlineState(endpoint string, generation uint64, connected bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.generation != generation {
		return
	}
	if connected {
		m.online[endpoint] = true
		m.lastConnected = time.Now()
	} else {
		delete(m.online, endpoint)
	}
	m.connected = len(m.online) > 0
	if m.connected {
		m.message = "已连接协调入口"
	} else {
		m.message = "正在重新连接协调入口"
	}
}
