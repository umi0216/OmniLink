package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"stunturn/internal/transport/packet"
)

func accessTestAddress(t *testing.T) string { return accessTestAddresses(t, 1)[0] }

// Reserve related listeners simultaneously: closing the first ephemeral listener
// before allocating the second can yield the same port twice on a busy kernel.
func accessTestAddresses(t *testing.T, count int) []string {
	t.Helper()
	var out []string
	for i := 0; i < count; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		out = append(out, l.Addr().String())
	}
	return out
}
func accessTestProxy(t *testing.T, address, target string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(8 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	response, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != 200 {
		c.Close()
		t.Fatal("CONNECT", response, err)
	}
	return c
}
func accessTestEcho(t *testing.T, c net.Conn, message string) {
	t.Helper()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, len(message))
	if _, err := io.ReadFull(c, b); err != nil || string(b) != message {
		t.Fatal("echo", string(b), err)
	}
}

// A packet-producing client exercises the same framed interface as the existing
// Linux TUN bridge, without modifying the developer machine's routes/interfaces.
func accessTestPackets(t *testing.T, parent context.Context, address string, v6 ...bool) *stack.Stack {
	dual := len(v6) > 0 && v6[0]
	proto, subnet, local := ipv4.ProtocolNumber, header.IPv4EmptySubnet, tcpip.AddrFrom4([4]byte{10, 40, 0, 2})
	if dual {
		proto, subnet, local = ipv6.ProtocolNumber, header.IPv6EmptySubnet, tcpip.AddrFrom16(netip.MustParseAddr("fd42:40::2").As16())
	}
	t.Helper()
	ctx, cancel := context.WithCancel(parent)
	c, err := net.DialTimeout("tcp", address, 3*time.Second)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	ep := channel.New(256, 1280, "")
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatal(err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: local.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: subnet, NIC: 1}})
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		for {
			p := ep.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			err := packet.Write(c, v.AsSlice())
			v.Release()
			p.DecRef()
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer workers.Done()
		for {
			b, err := packet.Read(c)
			if err != nil {
				return
			}
			p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
			ep.InjectInbound(proto, p)
			p.DecRef()
		}
	}()
	t.Cleanup(func() { cancel(); c.Close(); workers.Wait(); ep.Close(); s.Destroy() })
	return s
}

func TestUnpublishedPacketAccessCannotBypassAddressAuthority(t *testing.T) {
	testOneServiceAccess(t, false)
}
func TestPublishedGrantWithIndependentProxyAndPacketBindings(t *testing.T) {
	testOneServiceAccess(t, true)
}
func TestPublishedIPv6GrantWithIndependentProxyAndPacketBindings(t *testing.T) {
	testOneServiceAccess(t, true, true)
}
func testOneServiceAccess(t *testing.T, persisted bool, v6 ...bool) {
	dual := len(v6) > 0 && v6[0]
	targetIP, family, sourcePrefix := "8.8.8.8", "ipv4", "10.40.0.0/24"
	proto := ipv4.ProtocolNumber
	if dual {
		targetIP, family, sourcePrefix = "2606:4700:4700::1111", "ipv6", "fd42:40::/64"
		proto = ipv6.ProtocolNumber
	}
	for _, kind := range []string{"exit", "network-exit"} {
		t.Run(kind, func(t *testing.T) {
			g, server := enrollmentFixture(t)
			g.config.ResourceContracts = true
			ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
			defer cancel()
			source, dest := managerFixture(t), managerFixture(t)
			var tcpDials, udpDials atomic.Int32
			source.exitDial = func(_ context.Context, network, address string) (net.Conn, error) {
				if (network == "tcp" && address != net.JoinHostPort(targetIP, "443")) || (network == "udp" && address != net.JoinHostPort(targetIP, "53")) {
					return nil, errors.New("unexpected approved destination")
				}
				if network == "udp" {
					udpDials.Add(1)
				} else {
					tcpDials.Add(1)
				}
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					stop := context.AfterFunc(ctx, func() { b.Close() })
					defer stop()
					io.Copy(b, b)
				}()
				return a, nil
			}
			stops := map[*ClientManager]func(){}
			startNode := func(m *ClientManager) {
				child, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				go func() { m.maintain(child); close(done) }()
				finish := func() {
					stop()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
						t.Error("node did not stop")
					}
				}
				stops[m] = finish
				t.Cleanup(finish)
			}
			for _, m := range []*ClientManager{source, dest} {
				if r := call(m.Handler(), "POST", "/api/join", map[string]string{"gateway_url": server.URL, "name": "access-test", "code": mintInvite(t, g)}, clientLogin(t, m)); r.Code != 200 {
					t.Fatal(r.Body.String())
				}
				startNode(m)
			}
			localAuth := clientLogin(t, source)
			service := TCPService{Kind: kind, Name: "one-exit", Hosts: []string{"*"}, Ports: []uint16{443, 53}, Enabled: true}
			if dual {
				service.Families = []string{"ipv4", "ipv6"}
			}
			if r := call(source.Handler(), "POST", "/api/services", service, localAuth); r.Code != 200 {
				t.Fatal(r.Body.String())
			}
			service = source.peering.report().Services[0]
			waitFor(t, func() bool {
				g.peering.mu.Lock()
				defer g.peering.mu.Unlock()
				return len(g.peering.catalog[source.snapshot().NodeID].Services) == 1 && hasFeature(g.peering.catalog[dest.snapshot().NodeID], accessFeature)
			})
			cookie, csrf := login(t, g)
			auth := map[string]string{"Cookie": cookie, "X-CSRF-Token": csrf}
			listeners := accessTestAddresses(t, 2)
			proxy := model.AccessSpec{Mode: "proxy", Protocol: "http", Listen: listeners[0], Networks: []string{"tcp"}, Families: []string{family}}
			packets := model.AccessSpec{Mode: "packet-listener", Protocol: "ipv4", Listen: listeners[1], Networks: []string{"tcp"}, Families: []string{family}, Adapters: []string{connectivity.PacketTCPAdapter}}
			if kind == "network-exit" {
				packets.Networks = []string{"tcp", "udp"}
				packets.Adapters = []string{"ipv4-packet-over-stream-v2"}
			}
			if dual {
				packets.Protocol = "ip"
				packets.Adapters = []string{connectivity.DualStackTCPAdapter}
				if kind == "network-exit" {
					packets.Adapters = []string{connectivity.DualStackPacketAdapter}
				}
			}
			rules := []PeerRule{}
			bindings := []model.AccessBinding{}
			var grant model.AccessGrant
			localDestAuth := clientLogin(t, dest)
			if persisted {
				activateTestResources(t, g, auth, "test-network")
				if dual {
					r := call(g.ConsoleHandler(), "POST", "/api/resources/dual-stack/activate", map[string]bool{}, auth)
					if r.Code != 200 {
						t.Fatal(r.Body.String())
					}
				}
				ref := publishTestResource(t, source, service.ID)
				grant = grantTestResource(t, g, auth, ref, dest.snapshot().NodeID, sourcePrefix)
				waitFor(t, func() bool {
					dest.bindings.mu.Lock()
					defer dest.bindings.mu.Unlock()
					return dest.bindings.view != nil && len(dest.bindings.view.Grants) == 1
				})
			}
			for _, spec := range []model.AccessSpec{proxy, packets} {
				if persisted {
					before := g.store.snapshot().Revision
					b := bindTestResource(t, dest, localDestAuth, grant, spec)
					p, err := resourceRule(g.store.snapshot().Resources, b)
					if err != nil {
						t.Fatal(err)
					}
					if g.store.snapshot().Revision != before {
						t.Fatal("local binding wrote authority")
					}
					bindings = append(bindings, b)
					rules = append(rules, p)
					continue
				}
				rule := PeerRule{Name: spec.Mode, Provider: source.snapshot().NodeID, Consumer: dest.snapshot().NodeID, Service: service.ID, Mode: "https", Access: &spec, Enabled: true}
				before := model.Digest(g.store.snapshot())
				preview := call(g.ConsoleHandler(), "POST", "/api/peers/plan", rule, auth)
				if spec.Mode == "packet-listener" {
					if preview.Code == 200 {
						t.Fatal("unpublished packet access accepted")
					}
					result := call(g.ConsoleHandler(), "POST", "/api/peers", rule, auth)
					if result.Code == 200 {
						t.Fatal("legacy packet authorization accepted")
					}
					return
				}
				if preview.Code != 200 {
					t.Fatal("preview", preview.Body.String())
				}
				if model.Digest(g.store.snapshot()) != before {
					t.Fatal("preview wrote authority")
				}
				l, err := net.Listen("tcp", spec.Listen)
				if err != nil {
					t.Fatal("preview started listener", err)
				}
				l.Close()
				result := call(g.ConsoleHandler(), "POST", "/api/peers", rule, auth)
				if result.Code != 200 {
					t.Fatal("save", result.Body.String())
				}
				if err := json.Unmarshal(result.Body.Bytes(), &rule); err != nil {
					t.Fatal(err)
				}
				if rule.Service != service.ID || rule.Execution == nil || rule.Access == nil {
					t.Fatal("service duplicated or plan omitted")
				}
				rules = append(rules, rule)
			}
			if persisted {
				stops[dest]()
				restarted, err := NewClientManager(dest.config)
				if err != nil {
					t.Fatal(err)
				}
				dest = restarted
				localDestAuth = clientLogin(t, dest)
				startNode(dest)
			}
			deadline := time.Now().Add(35 * time.Second)
			for {
				ready := 0
				for _, s := range dest.peering.report().Statuses {
					if s.State == "ready" && s.Negotiated {
						ready++
					}
				}
				if ready == 2 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("not ready", dest.peering.report().Statuses)
				}
				time.Sleep(25 * time.Millisecond)
			}
			httpConn := accessTestProxy(t, proxy.Listen, net.JoinHostPort(targetIP, "443"))
			defer httpConn.Close()
			accessTestEcho(t, httpConn, "proxy")
			network := accessTestPackets(t, ctx, packets.Listen, dual)
			target := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(netip.MustParseAddr(targetIP).AsSlice()), Port: 443}
			dial, done := context.WithTimeout(ctx, 8*time.Second)
			tcpConn, err := gonet.DialContextTCP(dial, network, target, proto)
			done()
			if err != nil {
				t.Fatal("packet TCP", err)
			}
			defer tcpConn.Close()
			accessTestEcho(t, tcpConn, "packet TCP")
			udpTarget := target
			udpTarget.Port = 53
			udpConn, err := gonet.DialUDP(network, nil, &udpTarget, proto)
			if err != nil {
				t.Fatal(err)
			}
			defer udpConn.Close()
			if kind == "network-exit" {
				accessTestEcho(t, udpConn, "packet UDP")
			} else {
				udpConn.SetDeadline(time.Now().Add(200 * time.Millisecond))
				udpConn.Write([]byte("denied UDP"))
				if _, err := udpConn.Read(make([]byte, 32)); err == nil {
					t.Fatal("TCP-only acquired UDP")
				}
			}
			if tcpDials.Load() != 2 || (kind == "exit" && udpDials.Load() != 0) || (kind == "network-exit" && udpDials.Load() != 1) {
				t.Fatal("provider did not execute expected flows", tcpDials.Load(), udpDials.Load())
			}
			// Stopping B's proxy binding leaves its packet access to the same A intact.
			if persisted {
				b := bindings[0]
				if r := call(dest.Handler(), "DELETE", "/api/bindings/"+b.Ref.ID, bindingRequest{ID: security.RandomID(), Expected: b.Ref.Revision}, localDestAuth); r.Code != 200 {
					t.Fatal(r.Body.String())
				}
				restarted, err := openBindings(dest.bindings.path)
				if err != nil || len(restarted.disk.Bindings) != 1 {
					t.Fatal("local bindings restart", err)
				}
				if len(g.store.snapshot().Resources.Grants) != 1 || len(g.store.snapshot().PeerRules) != 0 {
					t.Fatal("bindings created duplicate authority")
				}
			} else {
				if r := call(g.ConsoleHandler(), "DELETE", "/api/peers/"+rules[0].ID, nil, auth); r.Code != 200 {
					t.Fatal(r.Body.String())
				}
			}
			accessTestEcho(t, tcpConn, "other binding remains")
			// Revoking the single provider declaration closes the remaining live flow.
			if persisted {
				if r := call(g.ConsoleHandler(), "DELETE", "/api/resources/grants/"+grant.Ref.ID, nil, auth); r.Code != 200 {
					t.Fatal(r.Body.String())
				}
			} else {
				if r := call(source.Handler(), "DELETE", "/api/services/"+service.ID, nil, localAuth); r.Code != 200 {
					t.Fatal(r.Body.String())
				}
			}
			if persisted {
				waitFor(t, func() bool {
					source.peering.mu.Lock()
					defer source.peering.mu.Unlock()
					_, ok := source.peering.rules[rules[1].ID]
					return !ok
				})
			}
			tcpConn.SetDeadline(time.Now().Add(3 * time.Second))
			tcpConn.Write([]byte("revoked"))
			if _, err := tcpConn.Read(make([]byte, 32)); err == nil {
				t.Fatal("revoked service continued traffic")
			}
		})
	}
}
