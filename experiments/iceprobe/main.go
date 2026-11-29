// iceprobe is an isolated WebRTC DataChannel experiment. Its JSON signaling
// travels over an authenticated SSH session, never an unauthenticated web port.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/pion/webrtc/v4"
)

type config struct {
	Offer       bool               `json:"offer"`
	Servers     []webrtc.ICEServer `json:"servers"`
	Policy      string             `json:"policy"`
	Interface   string             `json:"interface"`
	PublicIP    string             `json:"public_ip"`
	PortMin     uint16             `json:"port_min"`
	PortMax     uint16             `json:"port_max"`
	Messages    int                `json:"messages"`
	PayloadSize int                `json:"payload_size"`
	IntervalMS  int                `json:"interval_ms"`
}

type input struct {
	Kind        string                     `json:"kind"`
	Config      config                     `json:"config"`
	Description *webrtc.SessionDescription `json:"description"`
}

var outputLock sync.Mutex

func emit(kind string, data any) {
	outputLock.Lock()
	defer outputLock.Unlock()
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"kind": kind, "data": data})
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil {
		emit("error", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	decoder := json.NewDecoder(os.Stdin)
	var initial input
	if err := decoder.Decode(&initial); err != nil {
		return err
	}
	c := initial.Config
	if initial.Kind != "start" || (c.Policy != "all" && c.Policy != "relay") ||
		c.Messages < 1 || c.Messages > 1000 || c.PayloadSize < 8 || c.PayloadSize > 32768 ||
		c.IntervalMS < 0 || c.IntervalMS > 10000 {
		return errors.New("invalid start configuration")
	}
	settings := webrtc.SettingEngine{}
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	settings.SetICETimeouts(5*time.Second, 12*time.Second, 2*time.Second)
	if c.Interface != "" {
		settings.SetInterfaceFilter(func(name string) bool { return name == c.Interface })
	}
	if c.PublicIP != "" && c.Policy != "relay" {
		settings.SetNAT1To1IPs([]string{c.PublicIP}, webrtc.ICECandidateTypeHost)
	}
	if c.PortMin != 0 {
		if err := settings.SetEphemeralUDPPortRange(c.PortMin, c.PortMax); err != nil {
			return err
		}
	}
	policy := webrtc.ICETransportPolicyAll
	if c.Policy == "relay" {
		policy = webrtc.ICETransportPolicyRelay
	}
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewPeerConnection(webrtc.Configuration{
		ICEServers: c.Servers, ICETransportPolicy: policy,
	})
	if err != nil {
		return err
	}
	defer pc.Close()
	pc.OnICECandidate(func(candidate *webrtc.ICECandidate) {
		if candidate != nil {
			emit("candidate", map[string]string{"type": candidate.Typ.String(), "protocol": candidate.Protocol.String()})
		}
	})
	pc.OnICEConnectionStateChange(func(state webrtc.ICEConnectionState) { emit("ice_state", state.String()) })
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) { emit("connection_state", state.String()) })
	ready := make(chan *webrtc.DataChannel, 1)
	replies := make(chan []byte, 4)
	attach := func(dc *webrtc.DataChannel) {
		dc.OnOpen(func() { emit("datachannel_open", dc.Label()); ready <- dc })
		dc.OnMessage(func(message webrtc.DataChannelMessage) {
			if c.Offer {
				select {
				case replies <- append([]byte(nil), message.Data...):
				default:
				}
			} else if err := dc.Send(message.Data); err != nil {
				emit("echo_error", err.Error())
			}
		})
	}
	pc.OnDataChannel(attach)
	if c.Offer {
		dc, err := pc.CreateDataChannel("iceprobe-echo", nil)
		if err != nil {
			return err
		}
		attach(dc)
		if err := sendLocalDescription(ctx, pc, true); err != nil {
			return err
		}
	}
	inputErrors := make(chan error, 1)
	go func() {
		for {
			var in input
			if err := decoder.Decode(&in); err != nil {
				inputErrors <- err
				return
			}
			if in.Kind == "stop" {
				inputErrors <- nil
				return
			}
			if in.Kind != "remote" || in.Description == nil {
				inputErrors <- errors.New("expected remote session description")
				return
			}
			if err := pc.SetRemoteDescription(*in.Description); err != nil {
				inputErrors <- err
				return
			}
			if !c.Offer {
				if err := sendLocalDescription(ctx, pc, false); err != nil {
					inputErrors <- err
					return
				}
			}
		}
	}()
	if !c.Offer {
		select {
		case err := <-inputErrors:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var dc *webrtc.DataChannel
	select {
	case dc = <-ready:
	case err := <-inputErrors:
		return err
	case <-time.After(40 * time.Second):
		return errors.New("datachannel connection timeout")
	case <-ctx.Done():
		return ctx.Err()
	}
	started := time.Now()
	rtts := make([]float64, 0, c.Messages)
	for seq := 0; seq < c.Messages; seq++ {
		payload := make([]byte, c.PayloadSize)
		if _, err := rand.Read(payload); err != nil {
			return err
		}
		binary.BigEndian.PutUint64(payload, uint64(seq))
		sent := time.Now()
		if err := dc.Send(payload); err != nil {
			return err
		}
		select {
		case reply := <-replies:
			if !bytes.Equal(reply, payload) {
				return fmt.Errorf("payload integrity failed at sequence %d", seq)
			}
			rtts = append(rtts, float64(time.Since(sent).Microseconds())/1000)
		case <-time.After(8 * time.Second):
			return fmt.Errorf("echo timeout at sequence %d", seq)
		case <-ctx.Done():
			return ctx.Err()
		}
		if seq+1 < c.Messages {
			select {
			case <-time.After(time.Duration(c.IntervalMS) * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	pair, err := pc.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil || pair == nil {
		return errors.New("no selected candidate pair")
	}
	selected := map[string]any{"local_type": pair.Local.Typ.String(), "remote_type": pair.Remote.Typ.String(), "protocol": pair.Local.Protocol.String()}
	for _, stat := range pc.GetStats() {
		if candidate, ok := stat.(webrtc.ICECandidateStats); ok && candidate.IP == pair.Local.Address && int(candidate.Port) == int(pair.Local.Port) {
			if candidate.RelayProtocol != "" {
				selected["relay_protocol"] = candidate.RelayProtocol
			}
		}
	}
	if c.Policy == "relay" && pair.Local.Typ != webrtc.ICECandidateTypeRelay {
		return errors.New("relay policy selected a non-relay local candidate")
	}
	sort.Float64s(rtts)
	emit("result", map[string]any{"passed": true, "messages": c.Messages, "bytes_verified": c.Messages * c.PayloadSize,
		"elapsed_ms": time.Since(started).Milliseconds(), "rtt_p50_ms": rtts[len(rtts)/2],
		"rtt_p95_ms": rtts[(len(rtts)-1)*95/100], "selected": selected})
	// Let the controller collect the result before tearing down the encrypted path.
	select {
	case err := <-inputErrors:
		return err
	case <-ctx.Done():
		return nil
	}
}

func sendLocalDescription(ctx context.Context, pc *webrtc.PeerConnection, offer bool) error {
	var description webrtc.SessionDescription
	var err error
	if offer {
		description, err = pc.CreateOffer(nil)
	} else {
		description, err = pc.CreateAnswer(nil)
	}
	if err != nil {
		return err
	}
	gathered := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(description); err != nil {
		return err
	}
	select {
	case <-gathered:
		emit("description", pc.LocalDescription())
		return nil
	case <-time.After(25 * time.Second):
		return errors.New("ICE gathering timeout")
	case <-ctx.Done():
		return ctx.Err()
	}
}
