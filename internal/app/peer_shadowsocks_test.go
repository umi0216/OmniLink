package app

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"stunturn/internal/connectivity"
	"stunturn/internal/model"
	"stunturn/internal/security"
	"testing"
	"time"
)

func TestShadowsocksBindingsProxyAndPacketRecoveryRevocation(t *testing.T) {
	testServiceStreamRecovery(t, connectivity.ShadowsocksProfile, "Shadowsocks")
}
func TestShadowsocksRejectsUnsupportedPathAndUDP(t *testing.T) {
	testServiceStreamUnsupported(t, connectivity.ShadowsocksProfile)
}
func TestShadowsocksFixedServiceCannotSelectAnotherTarget(t *testing.T) {
	testServiceStreamFixed(t, connectivity.ShadowsocksProfile)
}
func TestShadowsocksProxyConnectLargeHTTPResponse(t *testing.T) {
	testServiceStreamLargeHTTP(t, connectivity.ShadowsocksProfile)
}

func TestShadowsocksDNSAcquisitionTCPAndUDP(t *testing.T) {
	f := newPathFaultFixture(t, false)
	f.source.exitDial = func(ctx context.Context, network, address string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(3 * time.Second))
			var length [2]byte
			if _, err := io.ReadFull(b, length[:]); err != nil {
				return
			}
			data := make([]byte, int(binary.BigEndian.Uint16(length[:])))
			if _, err := io.ReadFull(b, data); err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(data) != nil {
				return
			}
			m.Response = true
			m.RecursionAvailable = true
			m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 30}}}}
			data, _ = m.Pack()
			binary.BigEndian.PutUint16(length[:], uint16(len(data)))
			_, _ = b.Write(append(length[:], data...))
		}()
		return a, nil
	}
	access := model.AccessSpec{Mode: "dns", Protocol: "tcp", Listen: accessTestAddress(t), Networks: []string{"tcp"}, Families: []string{"ipv4"}, DNS: &model.DNSAccess{Upstream: "8.8.8.8:443"}}
	req := bindingRequest{ID: security.RandomID(), Binding: model.AccessBinding{Grant: f.grant.Ref, Access: access, Profile: connectivity.ShadowsocksProfile, PathPolicy: "https", Enabled: true}}
	response := call(f.consumer.Handler(), "POST", "/api/bindings", req, f.local)
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	var binding model.AccessBinding
	if err := json.Unmarshal(response.Body.Bytes(), &binding); err != nil {
		t.Fatal(err)
	}
	f.ready(t, binding)
	name, _ := dnsmessage.NewName("query.example.")
	message := dnsmessage.Message{Header: dnsmessage.Header{ID: 120, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	query, _ := message.Pack()
	for _, network := range []string{"tcp", "udp"} {
		conn, err := net.Dial(network, binding.Access.Listen)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		request := query
		if network == "tcp" {
			request = append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
		}
		if _, err = conn.Write(request); err != nil {
			conn.Close()
			t.Fatal(err)
		}
		var data []byte
		if network == "tcp" {
			var length [2]byte
			if _, err = io.ReadFull(conn, length[:]); err == nil {
				data = make([]byte, int(binary.BigEndian.Uint16(length[:])))
				_, err = io.ReadFull(conn, data)
			}
		} else {
			data = make([]byte, 4096)
			var n int
			n, err = conn.Read(data)
			data = data[:n]
		}
		conn.Close()
		if err != nil {
			t.Fatal(network, err)
		}
		var answer dnsmessage.Message
		if answer.Unpack(data) != nil || answer.ID != 120 || len(answer.Answers) != 1 || answer.AuthenticData {
			t.Fatal("DNS forwarding result", network, answer)
		}
	}
}
