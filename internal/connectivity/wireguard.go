package connectivity

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"

	wgconn "golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
)

// Each tunnel has an isolated userspace IP stack. These addresses never enter
// the host routing table and do not allocate a cluster-wide virtual address.
var GatewayIP = netip.MustParseAddr("100.127.255.1")
var NodeIP = netip.MustParseAddr("100.127.255.2")

const TunnelPort = 9088

type Key struct{ private *ecdh.PrivateKey }

func NewKey() (*Key, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{private: k}, nil
}
func (k *Key) Public() string { return hex.EncodeToString(k.private.PublicKey().Bytes()) }

// DatagramBind adapts exactly one authenticated peer's datagram connection to
// WireGuard. It never converts message boundaries into stream boundaries.
type datagramBind struct {
	conn   io.ReadWriteCloser
	mu     sync.Mutex
	opened bool
	closed bool
}
type peerEndpoint struct{}

func (peerEndpoint) ClearSrc()           {}
func (peerEndpoint) SrcToString() string { return "" }
func (peerEndpoint) DstToString() string { return "127.0.0.1:1" }
func (peerEndpoint) DstToBytes() []byte  { return []byte{127, 0, 0, 1, 0, 1} }
func (peerEndpoint) DstIP() netip.Addr   { return netip.MustParseAddr("127.0.0.1") }
func (peerEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (b *datagramBind) Open(_ uint16) ([]wgconn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		return nil, 0, wgconn.ErrBindAlreadyOpen
	}
	if b.closed {
		return nil, 0, net.ErrClosed
	}
	b.opened = true
	return []wgconn.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []wgconn.Endpoint) (int, error) {
		n, err := b.conn.Read(bufs[0])
		if err != nil {
			return 0, net.ErrClosed
		}
		sizes[0] = n
		eps[0] = peerEndpoint{}
		return 1, nil
	}}, 1, nil
}
func (b *datagramBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	// WireGuard calls Close before the first Open during its Up transition.
	if !b.opened || b.closed {
		return nil
	}
	b.closed = true
	return b.conn.Close()
}
func (b *datagramBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("socket marks unsupported on ICE")
	}
	return nil
}
func (b *datagramBind) Send(bufs [][]byte, _ wgconn.Endpoint) error {
	for _, p := range bufs {
		n, err := b.conn.Write(p)
		if err != nil {
			return err
		}
		if n != len(p) {
			return io.ErrShortWrite
		}
	}
	return nil
}
func (b *datagramBind) ParseEndpoint(s string) (wgconn.Endpoint, error) {
	if s != "127.0.0.1:1" {
		return nil, errors.New("unexpected peer endpoint")
	}
	return peerEndpoint{}, nil
}
func (b *datagramBind) BatchSize() int { return 1 }

type WireGuard struct {
	Net    *tunnelNetwork
	device *device.Device
	once   sync.Once
}

func NewWireGuard(c io.ReadWriteCloser, key *Key, remoteKey string, gateway bool) (*WireGuard, error) {
	return newWireGuard(c, key, remoteKey, gateway, device.NewLogger(device.LogLevelSilent, ""))
}
func newWireGuard(c io.ReadWriteCloser, key *Key, remoteKey string, gateway bool, logger *device.Logger) (*WireGuard, error) {
	pub, err := hex.DecodeString(remoteKey)
	if err != nil || len(pub) != 32 {
		return nil, errors.New("invalid peer WireGuard key")
	}
	// Reject low-order X25519 public keys before creating any network resources.
	remote, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	if _, err = key.private.ECDH(remote); err != nil {
		return nil, err
	}
	localIP, remoteIP := NodeIP, GatewayIP
	if gateway {
		localIP, remoteIP = GatewayIP, NodeIP
	}
	// Reserve 80 bytes for WireGuard + outer IPv6/UDP so the complete
	// datagram fits the IPv6 minimum path MTU (1280), including over ICE.
	tun, err := newTunnelNetwork(localIP, 1200)
	if err != nil {
		return nil, err
	}
	d := device.NewDevice(tun, &datagramBind{conn: c}, logger)
	w := &WireGuard{Net: tun, device: d}
	// The stream consumer initiates traffic. Outer ICE/relay owns path liveness;
	// simultaneous startup keepalives can repeatedly collide fresh handshakes.
	cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\nendpoint=127.0.0.1:1\n", hex.EncodeToString(key.private.Bytes()), remoteKey, remoteIP)
	if err = d.IpcSet(cfg); err == nil {
		err = d.Up()
	}
	if err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}
func (w *WireGuard) Close() error { w.once.Do(func() { w.device.Close() }); return nil }
