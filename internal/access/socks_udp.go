package access

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"stunturn/internal/transport/datagram"
)

// DatagramDial returns one connected, continuously authorized UDP association.
// It must preserve message boundaries. No target chosen by this layer is trusted.
type DatagramDial func(context.Context, string) (net.Conn, error)

// ServeDatagramProxy is the explicitly negotiated UDP-only SOCKS5 acquisition.
// CONNECT is rejected rather than silently acquiring unnegotiated TCP rights.
func ServeDatagramProxy(ctx context.Context, c net.Conn, dial DatagramDial) {
	if dial == nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	serveSOCKS(ctx, c, nil, dial)
}

func readSOCKSAddress(r io.Reader, kind byte) (string, error) {
	var b []byte
	switch kind {
	case 1:
		b = make([]byte, 4)
	case 4:
		b = make([]byte, 16)
	case 3:
		var n [1]byte
		if _, e := io.ReadFull(r, n[:]); e != nil {
			return "", e
		}
		if n[0] == 0 {
			return "", errors.New("empty SOCKS name")
		}
		b = make([]byte, n[0])
	default:
		return "", errors.New("invalid SOCKS address type")
	}
	if _, e := io.ReadFull(r, b); e != nil {
		return "", e
	}
	host := string(b)
	if kind != 3 {
		host = net.IP(b).String()
	}
	var port [2]byte
	if _, e := io.ReadFull(r, port[:]); e != nil {
		return "", e
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}
func socksAddress(address string) ([]byte, error) {
	host, p, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	port, e := strconv.Atoi(p)
	if e != nil || port < 0 || port > 65535 {
		return nil, errors.New("invalid SOCKS port")
	}
	var b []byte
	if ip, e := netip.ParseAddr(host); e == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b = append([]byte{1}, ip.AsSlice()...)
		} else {
			b = append([]byte{4}, ip.AsSlice()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, errors.New("invalid SOCKS name")
		}
		b = append([]byte{3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(port)), nil
}

type socksUDPFlow struct {
	conn net.Conn
	last atomic.Int64
}

func serveSOCKSUDP(parent context.Context, c net.Conn, requested string, dial DatagramDial) {
	peer, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok || !peer.IP.IsLoopback() {
		return
	}
	local, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok || !local.IP.IsLoopback() {
		return
	}
	want, e := netip.ParseAddrPort(requested)
	if e != nil {
		return
	}
	peerIP, ok := netip.AddrFromSlice(peer.IP)
	if !ok {
		return
	}
	peerIP = peerIP.Unmap()
	if !want.Addr().IsUnspecified() && want.Addr().Unmap() != peerIP {
		return
	}
	udp, e := net.ListenUDP("udp", &net.UDPAddr{IP: local.IP})
	if e != nil {
		return
	}
	defer udp.Close()
	addr, e := socksAddress(udp.LocalAddr().String())
	if e != nil {
		return
	}
	if _, e = c.Write(append([]byte{5, 0, 0}, addr...)); e != nil {
		return
	}
	c.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { c.Close(); udp.Close() })
	defer stop()
	controlDone := make(chan struct{})
	go func() { defer close(controlDone); var b [1]byte; c.Read(b[:]); cancel() }()
	defer func() { cancel(); c.Close(); <-controlDone }()
	var mu sync.Mutex
	flows := map[string]*socksUDPFlow{}
	var wg sync.WaitGroup
	defer func() {
		cancel()
		mu.Lock()
		for _, f := range flows {
			f.conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	}()
	client := netip.AddrPortFrom(peerIP, want.Port())
	buf := make([]byte, datagram.MaxPayload+1)
	for ctx.Err() == nil {
		udp.SetReadDeadline(time.Now().Add(time.Second))
		n, from, e := udp.ReadFromUDPAddrPort(buf)
		now := time.Now()
		mu.Lock()
		for k, f := range flows {
			if now.UnixNano()-f.last.Load() > int64(2*time.Minute) {
				delete(flows, k)
				f.conn.Close()
			}
		}
		mu.Unlock()
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				continue
			}
			return
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if from.Addr() != client.Addr() || client.Port() != 0 && from.Port() != client.Port() || n < 4 || n > datagram.MaxPayload || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		r := &sliceReader{data: buf[4:n]}
		target, e := readSOCKSAddress(r, buf[3])
		if e != nil {
			continue
		}
		host, port, _ := net.SplitHostPort(target)
		if host == "" || port == "0" {
			continue
		}
		if client.Port() == 0 {
			client = from
		}
		destination := client // immutable, captured separately by reply workers
		mu.Lock()
		f := flows[target]
		full := len(flows) >= 32
		mu.Unlock()
		if f == nil {
			if full {
				continue
			}
			out, e := dial(ctx, target)
			if e != nil {
				continue
			}
			f = &socksUDPFlow{conn: out}
			f.last.Store(now.UnixNano())
			mu.Lock()
			flows[target] = f
			mu.Unlock()
			wg.Add(1)
			go func(key string, f *socksUDPFlow) {
				defer wg.Done()
				defer f.conn.Close()
				defer func() {
					mu.Lock()
					if flows[key] == f {
						delete(flows, key)
					}
					mu.Unlock()
				}()
				header, e := socksAddress(key)
				if e != nil {
					return
				}
				header = append([]byte{0, 0, 0}, header...)
				reply := make([]byte, datagram.MaxPayload+1)
				for {
					f.conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
					n, e := f.conn.Read(reply)
					if e != nil {
						return
					}
					if n+len(header) > datagram.MaxPayload {
						continue
					}
					frame := make([]byte, len(header)+n)
					copy(frame, header)
					copy(frame[len(header):], reply[:n])
					if _, e = udp.WriteToUDPAddrPort(frame, destination); e != nil {
						return
					}
					f.last.Store(time.Now().UnixNano())
				}
			}(target, f)
		}
		f.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, e = f.conn.Write(r.data); e != nil {
			f.conn.Close()
			continue
		}
		f.last.Store(time.Now().UnixNano())
	}
}

type sliceReader struct{ data []byte }

func (r *sliceReader) Read(b []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(b, r.data)
	r.data = r.data[n:]
	return n, nil
}
