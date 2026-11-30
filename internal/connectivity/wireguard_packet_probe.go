package connectivity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"time"
)

// Protocol 253 is reserved by this profile for authenticated transport probes.
// These packets terminate inside the driver and never enter the host/network
// executor. Addresses are selected only from the session's authorized sets.
const packetProbeMagic = "OMNILINK-PATH-01!"

type packetProbe struct {
	nonce [16]byte
	until time.Time
	reply chan struct{}
}

func makePacketProbe(src, dst netip.Addr, kind byte, nonce [16]byte) []byte {
	p := make([]byte, packetWireGuardMTU)
	h := 20
	if src.Is6() {
		h = 40
		p[0] = 0x60
		p[6] = 253
		p[7] = 1
		binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
		copy(p[8:24], src.AsSlice())
		copy(p[24:40], dst.AsSlice())
	} else {
		p[0] = 0x45
		p[8] = 1
		p[9] = 253
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		copy(p[12:16], src.AsSlice())
		copy(p[16:20], dst.AsSlice())
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	}
	copy(p[h:], packetProbeMagic)
	p[h+len(packetProbeMagic)] = kind
	copy(p[h+len(packetProbeMagic)+1:], nonce[:])
	return p
}
func (t *packetTUN) handleProbe(p []byte, src, dst netip.Addr) bool {
	h := 20
	proto := p[9]
	if src.Is6() {
		h = 40
		proto = p[6]
	}
	if proto != 253 || len(p) != packetWireGuardMTU || !src.Is6() && p[0] != 0x45 || !bytes.Equal(p[h:h+len(packetProbeMagic)], []byte(packetProbeMagic)) {
		return false
	}
	select {
	case <-t.done:
		return true
	default:
	}
	kind := p[h+len(packetProbeMagic)]
	nonce := [16]byte(p[h+len(packetProbeMagic)+1 : h+len(packetProbeMagic)+17])
	now := time.Now()
	t.controlMu.Lock()
	defer t.controlMu.Unlock()
	switch kind {
	case 1:
		if now.Sub(t.lastProbeReply) < time.Second {
			return true
		}
		t.lastProbeReply = now
		select {
		case t.control <- makePacketProbe(dst, src, 2, nonce):
		default:
		}
	case 2:
		if t.pending != nil && now.Before(t.pending.until) && nonce == t.pending.nonce {
			select {
			case t.pending.reply <- struct{}{}:
			default:
			}
		}
	}
	return true
}

// Probe verifies a full-size encrypted packet and response. A successful
// handshake or small ping is insufficient admission for an IPv6 packet path.
func (w *PacketWireGuard) Probe(parent context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	// The responder admits its own full-size path after the shared handshake.
	// This prevents two fresh bidirectional probes from initiating concurrently.
	if !w.initiator {
		if err := w.WaitHandshake(ctx); err != nil {
			return 0, err
		}
	}
	var src, dst netip.Addr
	for _, s := range w.packets.local.Prefixes() {
		for _, d := range w.packets.remote.Prefixes() {
			a, b := netip.MustParsePrefix(s).Addr(), netip.MustParsePrefix(d).Addr()
			if a.Is6() == b.Is6() {
				src, dst = a, b
				break
			}
		}
		if src.IsValid() {
			break
		}
	}
	if !src.IsValid() {
		return 0, errors.New("packet probe has no shared address family")
	}
	probe := &packetProbe{reply: make(chan struct{}, 1)}
	probe.until, _ = ctx.Deadline()
	if _, err := rand.Read(probe.nonce[:]); err != nil {
		return 0, err
	}
	t := w.packets
	t.controlMu.Lock()
	if t.pending != nil {
		t.controlMu.Unlock()
		return 0, errors.New("packet probe already running")
	}
	t.pending = probe
	t.controlMu.Unlock()
	defer func() {
		t.controlMu.Lock()
		if t.pending == probe {
			t.pending = nil
		}
		t.controlMu.Unlock()
	}()
	data := makePacketProbe(src, dst, 1, probe.nonce)
	start := time.Now()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-t.done:
			return 0, os.ErrClosed
		case t.control <- data:
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-t.done:
			return 0, os.ErrClosed
		case <-probe.reply:
			return time.Since(start), nil
		case <-tick.C:
		}
	}
}
