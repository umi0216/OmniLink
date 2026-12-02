// Package datagram implements message-preserving adapters. It grants no access
// and never chooses a destination. Callers supply already-authorized endpoints.
package datagram

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// MaxPayload excludes IPv4/UDP overhead and disallows UDP jumbograms. Framing
// over a reliable stream preserves boundaries, but retains stream head-of-line
// blocking; that limitation must be declared during capability negotiation.
const MaxPayload = 65507

type framed struct {
	net.Conn
	readMu, writeMu sync.Mutex
}

func OverStream(c net.Conn) net.Conn { return &framed{Conn: c} }
func (c *framed) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var h [2]byte
	if _, e := io.ReadFull(c.Conn, h[:]); e != nil {
		c.Close()
		return 0, e
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n > MaxPayload {
		c.Close()
		return 0, errors.New("datagram frame exceeds budget")
	}
	if n > len(b) {
		c.Close()
		return 0, io.ErrShortBuffer
	}
	if _, e := io.ReadFull(c.Conn, b[:n]); e != nil {
		c.Close()
		return 0, e
	}
	return n, nil
}
func (c *framed) Write(b []byte) (int, error) {
	if len(b) > MaxPayload {
		return 0, errors.New("datagram exceeds payload limit")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var h [2]byte
	binary.BigEndian.PutUint16(h[:], uint16(len(b)))
	if e := writeAll(c.Conn, h[:]); e != nil {
		c.Close()
		return 0, e
	}
	if e := writeAll(c.Conn, b); e != nil {
		c.Close()
		return 0, e
	}
	return len(b), nil
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, e := w.Write(b)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

// Bridge copies exactly one datagram per read/write, including zero-length UDP.
// Either end closing cancels the entire association. Endpoint guards recheck
// current permissions on each operation, including replies read after revocation.
func Bridge(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()
	done := make(chan struct{}, 2)
	pump := func(dst, src net.Conn) {
		defer func() { a.Close(); b.Close(); done <- struct{}{} }()
		buf := make([]byte, MaxPayload+1)
		for {
			src.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, e := src.Read(buf)
			if e != nil || n > MaxPayload {
				return
			}
			dst.SetWriteDeadline(time.Now().Add(10 * time.Second))
			w, e := dst.Write(buf[:n])
			if e != nil || w != n {
				return
			}
		}
	}
	go pump(a, b)
	go pump(b, a)
	<-done
	<-done
}
