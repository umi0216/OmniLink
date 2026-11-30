package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// peerProbe measures the encrypted data path, independently of coordinator
// availability and ICE's small connectivity checks. It never reaches LAN services.
func peerProbe(ctx context.Context, dial func(context.Context) (net.Conn, error), timeout time.Duration) (time.Duration, error) {
	return peerProbeSized(ctx, dial, timeout, 16)
}

const peerBulkProbeSize = 16 << 10

func peerProbeSized(ctx context.Context, dial func(context.Context) (net.Conn, error), timeout time.Duration, size int) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := dial(ctx)
	if err != nil {
		return 0, fmt.Errorf("path probe connect: %w", err)
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return 0, err
	}
	nonce := make([]byte, size)
	if _, err = rand.Read(nonce); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err = c.Write(nonce); err != nil {
		return 0, fmt.Errorf("path probe write: %w", err)
	}
	reply := make([]byte, len(nonce))
	if _, err = io.ReadFull(c, reply); err != nil {
		return 0, fmt.Errorf("path probe read: %w", err)
	}
	if !bytes.Equal(nonce, reply) {
		return 0, errors.New("invalid encrypted path response")
	}
	return time.Since(start), nil
}

func servePeerProbes(l net.Listener) {
	servePeerProbesSized(l, 16)
}

func servePeerProbesSized(l net.Listener, size int) {
	slots := make(chan struct{}, 4)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			b := make([]byte, size)
			if _, err := io.ReadFull(c, b); err == nil {
				_, _ = c.Write(b)
			}
		}()
	}
}
