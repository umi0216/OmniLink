package app

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestPeerProbeDataPathAndCancellation(t *testing.T) {
	for _, mode := range []string{"echo", "corrupt", "blackhole", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			closed := make(chan struct{})
			go func() {
				defer close(closed)
				buf := make([]byte, 16)
				if _, err := io.ReadFull(b, buf); err != nil {
					return
				}
				switch mode {
				case "echo":
					b.Write(buf)
				case "corrupt":
					buf[0] ^= 1
					b.Write(buf)
				case "cancel":
					cancel()
				}
				io.Copy(io.Discard, b)
			}()
			start := time.Now()
			timeout := 2 * time.Second
			if mode == "blackhole" {
				timeout = 100 * time.Millisecond
			}
			duration, err := peerProbe(ctx, func(context.Context) (net.Conn, error) { return a, nil }, timeout)
			if mode == "echo" {
				if err != nil || duration <= 0 {
					t.Fatalf("echo: %v %v", duration, err)
				}
			} else if err == nil {
				t.Fatal("unverified data path accepted")
			}
			if mode == "corrupt" && !strings.Contains(err.Error(), "invalid encrypted path response") {
				t.Fatal("corruption was not exercised", err)
			}
			if time.Since(start) > timeout+time.Second {
				t.Fatal("probe failed to bound blocked I/O")
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("probe left blocked stream")
			}
		})
	}
}

// A path that carries the tiny liveness nonce can still blackhole full packets.
// Bulk health must reject that path instead of advertising it as ready.
func TestPeerBulkProbeRejectsSmallOnlyPath(t *testing.T) {
	for _, bulk := range []bool{false, true} {
		a, b := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer b.Close()
			buf := make([]byte, 16)
			if _, err := io.ReadFull(b, buf); err != nil {
				return
			}
			b.Write(buf)
			io.Copy(io.Discard, b)
		}()
		size := 16
		if bulk {
			size = peerBulkProbeSize
		}
		timeout := 2 * time.Second
		if bulk {
			timeout = 100 * time.Millisecond
		}
		_, err := peerProbeSized(context.Background(), func(context.Context) (net.Conn, error) { return a, nil }, timeout, size)
		if (err != nil) != bulk {
			t.Fatalf("bulk=%v err=%v", bulk, err)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("probe leak")
		}
	}
}
