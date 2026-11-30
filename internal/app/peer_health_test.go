package app

import (
	"context"
	"io"
	"net"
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
			duration, err := peerProbe(ctx, func(context.Context) (net.Conn, error) { return a, nil }, 100*time.Millisecond)
			if mode == "echo" {
				if err != nil || duration <= 0 {
					t.Fatalf("echo: %v %v", duration, err)
				}
			} else if err == nil {
				t.Fatal("unverified data path accepted")
			}
			if time.Since(start) > time.Second {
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
