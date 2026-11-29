package stream

import (
	"context"
	"io"
	"net"
)

func Bridge(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close(); _ = b.Close() })
	defer stop()
	half := func(c net.Conn) {
		if w, ok := c.(interface{ CloseWrite() error }); ok {
			_ = w.CloseWrite()
		} else {
			_ = c.Close()
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = io.Copy(a, b); half(a) }()
	_, _ = io.Copy(b, a)
	half(b)
	<-done
}
