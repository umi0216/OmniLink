package mux

import (
	"io"
	"time"

	"github.com/hashicorp/yamux"
)

func Config() *yamux.Config {
	c := yamux.DefaultConfig()
	c.KeepAliveInterval = 10 * time.Second
	c.ConnectionWriteTimeout = 10 * time.Second
	c.StreamOpenTimeout = 8 * time.Second
	c.StreamCloseTimeout = 15 * time.Second
	c.LogOutput = io.Discard
	return c
}
