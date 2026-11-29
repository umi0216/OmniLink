//go:build !linux

package network

import (
	"errors"
	"os"
)

func lockLedger(string) (*os.File, error) {
	return nil, errors.New("network transactions require Linux")
}
func unlockLedger(f *os.File) error { return f.Close() }
