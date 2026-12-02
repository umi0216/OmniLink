//go:build linux

package netns

import (
	"errors"
	"os"
)

// VerifyCurrent checks inherited namespace descriptors after entering a pinned
// namespace before exec. Go workers must never call setns on arbitrary threads.
func VerifyCurrent(expected, parent *os.File) error {
	if expected == nil || parent == nil {
		return errors.New("namespace descriptors required")
	}
	dev, ino, err := namespaceStat(expected)
	if err != nil {
		return err
	}
	pdev, pino, err := namespaceStat(parent)
	if err != nil || dev == pdev && ino == pino {
		return errors.New("worker namespace must differ from parent")
	}
	current, err := os.Open("/proc/self/ns/net")
	if err != nil {
		return err
	}
	defer current.Close()
	cdev, cino, err := namespaceStat(current)
	if err != nil || cdev != dev || cino != ino {
		return errors.New("worker entered the wrong network namespace")
	}
	return nil
}
