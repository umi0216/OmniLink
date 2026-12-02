//go:build !linux

package netns

import "errors"

func RunSeed() error { return errors.New("network namespaces require Linux") }
