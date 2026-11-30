//go:build !linux

package httpx

import "net"

// Other platforms currently retain their native TCP segment policy.
func controlSegments(d *net.Dialer) {}
