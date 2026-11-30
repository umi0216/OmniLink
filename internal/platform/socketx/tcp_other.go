//go:build !linux

package socketx

import "net"

// Other platforms currently retain their native TCP segment policy.
func BoundTCPSegments(d *net.Dialer) {}
