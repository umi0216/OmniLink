package app

import (
	"encoding/binary"
	"stunturn/internal/connectivity"
	"testing"
)

func TestNativeIPsecProfileUsesSameAuthorityWithoutStreamAdapter(t *testing.T) {
	testNativePacketProfileUsesSameAuthorityWithoutStreamAdapter(t, connectivity.NativeIPsecProfile)
}
func TestNativeIPsecControlFaultPolicyAndKernelLease(t *testing.T) {
	testNativeControlFault(t, connectivity.NativeIPsecProfile)
}
func ipsecRoutedTestPacket(p []byte) []byte {
	b := append([]byte(nil), p...)
	if b[0]>>4 == 6 {
		b[7] -= 2
		return b
	}
	b[8] -= 2
	b[10], b[11] = 0, 0
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(b[10:12], ^uint16(sum))
	return b
}
