// Package frame preserves Ethernet semantics independently of Packet executors.
package frame

// Endpoint does not strip Ethernet headers or terminate IP flows. Buffers from
// ReadFrame are owned by the caller; Close must unblock active reads and writes.
type Endpoint interface {
	ReadFrame() ([]byte, error)
	WriteFrame([]byte) error
	Close() error
}

const MTU = 1280
const MaxFrame = 14 + MTU

type MAC [6]byte

var Broadcast = MAC{255, 255, 255, 255, 255, 255}

type Ethernet struct {
	Source, Destination MAC
	EtherType           uint16
	Payload             []byte
}

func Parse(b []byte) (Ethernet, bool) {
	if len(b) < 14 || len(b) > MaxFrame {
		return Ethernet{}, false
	}
	f := Ethernet{Destination: MAC(b[:6]), Source: MAC(b[6:12]), EtherType: uint16(b[12])<<8 | uint16(b[13]), Payload: b[14:]}
	if f.Source == (MAC{}) || f.Source[0]&1 != 0 {
		return Ethernet{}, false
	}
	// The initial profile explicitly supports untagged Ethernet only. Unknown
	// EtherTypes and VLAN tags are denied, never silently stripped or reinterpreted.
	return f, f.EtherType == 0x0800 || f.EtherType == 0x86dd || f.EtherType == 0x0806
}
