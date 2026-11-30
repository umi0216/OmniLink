package connectivity

import (
	"context"
	"errors"
	"io"
	"stunturn/internal/model"
)

const quicPacketMTU = packetTransportMTU

// PacketQUIC preserves IP packets independently of Frame execution. Its wire
// format and ALPN are unchanged by sharing the bounded QUIC carrier lifecycle.
type PacketQUIC struct {
	*quicRecords
	local, remote model.SourceSet
}

// NewPacketQUIC owns raw after argument validation succeeds.
func NewPacketQUIC(parent context.Context, raw io.ReadWriteCloser, key *QUICKey, remoteKey string, provider bool, localPrefixes, remotePrefixes []string) (*PacketQUIC, error) {
	local, e := model.ParseSourceSet(localPrefixes)
	if e != nil {
		return nil, e
	}
	remote, e := model.ParseSourceSet(remotePrefixes)
	if e != nil {
		return nil, e
	}
	if local.Overlaps(remote) {
		return nil, errors.New("QUIC packet address ownership overlaps")
	}
	records, e := newQUICRecords(parent, raw, key, remoteKey, provider, packetQUICALPN, 20, quicPacketMTU, func(p []byte) bool {
		src, dst, ok := packetAddresses(p)
		return ok && remote.Allows(src) && local.Allows(dst)
	})
	if e != nil {
		return nil, e
	}
	return &PacketQUIC{records, local, remote}, nil
}
func (w *PacketQUIC) ReadPacket() ([]byte, error) { return w.readRecord() }
func (w *PacketQUIC) WritePacket(p []byte) error {
	src, dst, ok := packetAddresses(p)
	if !ok || !w.local.Allows(src) || !w.remote.Allows(dst) {
		return errors.New("packet outside QUIC address contract")
	}
	return w.send(0, p)
}
