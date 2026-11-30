package connectivity

import (
	"context"
	"errors"
	"io"
	"stunturn/internal/transport/frame"
)

const frameQUICALPN = "omnilink-frame-vxlan/1"

// FrameQUIC carries a bounded, exact VNI VXLAN frame inside mutually pinned
// QUIC. VNI is segmentation, never authentication. This opens no VXLAN listener.
type FrameQUIC struct {
	*quicRecords
	vni     uint32
	permit  func([]byte, bool) bool
	current func() error
}

func NewFrameQUIC(ctx context.Context, raw io.ReadWriteCloser, key *QUICKey, remote string, provider bool, vni uint32, permit func([]byte, bool) bool, current func() error) (*FrameQUIC, error) {
	if vni == 0 || vni > 0xffffff || permit == nil || current == nil {
		return nil, errors.New("frame domain and live policy required")
	}
	records, e := newQUICRecords(ctx, raw, key, remote, provider, frameQUICALPN, 22, frame.MaxFrame+8, func(p []byte) bool {
		f, ok := frame.DecodeVXLAN(p, vni)
		return ok && permit(f, false)
	})
	if e != nil {
		return nil, e
	}
	return &FrameQUIC{records, vni, permit, current}, nil
}
func (w *FrameQUIC) ReadFrame() ([]byte, error) {
	for {
		p, e := w.readRecord()
		if e != nil {
			return nil, e
		}
		f, ok := frame.DecodeVXLAN(p, w.vni)
		if e := w.current(); e != nil {
			return nil, e
		}
		if ok {
			return f, nil
		}
	}
}
func (w *FrameQUIC) WriteFrame(f []byte) error {
	if e := w.current(); e != nil {
		return e
	}
	if !w.permit(f, true) {
		return errors.New("frame access denied")
	}
	p, e := frame.EncodeVXLAN(f, w.vni)
	if e != nil {
		return e
	}
	return w.send(0, p)
}
