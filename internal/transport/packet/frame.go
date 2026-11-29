package packet

import (
	"encoding/binary"
	"errors"
	"io"
)

func Read(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, e := io.ReadFull(r, size[:]); e != nil {
		return nil, e
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 20 {
		return nil, errors.New("invalid IP frame")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}

func Write(w io.Writer, b []byte) error {
	if len(b) < 20 || len(b) > 65535 {
		return errors.New("invalid IP frame")
	}
	frame := make([]byte, len(b)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(b)))
	copy(frame[2:], b)
	for len(frame) > 0 {
		n, e := w.Write(frame)
		if e != nil {
			return e
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}
