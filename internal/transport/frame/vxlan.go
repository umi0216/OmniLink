package frame

import "errors"

// RFC 7348 I flag only, reserved bytes zero, exact configured VNI. The caller
// must provide an authenticated carrier and separately enforce frame authority.
func EncodeVXLAN(f []byte, vni uint32) ([]byte, error) {
	if _, ok := Parse(f); !ok || vni == 0 || vni > 0xffffff {
		return nil, errors.New("invalid VXLAN frame")
	}
	b := make([]byte, 8+len(f))
	b[0] = 8
	b[4] = byte(vni >> 16)
	b[5] = byte(vni >> 8)
	b[6] = byte(vni)
	copy(b[8:], f)
	return b, nil
}
func DecodeVXLAN(b []byte, vni uint32) ([]byte, bool) {
	if len(b) < 22 || len(b) > 8+MaxFrame || vni == 0 || vni > 0xffffff || b[0] != 8 || b[1] != 0 || b[2] != 0 || b[3] != 0 || b[7] != 0 || uint32(b[4])<<16|uint32(b[5])<<8|uint32(b[6]) != vni {
		return nil, false
	}
	_, ok := Parse(b[8:])
	return b[8:], ok
}
