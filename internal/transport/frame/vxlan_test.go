package frame

import (
	"bytes"
	"testing"
)

func TestVXLANExactSegment(t *testing.T) {
	f := make([]byte, MaxFrame)
	copy(f[:6], []byte{2, 0, 0, 0, 0, 2})
	copy(f[6:12], []byte{2, 0, 0, 0, 0, 1})
	f[12] = 8
	b, e := EncodeVXLAN(f, 0xabcdef)
	if e != nil {
		t.Fatal(e)
	}
	got, ok := DecodeVXLAN(b, 0xabcdef)
	if !ok || !bytes.Equal(got, f) {
		t.Fatal("frame changed")
	}
	if _, ok = DecodeVXLAN(b, 0xabcdee); ok {
		t.Fatal("cross segment accepted")
	}
	for _, i := range []int{0, 1, 2, 3, 7} {
		bad := bytes.Clone(b)
		bad[i] ^= 1
		if _, ok = DecodeVXLAN(bad, 0xabcdef); ok {
			t.Fatalf("reserved bit %d", i)
		}
	}
	for _, n := range []int{0, 7, 21, 8 + MaxFrame + 1} {
		bad := make([]byte, n)
		copy(bad, b)
		if _, ok = DecodeVXLAN(bad, 0xabcdef); ok {
			t.Fatal("invalid size accepted")
		}
	}
}
