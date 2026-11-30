//go:build linux

package network

import (
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureProtectsInboundManagement(t *testing.T) {
	rows, err := parseCaptureSockets([]byte("header\n 0: 00000000:0016 00000000:0000 0A 0:0 00:0 0 0 0 123\n 1: 016412C6:0016 096412C6:C350 01 0:0 00:0 0 0 0 124\n"))
	if err != nil || len(rows) != 2 || rows[1].remote.String() != "198.18.100.9:50000" {
		t.Fatal(rows, err)
	}
	c := &CaptureSpec{}
	if checkCapturePeers(c, rows, 165535) == nil {
		t.Fatal("existing inbound connection not protected")
	}
	c.Bypass = []string{"198.18.100.9/32"}
	if err = checkCapturePeers(c, rows, 165535); err != nil {
		t.Fatal(err)
	}
	rows[1].remote = netip.MustParseAddrPort("198.18.100.10:50000")
	if checkCapturePeers(c, rows, 165535) == nil {
		t.Fatal("new inbound peer did not invalidate preview")
	}
	uid := uint32(1001)
	c.UID = &uid
	if err = checkCapturePeers(c, rows, 165535); err != nil {
		t.Fatal("unselected root management captured", err)
	}
	c.UID = nil
	rows[1].uid = 165535
	if err = checkCapturePeers(c, rows, 165535); err != nil {
		t.Fatal("service connection needs redundant bypass", err)
	}
	rows[1].uid = 0
	rows[1].local = netip.MustParseAddrPort("198.18.100.1:40000")
	if err = checkCapturePeers(c, rows, 165535); err != nil {
		t.Fatal("outbound traffic mistaken for management", err)
	}
}

func TestNetworkReadyNotification(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	if err := notifyNetworkReady(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "notify")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err = notifyNetworkReady(); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 256)
	n, _, err := c.ReadFromUnix(b)
	if err != nil || string(b[:n]) != "READY=1\nSTATUS=Owned network safety restored" {
		t.Fatal(string(b[:n]), err)
	}
}
