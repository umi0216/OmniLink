//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
	"golang.org/x/sys/unix"
)

func TestExactOwnedConntrackNamespace(t *testing.T) {
	if os.Getenv("OMNILINK_TEST_CONNTRACK_NAMESPACE") != "1" {
		if err := exec.Command("unshare", "-Urn", "true").Run(); err != nil {
			t.Skip("network namespaces unavailable")
		}
		if _, err := exec.LookPath("nft"); err != nil {
			t.Skip("nft unavailable")
		}
		exe, _ := os.Executable()
		cmd := exec.Command("unshare", "-Urn", exe, "-test.run=^TestExactOwnedConntrackNamespace$", "-test.v")
		cmd.Env = append(os.Environ(), "OMNILINK_TEST_CONNTRACK_NAMESPACE=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		t.Log(string(output))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	l := &Linux{nft: "nft"}
	if _, err := l.nftRun(ctx, []byte("add table inet label_test\nadd chain inet label_test out { type filter hook output priority 0; }\nadd rule inet label_test out ct label set 4\n"), "-f", "-"); err != nil {
		t.Fatal(err)
	}
	c, err := conntrack.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ownedLabel := bytes.Repeat([]byte{0x52}, 16)
	foreignLabel := bytes.Repeat([]byte{0x31}, 16)
	var owned, foreign conntrack.Flow
	for i, label := range [][]byte{ownedLabel, foreignLabel} {
		f := conntrack.NewFlow(17, conntrack.StatusConfirmed, netip.MustParseAddr("198.18.1.1"), netip.MustParseAddr("198.19.1.1"), uint16(31000+i), 8080, 60, 0x1234)
		f.Labels = label
		if err = c.Create(f); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			owned = f
		} else {
			foreign = f
		}
	}
	found, err := dumpOwnedConntrack(ctx, ownedLabel)
	if err != nil || len(found) != 1 {
		t.Fatalf("dump %d %v", len(found), err)
	}
	if found[0].flow.Mark != 0x1234 {
		t.Fatal("user mark changed")
	}
	// A second datagram overwrites the receiver's buffer. The saved identity
	// used later for deletion must not alias that buffer.
	wire, err := conntrackExactMessage(found[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	// Read the full kernel response, including labels, for this regression.
	nl, err := netfilter.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	query, _ := conntrackExactMessage(found[0], 1)
	replies, err := nl.Query(query)
	nl.Close()
	if err != nil {
		t.Fatal(err)
	}
	var saved *ownedConntrackFlow
	for _, reply := range replies {
		if len(reply.Data) < 4 || reply.Data[0] != byte(found[0].family) {
			continue
		}
		saved, err = decodeOwnedConntrack(reply, ownedLabel)
		if err != nil || saved == nil {
			t.Fatalf("decode retained flow: %v", err)
		}
		clear(reply.Data)
		break
	}
	if saved == nil || !bytes.Equal(saved.flow.Labels, ownedLabel) {
		t.Fatal("retained label aliases datagram buffer")
	}
	retained, err := conntrackExactMessage(*saved, 0)
	if err != nil || !bytes.Equal(wire.Data, retained.Data) {
		t.Fatal("retained tuple/zone/ID aliases datagram buffer", err)
	}
	// Verify that the kernel actually rejects a stale ID, rather than merely
	// trusting a library Delete API which might omit CTA_ID when marshaling.
	wrong := found[0]
	wrong.attributes = append(wrong.attributes[:0:0], wrong.attributes...)
	for i, a := range wrong.attributes {
		if a.Type&0x3fff == 12 {
			wrong.attributes[i].Data = make([]byte, 4)
			binary.BigEndian.PutUint32(wrong.attributes[i].Data, found[0].flow.ID^1)
		}
	}
	nf, err := netfilter.Dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nf.Close()
	nf.SetDeadline(time.Now().Add(time.Second))
	msg, err := conntrackExactMessage(wrong, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nf.Query(msg); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("stale ID delete: %v", err)
	}
	if _, err = c.Get(owned); err != nil {
		t.Fatal("stale delete removed current flow", err)
	}
	if err = deleteOwnedConntrack(ctx, ownedLabel, func(conntrack.Flow) bool { return false }); err == nil {
		t.Fatal("unowned scope removed")
	}
	if _, err = c.Get(owned); err != nil {
		t.Fatal("scope failure removed flow")
	}
	if err = deleteOwnedConntrack(ctx, ownedLabel, func(f conntrack.Flow) bool { return f.TupleOrig == owned.TupleOrig }); err != nil {
		t.Fatal(err)
	}
	if _, err = c.Get(owned); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("owned flow retained: %v", err)
	}
	keep, err := c.Get(foreign)
	if err != nil || !bytes.Equal(keep.Labels, foreignLabel) || keep.Mark != 0x1234 {
		t.Fatal("foreign flow modified", err)
	}
	if err = deleteOwnedConntrack(ctx, ownedLabel, func(conntrack.Flow) bool { return true }); err != nil {
		t.Fatal("cleanup not idempotent", err)
	}
}
