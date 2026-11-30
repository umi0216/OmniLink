//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"stunturn/internal/platform/tap"
	"testing"
	"time"
)

func TestInterfaceInitializationWaitsForMatchingCompletedEvent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	replies := []string{"IFINDEX=42\n", "IFINDEX=41\nUSEC_INITIALIZED=1\n", "IFINDEX=42\nUSEC_INITIALIZED=2\n"}
	calls := 0
	err := waitInterfaceInitialization(ctx, 42, func(context.Context) ([]byte, error) {
		calls++
		return []byte(replies[calls-1]), nil
	})
	if err != nil || calls != len(replies) {
		t.Fatal(calls, err)
	}
}

func TestInterfaceInitializationFailsClosedOnTimeout(t *testing.T) {
	for _, unavailable := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 70*time.Millisecond)
		err := waitInterfaceInitialization(ctx, 42, func(context.Context) ([]byte, error) {
			if unavailable {
				return nil, errors.New("device not in udev database")
			}
			return []byte("IFINDEX=42\n"), nil
		})
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	}
}

// Run explicitly on a udev host. It creates only a new unaddressed test TAP;
// existing interfaces fail the normal ownership/conflict checks.
func TestFrameInterfaceUdevRecreation(t *testing.T) {
	if os.Getenv("OMNILINK_FRAME_UDEV_TEST") != "1" {
		t.Skip("explicit host udev acceptance")
	}
	if _, err := os.Stat("/run/udev/control"); err != nil {
		t.Fatal(err)
	}
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	l := &Linux{uid: 65534, ip: ip}
	ctx := context.Background()
	iface := InterfaceSpec{Name: fmt.Sprintf("ol-qa%d", os.Getpid()), MTU: 1280, MAC: "02:00:00:00:7f:01"}
	resource := resourceSpec(t, TAP, "interface", iface)
	r := Request{Owner: Owner{Network: "udev-test", Node: "test", Binding: "test"}, Revision: "v1", Resources: []Resource{resource}}
	m, err := Open(filepath.Join(t.TempDir(), "journal"), l, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for i := 0; i < 20; i++ {
		s, err := m.Apply(ctx, txnPlan(t, m, r))
		if err != nil {
			t.Fatal(i, err)
		}
		if _, err = m.Confirm(ctx, r.Owner, s.Transaction); err != nil {
			t.Fatal(i, err)
		}
		dev, err := tap.Open(iface.Name)
		if err != nil {
			t.Fatal(i, err)
		}
		dev.Close()
		time.Sleep(150 * time.Millisecond)
		if err = l.Verify(ctx, r.Owner, s.Transaction, resource); err != nil {
			t.Fatal(i, err)
		}
		if _, err = m.Recover(ctx, r.Owner, s.Transaction); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err = net.InterfaceByName(iface.Name); err == nil {
		t.Fatal("test TAP leaked")
	}
}
