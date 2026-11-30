//go:build linux

package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// A newly created TAP emits an add event before its authorized MAC can be set.
// Wait for the host's default link policy first, while the device is still
// ephemeral. Otherwise udev can overwrite the MAC after our ownership check.
// This never changes udev rules or repairs an already configured interface.
func initializeInterface(ctx context.Context, name string) error {
	if _, err := os.Stat("/run/udev/control"); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return err
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if errors.Is(err, os.ErrPermission) {
		// A rootless user/net namespace cannot inspect the host namespace or
		// create interfaces there. Its bind-mounted udev socket is unrelated.
		mapping, readErr := os.ReadFile("/proc/self/uid_map")
		if readErr == nil && strings.Join(strings.Fields(string(mapping)), " ") != "0 0 4294967295" {
			return nil
		}
	}
	if err != nil {
		return err
	}
	// The host udev daemon cannot initialize devices in a private netns.
	if self != host {
		return nil
	}
	path, err := exec.LookPath("udevadm")
	if err != nil {
		return fmt.Errorf("udev is active but udevadm is unavailable: %w", err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return waitInterfaceInitialization(wait, iface.Index, func(ctx context.Context) ([]byte, error) {
		cmd := exec.CommandContext(ctx, path, "info", "--query=property", "--path=/sys/class/net/"+name)
		cmd.WaitDelay = 200 * time.Millisecond
		var out limitedOutput
		cmd.Stdout = &out
		err := cmd.Run()
		return out.Bytes(), err
	})
}

func waitInterfaceInitialization(ctx context.Context, index int, query func(context.Context) ([]byte, error)) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		raw, err := query(ctx)
		if err == nil {
			properties := map[string]string{}
			for line := range strings.SplitSeq(string(raw), "\n") {
				if key, value, ok := strings.Cut(line, "="); ok {
					properties[key] = value
				}
			}
			if properties["IFINDEX"] == strconv.Itoa(index) && properties["USEC_INITIALIZED"] != "" {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("network device initialization did not complete: %w", ctx.Err())
		case <-tick.C:
		}
	}
}
