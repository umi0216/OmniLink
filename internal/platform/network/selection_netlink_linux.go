//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/socket"
	"golang.org/x/sys/unix"
)

// Destination selection must not hijack sockets with an existing physical
// source. IPv4 initially matches only unspecified source. IPv6 requires
// FIB_RULE_FIND_SADDR with the owned preferred source: plain `from ::/128`
// never selects an address for a new IPv6 socket. iproute2's JSON omits this
// flag, so these internal rules use exact rtnetlink encoding and inspection.
func selectedRuleWire(r Resource) ([]byte, error) {
	s, err := spec[RuleSpec](r)
	if err != nil {
		return nil, err
	}
	d, err := netip.ParsePrefix(s.Destination)
	if err != nil {
		return nil, err
	}
	source, err := netip.ParsePrefix(s.Source)
	if err != nil || source.Addr().Is6() != d.Addr().Is6() {
		return nil, errors.New("invalid selected source")
	}
	header := make([]byte, 12)
	header[0] = unix.AF_INET
	header[1] = byte(d.Bits())
	header[2] = byte(source.Bits())
	header[7] = unix.FR_ACT_TO_TBL
	if d.Addr().Is6() {
		header[0] = unix.AF_INET6
		binary.NativeEndian.PutUint32(header[8:], unix.FIB_RULE_FIND_SADDR)
	}
	u32 := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
	attrs := []netlink.Attribute{{Type: unix.FRA_DST, Data: d.Addr().AsSlice()}, {Type: unix.FRA_SRC, Data: source.Addr().AsSlice()}, {Type: unix.FRA_IIFNAME, Data: []byte("lo\x00")}, {Type: unix.FRA_PRIORITY, Data: u32(uint32(s.Priority))}, {Type: unix.FRA_TABLE, Data: u32(uint32(s.Table))}, {Type: unix.FRA_PROTOCOL, Data: []byte{242}}}
	if s.UID != nil {
		attrs = append(attrs, netlink.Attribute{Type: unix.FRA_UID_RANGE, Data: append(u32(*s.UID), u32(*s.UID)...)})
	}
	b, err := netlink.MarshalAttributes(attrs)
	if err != nil {
		return nil, err
	}
	return append(header, b...), nil
}
func (l *Linux) writeSelectedRule(parent context.Context, r Resource, remove bool) error {
	wire, err := selectedRuleWire(r)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	c, err := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if err != nil {
		return err
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	kind := netlink.HeaderType(unix.RTM_NEWRULE)
	flags := netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl
	if remove {
		kind = unix.RTM_DELRULE
		flags = netlink.Request | netlink.Acknowledge
	}
	_, err = c.Execute(netlink.Message{Header: netlink.Header{Type: kind, Flags: flags}, Data: wire})
	if remove && errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

func selectedRuleMatches(want, got []byte) bool {
	if len(want) < 12 || len(got) < 12 {
		return false
	}
	// Extended table ID is authoritative. The kernel emits COMPAT (252) in the
	// one-byte header for these private table numbers.
	for i := 0; i < 12; i++ {
		if i == 4 {
			if got[i] != 0 && got[i] != 252 {
				return false
			}
			continue
		}
		if want[i] != got[i] {
			return false
		}
	}
	wa, err := netlink.UnmarshalAttributes(want[12:])
	if err != nil {
		return false
	}
	ga, err := netlink.UnmarshalAttributes(got[12:])
	if err != nil {
		return false
	}
	expected := map[uint16][]byte{}
	for _, a := range wa {
		expected[a.Type] = a.Data
	}
	seen := map[uint16]bool{}
	for _, a := range ga {
		if seen[a.Type] {
			return false
		}
		seen[a.Type] = true
		if a.Type == unix.FRA_SUPPRESS_PREFIXLEN && bytes.Equal(a.Data, []byte{255, 255, 255, 255}) {
			continue
		}
		if !bytes.Equal(expected[a.Type], a.Data) {
			return false
		}
		if _, ok := expected[a.Type]; !ok {
			return false
		}
		delete(expected, a.Type)
	}
	return len(expected) == 0
}

func (l *Linux) inspectSelectedRule(parent context.Context, r Resource, complete bool) (bool, error) {
	s, err := spec[RuleSpec](r)
	if err != nil {
		return false, err
	}
	want, err := selectedRuleWire(r)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	count := 0
	err = walkRules(ctx, func(raw []byte) error {
		if len(raw) < 12 {
			return errors.New("truncated rule header")
		}
		attrs, err := netlink.UnmarshalAttributes(raw[12:])
		if err != nil {
			return err
		}
		matches := false
		for _, a := range attrs {
			if a.Type == unix.FRA_PRIORITY {
				if len(a.Data) != 4 {
					return errors.New("invalid rule priority")
				}
				if int(binary.NativeEndian.Uint32(a.Data)) == s.Priority {
					matches = true
				}
			}
		}
		if !matches {
			return nil
		}
		count++
		if count > 1 || !selectedRuleMatches(want, raw) {
			return errors.New("selected rule contains external changes")
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	if complete && count != 1 {
		return false, errors.New("selected rule missing")
	}
	return count == 1, nil
}

// Bound enumeration independently of the number of unrelated host rules.
func walkRules(ctx context.Context, visit func([]byte) error) error {
	c, err := socket.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE, "omnilink-selected-rules", nil)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.Bind(&unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	msg := netlink.Message{Header: netlink.Header{Length: 28, Type: unix.RTM_GETRULE, Flags: netlink.Request | netlink.Dump, Sequence: 1}, Data: make([]byte, 12)}
	b, err := msg.MarshalBinary()
	if err != nil {
		return err
	}
	if err = c.Sendto(ctx, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buffer := make([]byte, 64<<10)
	total, count := 0, 0
	for {
		n, _, flags, from, err := c.Recvmsg(ctx, buffer, nil, 0)
		if err != nil {
			return err
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return errors.New("invalid or truncated routing rule dump")
		}
		total += n
		if total > 8<<20 {
			return errors.New("routing rule dump byte limit")
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return err
		}
		for _, m := range messages {
			if m.Header.Seq != 1 || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return errors.New("routing rules changed during enumeration")
			}
			if m.Header.Type == unix.NLMSG_ERROR || m.Header.Type == unix.NLMSG_DONE {
				if m.Header.Type == unix.NLMSG_ERROR && len(m.Data) < 4 {
					return errors.New("truncated routing dump error")
				}
				if len(m.Data) >= 4 {
					code := int32(binary.NativeEndian.Uint32(m.Data))
					if code != 0 {
						return syscall.Errno(-code)
					}
				}
				if m.Header.Type == unix.NLMSG_DONE {
					return nil
				}
				continue
			}
			count++
			if count > 65536 || m.Header.Type != unix.RTM_NEWRULE {
				return errors.New("invalid or excessive routing rules")
			}
			if err = visit(m.Data); err != nil {
				return err
			}
		}
	}
}
