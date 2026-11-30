//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/socket"
	"github.com/ti-mo/conntrack"
	"github.com/ti-mo/netfilter"
	"golang.org/x/sys/unix"
)

// Flow cleanup never uses a flush/filter-delete: older kernels can ignore
// unsupported filters. A private 128-bit label selects candidates, followed by
// an exact tuple/zone/ID deletion. User conntrack marks are not touched.
type ownedConntrackFlow struct {
	flow       conntrack.Flow
	family     netfilter.ProtoFamily
	attributes []netlink.Attribute
}

func decodeOwnedConntrack(m netlink.Message, label []byte) (*ownedConntrackFlow, error) {
	var event conntrack.Event
	if err := event.Unmarshal(m); err != nil {
		return nil, err
	}
	if event.Flow == nil || !bytes.Equal(event.Flow.Labels, label) {
		return nil, nil
	}
	if event.Flow.ID == 0 {
		return nil, errors.New("owned conntrack entry lacks an identity fence")
	}
	attrs, err := netlink.UnmarshalAttributes(m.Data[4:])
	if err != nil {
		return nil, err
	}
	owned := &ownedConntrackFlow{flow: *event.Flow, family: netfilter.ProtoFamily(m.Data[0])}
	// The dump receiver reuses its datagram buffer. Retain independent identity
	// bytes until the complete dump has been validated and deletion can begin.
	owned.flow.Labels = bytes.Clone(event.Flow.Labels)
	var tuple, id bool
	for _, a := range attrs {
		a.Data = bytes.Clone(a.Data)
		switch a.Type & 0x3fff {
		case 1:
			tuple = true
			owned.attributes = append(owned.attributes, a) // CTA_TUPLE_ORIG
		case 12:
			id = true
			owned.attributes = append(owned.attributes, a) // CTA_ID
		case 18:
			owned.attributes = append(owned.attributes, a) // CTA_ZONE
		}
	}
	if !tuple || !id {
		return nil, errors.New("owned conntrack entry missing tuple or ID")
	}
	return owned, nil
}

// Read a dump datagram-by-datagram with fixed memory and total work bounds.
// netlink.Conn.Receive assembles the whole multipart dump and is intentionally
// not used here. No entries are deleted when a dump is incomplete/inconsistent.
func dumpOwnedConntrack(ctx context.Context, label []byte) ([]ownedConntrackFlow, error) {
	if len(label) != 16 || bytes.Equal(label, make([]byte, 16)) {
		return nil, errors.New("invalid conntrack ownership label")
	}
	c, err := socket.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_NETFILTER, "omnilink-owned-conntrack", nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	if err = c.Bind(&unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	request, err := netfilter.MarshalNetlink(netfilter.Header{SubsystemID: netfilter.NFSubsysCTNetlink, MessageType: 1, Family: netfilter.ProtoUnspec, Flags: netlink.Request | netlink.Dump}, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Sequence = 1
	request.Header.Length = uint32(16 + len(request.Data))
	wire, err := request.MarshalBinary()
	if err != nil {
		return nil, err
	}
	if err = c.Sendto(ctx, wire, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	buffer := make([]byte, 64<<10)
	var out []ownedConntrackFlow
	count, total := 0, 0
	for {
		n, _, flags, from, err := c.Recvmsg(ctx, buffer, nil, 0)
		if err != nil {
			return nil, err
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || flags&unix.MSG_TRUNC != 0 {
			return nil, errors.New("invalid or truncated conntrack dump")
		}
		total += n
		if total > 64<<20 {
			return nil, errors.New("conntrack dump byte limit")
		}
		messages, err := syscall.ParseNetlinkMessage(buffer[:n])
		if err != nil {
			return nil, err
		}
		for _, raw := range messages {
			h := raw.Header
			if h.Seq != 1 || h.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return nil, errors.New("conntrack dump changed during enumeration")
			}
			if h.Type == unix.NLMSG_ERROR || h.Type == unix.NLMSG_DONE {
				if h.Type == unix.NLMSG_ERROR && len(raw.Data) < 4 {
					return nil, errors.New("truncated conntrack dump error")
				}
				if len(raw.Data) >= 4 {
					code := int32(binary.NativeEndian.Uint32(raw.Data))
					if code != 0 {
						return nil, syscall.Errno(-code)
					}
				}
				if h.Type == unix.NLMSG_DONE {
					return out, nil
				}
				continue
			}
			count++
			if count > 131072 {
				return nil, errors.New("conntrack dump entry limit")
			}
			m := netlink.Message{Header: netlink.Header{Length: h.Len, Type: netlink.HeaderType(h.Type), Flags: netlink.HeaderFlags(h.Flags), Sequence: h.Seq, PID: h.Pid}, Data: raw.Data}
			owned, err := decodeOwnedConntrack(m, label)
			if err != nil {
				return nil, err
			}
			if owned != nil {
				if len(out) >= 8192 {
					return nil, errors.New("owned conntrack entry limit")
				}
				out = append(out, *owned)
			}
		}
	}
}

func conntrackExactMessage(f ownedConntrackFlow, kind netfilter.MessageType) (netlink.Message, error) {
	attrs, err := netlink.MarshalAttributes(f.attributes)
	if err != nil {
		return netlink.Message{}, err
	}
	// Attributes are copied verbatim from the kernel, including the original
	// tuple's nested family/protocol/zone and the big-endian CTA_ID fence.
	msg, err := netfilter.MarshalNetlink(netfilter.Header{SubsystemID: netfilter.NFSubsysCTNetlink, MessageType: kind, Family: f.family, Flags: netlink.Request | netlink.Acknowledge}, nil)
	msg.Data = append(msg.Data, attrs...)
	return msg, err
}

func deleteOwnedConntrack(ctx context.Context, label []byte, allowed func(conntrack.Flow) bool) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := netfilter.Dial(nil)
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
	// Re-enumerate after exact deletions: packets already in the kernel before
	// quiescing may finish conntrack confirmation while the first dump runs.
	// Never mark recovery complete if owned mappings keep reappearing.
	quiet := 0
	for pass := 0; pass < 8; pass++ {
		flows, err := dumpOwnedConntrack(ctx, label)
		if err != nil {
			return err
		}
		if len(flows) == 0 {
			quiet++
			if quiet == 2 {
				return nil
			}
			timer := time.NewTimer(20 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		quiet = 0
		for _, f := range flows {
			if !allowed(f.flow) {
				return errors.New("owned conntrack tuple is outside the saved authorization")
			}
		}
		for _, f := range flows {
			get, err := conntrackExactMessage(f, 1)
			if err != nil {
				return err
			}
			current, err := c.Query(get)
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if err != nil {
				return err
			}
			var found *ownedConntrackFlow
			for _, message := range current {
				if message.Header.Type == netlink.Error && len(message.Data) >= 4 && binary.NativeEndian.Uint32(message.Data) == 0 {
					continue // a successful ACK may accompany the flow reply
				}
				if found != nil {
					return errors.New("unexpected exact conntrack lookup")
				}
				found, err = decodeOwnedConntrack(message, label)
				if err != nil {
					return err
				}
			}
			if found == nil || found.flow.ID != f.flow.ID {
				return errors.New("conntrack ownership changed before cleanup")
			}
			if !allowed(found.flow) {
				return errors.New("conntrack scope changed before cleanup")
			}
			message, err := conntrackExactMessage(f, 2)
			if err != nil {
				return err
			}
			_, err = c.Query(message)
			if err != nil && !errors.Is(err, unix.ENOENT) {
				return fmt.Errorf("remove exact owned connection: %w", err)
			}
		}
	}
	return errors.New("owned conntrack mappings did not drain")
}
