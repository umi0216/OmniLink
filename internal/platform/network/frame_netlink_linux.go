//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"time"
)

// nft 1.0.x omits base-chain devices from JSON. Read the authoritative hook
// attributes instead of accepting an unverified interface binding.
func frameChainDevice(parent context.Context, table, chain string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	c, e := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if e != nil {
		return "", e
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if e = c.SetDeadline(deadline); e != nil {
		return "", e
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	attrs, e := netlink.MarshalAttributes([]netlink.Attribute{{Type: 1, Data: append([]byte(table), 0)}, {Type: 3, Data: append([]byte(chain), 0)}})
	if e != nil {
		return "", e
	}
	replies, e := c.Execute(netlink.Message{Header: netlink.Header{Type: unix.NFNL_SUBSYS_NFTABLES<<8 | 4, Flags: netlink.Request}, Data: append([]byte{5, 0, 0, 0}, attrs...)})
	if e != nil {
		return "", e
	}
	if len(replies) != 1 {
		return "", errors.New("unexpected frame hook response")
	}
	device, e := frameHookDevice(replies[0].Data, table, chain)
	if e != nil {
		return "", fmt.Errorf("%w: %x", e, replies[0].Data)
	}
	return device, nil
}
func frameHookDevice(data []byte, table, chain string) (string, error) {
	bad := errors.New("invalid frame hook ownership")
	if len(data) < 4 || data[0] != 5 {
		return "", bad
	}
	attrs, e := netlink.UnmarshalAttributes(data[4:])
	if e != nil {
		return "", e
	}
	var gotTable, gotChain string
	var hook []byte
	for _, a := range attrs {
		switch a.Type & 0x3fff {
		case 1:
			gotTable = string(bytes.TrimSuffix(a.Data, []byte{0}))
		case 3:
			gotChain = string(bytes.TrimSuffix(a.Data, []byte{0}))
		case 4:
			if hook != nil {
				return "", bad
			}
			hook = a.Data
		}
	}
	if gotTable != table || gotChain != chain || hook == nil {
		return "", bad
	}
	fields, e := netlink.UnmarshalAttributes(hook)
	if e != nil {
		return "", e
	}
	var device string
	var devices []string
	seenSingle, seenList := false, false
	for _, a := range fields {
		switch a.Type & 0x3fff {
		case 3:
			if seenSingle {
				return "", bad
			}
			seenSingle = true
			device = string(bytes.TrimSuffix(a.Data, []byte{0}))
		case 4:
			if seenList {
				return "", bad
			}
			seenList = true
			nested, e := netlink.UnmarshalAttributes(a.Data)
			if e != nil {
				return "", e
			}
			for _, d := range nested {
				if d.Type&0x3fff != 1 {
					return "", bad
				}
				devices = append(devices, string(bytes.TrimSuffix(d.Data, []byte{0})))
			}
		}
	}
	// Kernels may emit both the legacy device and the single-entry device list.
	// Only identical, exact one-device representations are equivalent.
	if seenList {
		if len(devices) != 1 || devices[0] == "" || (seenSingle && device != devices[0]) {
			return "", bad
		}
		device = devices[0]
	}
	if device == "" {
		return "", bad
	}
	return device, nil
}

func verifyFrameChainDevices(ctx context.Context, data []byte, table string, iface any) ([]byte, error) {
	expected, ok := iface.(string)
	if !ok {
		return nil, errors.New("invalid frame interface")
	}
	var doc map[string]json.RawMessage
	if e := json.Unmarshal(data, &doc); e != nil {
		return nil, e
	}
	var objects []map[string]json.RawMessage
	if e := json.Unmarshal(doc["nftables"], &objects); e != nil {
		return nil, e
	}
	for _, o := range objects {
		raw, ok := o["chain"]
		if !ok {
			continue
		}
		var chain map[string]any
		if e := json.Unmarshal(raw, &chain); e != nil {
			return nil, e
		}
		name, ok := chain["name"].(string)
		if !ok {
			return nil, errors.New("invalid frame chain")
		}
		device, e := frameChainDevice(ctx, table, name)
		if e != nil {
			return nil, e
		}
		if device != expected {
			return nil, errors.New("frame hook attached to another interface")
		}
		if old, present := chain["dev"]; present && old != device {
			return nil, errors.New("frame hook device mismatch")
		}
		chain["dev"] = device
		o["chain"], _ = json.Marshal(chain)
	}
	doc["nftables"], _ = json.Marshal(objects)
	return json.Marshal(doc)
}
