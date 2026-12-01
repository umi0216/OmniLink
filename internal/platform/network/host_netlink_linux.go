//go:build linux

package network

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
	"net"
	"time"
)

// MAC and numeric group are accepted atomically by RTM_NEWLINK, unlike alias.
// The random transaction token identifies an interrupted creation before the
// human-readable alias is set. Never recover a link by its name alone.
func hostLinkIdentity(token string) (net.HardwareAddr, uint32) {
	h := sha256.Sum256([]byte("omnilink-host-link:" + token))
	h[0] = (h[0] & 0xfc) | 2
	group := (binary.BigEndian.Uint32(h[6:10]) & 0x7fffffff) | 0x40000000
	return net.HardwareAddr(h[:6]), group
}
func createHostLink(parent context.Context, s HostSpec, token string) error {
	mac, group := hostLinkIdentity(token)
	attrs := []netlink.Attribute{{Type: unix.IFLA_ADDRESS, Data: mac}, {Type: unix.IFLA_GROUP, Data: binary.NativeEndian.AppendUint32(nil, group)}, {Type: unix.IFLA_IFNAME, Data: append([]byte(s.Name), 0)}, {Type: unix.IFLA_IFALIAS, Data: append([]byte(tag(token)), 0)}, {Type: unix.IFLA_MTU, Data: binary.NativeEndian.AppendUint32(nil, uint32(s.MTU))}}
	info := []netlink.Attribute{{Type: unix.IFLA_INFO_KIND, Data: append([]byte(s.Kind), 0)}}
	if s.Kind == "vlan" {
		p, e := net.InterfaceByName(s.Parent)
		if e != nil {
			return e
		}
		attrs = append(attrs, netlink.Attribute{Type: unix.IFLA_LINK, Data: binary.NativeEndian.AppendUint32(nil, uint32(p.Index))})
		data, e := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.IFLA_VLAN_ID, Data: binary.NativeEndian.AppendUint16(nil, uint16(s.VLAN))}})
		if e != nil {
			return e
		}
		info = append(info, netlink.Attribute{Type: unix.IFLA_INFO_DATA | unix.NLA_F_NESTED, Data: data})
	}
	nested, e := netlink.MarshalAttributes(info)
	if e != nil {
		return e
	}
	attrs = append(attrs, netlink.Attribute{Type: unix.IFLA_LINKINFO | unix.NLA_F_NESTED, Data: nested})
	wire, e := netlink.MarshalAttributes(attrs)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	c, e := netlink.Dial(unix.NETLINK_ROUTE, nil)
	if e != nil {
		return e
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if e = c.SetDeadline(deadline); e != nil {
		return e
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	_, e = c.Execute(netlink.Message{Header: netlink.Header{Type: unix.RTM_NEWLINK, Flags: netlink.Request | netlink.Acknowledge | netlink.Create | netlink.Excl}, Data: append(make([]byte, unix.SizeofIfInfomsg), wire...)})
	return e
}
