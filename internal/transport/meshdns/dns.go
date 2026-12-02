package meshdns

import (
	"context"
	"encoding/binary"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type Resolver func(string) []netip.Addr

func DNSReply(query []byte, lookup Resolver) []byte {
	var q dnsmessage.Message
	if len(query) > 4096 || q.Unpack(query) != nil || q.Response || len(q.Questions) != 1 {
		return nil
	}
	question := q.Questions[0]
	name := strings.ToLower(question.Name.String())
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, Authoritative: true, RecursionDesired: q.RecursionDesired}, Questions: q.Questions}
	if question.Class != dnsmessage.ClassINET || !strings.HasSuffix(name, ".mesh.") {
		reply.RCode = dnsmessage.RCodeRefused
	} else {
		addresses := lookup(name)
		if len(addresses) == 0 {
			reply.RCode = dnsmessage.RCodeNameError
		}
		for _, a := range addresses {
			if len(reply.Answers) >= 16 {
				break
			}
			h := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 1}
			if a.Is4() && question.Type == dnsmessage.TypeA {
				h.Type = dnsmessage.TypeA
				reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
			} else if a.Is6() && !a.Is4In6() && question.Type == dnsmessage.TypeAAAA {
				h.Type = dnsmessage.TypeAAAA
				reply.Answers = append(reply.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
			}
		}
	}
	b, _ := reply.Pack()
	return b
}
func ServeDNS(ctx context.Context, address string, lookup Resolver) error {
	return ServeDNSReady(ctx, address, lookup, nil)
}

// ServeDNSReady announces readiness only after both UDP and TCP listeners are
// bound. The callback must not block; listener failures are returned normally.
func ServeDNSReady(ctx context.Context, address string, lookup Resolver, ready func()) error {
	h, _, err := net.SplitHostPort(address)
	if err != nil || h != "127.0.0.1" && h != "::1" {
		return errors.New("Mesh DNS must bind loopback")
	}
	udp, err := net.ListenPacket("udp", address)
	if err != nil {
		return err
	}
	defer udp.Close()
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer tcp.Close()
	if ready != nil {
		ready()
	}
	stop := context.AfterFunc(ctx, func() { udp.Close(); tcp.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer func() { udp.Close(); tcp.Close(); workers.Wait() }()
	slots := make(chan struct{}, 16)
	workers.Add(1)
	go func() {
		defer workers.Done()
		buf := make([]byte, 4097)
		for {
			n, peer, e := udp.ReadFrom(buf)
			if e != nil {
				return
			}
			if n > 4096 {
				continue
			}
			b := DNSReply(buf[:n], lookup)
			if len(b) > 512 {
				var truncated dnsmessage.Message
				if truncated.Unpack(b) == nil {
					truncated.Truncated = true
					truncated.Answers = nil
					b, _ = truncated.Pack()
				}
			}
			if len(b) > 0 {
				udp.WriteTo(b, peer)
			}
		}
	}()
	for {
		c, e := tcp.Accept()
		if e != nil {
			return e
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { c.Close() })
			defer stop()
			for {
				c.SetDeadline(time.Now().Add(5 * time.Second))
				var size [2]byte
				if _, e := io.ReadFull(c, size[:]); e != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(size[:]))
				if n > 4096 {
					return
				}
				b := make([]byte, n)
				if _, e := io.ReadFull(c, b); e != nil {
					return
				}
				reply := DNSReply(b, lookup)
				if len(reply) == 0 {
					return
				}
				binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
				if _, e := c.Write(append(size[:], reply...)); e != nil {
					return
				}
			}
		}()
	}
}
