package access

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"stunturn/internal/model"
)

const dnsQueryLimit = 4096

// DNSClient has no physical-network dialer or resolver fallback. Its only
// upstream path is the existing binding's authorized DialFlow implementation.
type DNSClient struct {
	Protocol string
	Config   model.DNSAccess
	Dial     func(context.Context, string, string) (net.Conn, error)
	Roots    *x509.CertPool
	// Observe must finish any required routing updates before an answer becomes
	// visible. It receives parsed, correlated answers, never unrelated replies.
	Observe func(context.Context, dnsmessage.Question, *dnsmessage.Message) error
}

func dnsQuestion(b []byte) (dnsmessage.Message, error) {
	var q dnsmessage.Message
	if len(b) > dnsQueryLimit || q.Unpack(b) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET || len(q.Answers) != 0 || len(q.Authorities) != 0 {
		return q, errors.New("invalid recursive DNS question")
	}
	if q.Questions[0].Type == dnsmessage.TypeAXFR || q.Questions[0].Type == dnsmessage.Type(251) {
		return q, errors.New("DNS zone transfer unsupported")
	}
	return q, nil
}
func (d *DNSClient) Exchange(parent context.Context, query []byte) ([]byte, error) {
	q, err := dnsQuestion(query)
	if err != nil {
		return nil, err
	}
	if err = model.ValidateDNSAccess(d.Protocol, &d.Config); err != nil {
		return nil, err
	}
	if d.Dial == nil {
		return nil, errors.New("authorized DNS upstream unavailable")
	}
	if len(d.Config.Routes) > 0 && d.Observe == nil {
		return nil, errors.New("required DNS routing observer unavailable")
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	c, err := d.Dial(ctx, "tcp", d.Config.Upstream)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	raw := c
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if d.Protocol == "tls" {
		name := d.Config.ServerName
		if name == "" {
			name = netip.MustParseAddrPort(d.Config.Upstream).Addr().String()
		}
		secure := tls.Client(c, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name, RootCAs: d.Roots})
		if err = secure.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		c = secure
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	copy(frame[2:], query)
	if _, err = io.Copy(c, bytes.NewReader(frame)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err = io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 {
		return nil, errors.New("short DNS response")
	}
	b := make([]byte, n)
	if _, err = io.ReadFull(c, b); err != nil {
		return nil, err
	}
	var reply dnsmessage.Message
	if reply.Unpack(b) != nil || !reply.Response || reply.ID != q.ID || reply.OpCode != q.OpCode || len(reply.Questions) != 1 || reply.Questions[0].Type != q.Questions[0].Type || reply.Questions[0].Class != q.Questions[0].Class || !strings.EqualFold(reply.Questions[0].Name.String(), q.Questions[0].Name.String()) {
		return nil, errors.New("uncorrelated DNS response")
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if d.Observe != nil {
		if err = d.Observe(ctx, q.Questions[0], &reply); err != nil {
			return nil, err
		}
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	// This forwarder does not independently validate DNSSEC signatures.
	reply.AuthenticData = false
	b, err = reply.Pack()
	if err == nil && len(b) > 65535 {
		return nil, errors.New("DNS response exceeds stream frame")
	}
	return b, err
}

func dnsFailure(query []byte) []byte {
	q, err := dnsQuestion(query)
	if err != nil {
		return nil
	}
	r := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: q.RecursionDesired, RCode: dnsmessage.RCodeServerFailure}, Questions: q.Questions}
	b, _ := r.Pack()
	return b
}
func (d *DNSClient) reply(ctx context.Context, q []byte) []byte {
	b, err := d.Exchange(ctx, q)
	if err != nil {
		return dnsFailure(q)
	}
	return b
}
func (d *DNSClient) HandleTCP(ctx context.Context, c net.Conn) {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	for i := 0; i < 64; i++ {
		if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
			return
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n < 12 || n > dnsQueryLimit {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		b := d.reply(ctx, q)
		if len(b) == 0 || ctx.Err() != nil {
			return
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(b)))
		if _, err := io.Copy(c, bytes.NewReader(append(size[:], b...))); err != nil {
			return
		}
	}
}

func dnsUDPReply(query, reply []byte) []byte {
	limit := 512
	var q dnsmessage.Message
	if q.Unpack(query) == nil {
		for _, r := range q.Additionals {
			if r.Header.Type == dnsmessage.TypeOPT {
				limit = min(1232, max(512, int(r.Header.Class)))
				break
			}
		}
	}
	if len(reply) <= limit {
		return reply
	}
	var r dnsmessage.Message
	if r.Unpack(reply) != nil {
		return nil
	}
	r.Truncated = true
	r.Answers = nil
	r.Authorities = nil
	r.Additionals = nil
	b, _ := r.Pack()
	return b
}

// ServeUDP uses a bounded number of independent exchanges. The owning binding
// opens both listeners before publishing readiness and cancels both on revoke.
func (d *DNSClient) ServeUDP(ctx context.Context, c net.PacketConn) error {
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	slots := make(chan struct{}, 16)
	buf := make([]byte, dnsQueryLimit+1)
	for {
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		if n > dnsQueryLimit {
			continue
		}
		q := bytes.Clone(buf[:n])
		if _, err = dnsQuestion(q); err != nil {
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			c.WriteTo(dnsFailure(q), peer)
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			b := dnsUDPReply(q, d.reply(ctx, q))
			if len(b) > 0 && ctx.Err() == nil {
				c.WriteTo(b, peer)
			}
		}()
	}
}
