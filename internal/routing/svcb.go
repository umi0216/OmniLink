package routing

import (
	"errors"
	"net/netip"
	"sort"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Use the DNS library's typed RFC 9460 records. Preserve ALPN, ECH and
// unknown parameters; routing only inspects endpoint names and address hints.
type serviceRecord struct {
	priority uint16
	target   string
	hints    []netip.Addr
}

func parseServiceRecord(rr dnsmessage.Resource) (serviceRecord, error) {
	var s serviceRecord
	var b dnsmessage.SVCBResource
	switch v := rr.Body.(type) {
	case *dnsmessage.SVCBResource:
		if rr.Header.Type != dnsmessage.TypeSVCB {
			return s, errors.New("wrong service record type")
		}
		b = *v
	case *dnsmessage.HTTPSResource:
		if rr.Header.Type != dnsmessage.TypeHTTPS {
			return s, errors.New("wrong service record type")
		}
		b = v.SVCBResource
	default:
		return s, errors.New("invalid SVCB/HTTPS body")
	}
	s.priority = b.Priority
	s.target = "."
	if b.Target.String() != "." {
		var err error
		s.target, err = canonicalName(b.Target.String())
		if err != nil {
			return s, err
		}
	}
	previous := -1
	for _, param := range b.Params {
		key := int(param.Key)
		if key <= previous {
			return s, errors.New("unordered or duplicate service parameter")
		}
		previous = key
		if s.priority == 0 {
			continue
		}
		width := 0
		if param.Key == dnsmessage.SVCParamIPv4Hint {
			width = 4
		}
		if param.Key == dnsmessage.SVCParamIPv6Hint {
			width = 16
		}
		if width == 0 {
			continue
		}
		value := param.Value
		if len(value) == 0 || len(value)%width != 0 {
			return s, errors.New("invalid service address hint length")
		}
		for len(value) > 0 {
			a, _ := netip.AddrFromSlice(value[:width])
			value = value[width:]
			if a.Is4In6() || a.IsUnspecified() || a.IsMulticast() {
				return s, errors.New("unusable service address hint")
			}
			s.hints = append(s.hints, a)
		}
	}
	return s, nil
}

func serviceAddresses(q dnsmessage.Question, reply dnsmessage.Message, now time.Time) (DNSSelection, error) {
	name, _ := canonicalName(q.Name.String())
	result := DNSSelection{Name: name}
	if len(reply.Additionals) > 256 {
		return result, errors.New("too many service additional records")
	}
	ttl := uint32(MaxDNSTTL / time.Second)
	seen := map[string]bool{}
	addresses := map[netip.Addr]time.Time{}
	related := map[string]time.Time{}
	addRelated := func(n string, seconds uint32) error {
		if seconds == 0 {
			return errors.New("zero TTL service target")
		}
		until := now.Add(time.Duration(seconds) * time.Second)
		if old, ok := related[n]; !ok || until.Before(old) {
			related[n] = until
		}
		return nil
	}
	addIP := func(a netip.Addr, seconds uint32) error {
		if seconds == 0 {
			return errors.New("zero TTL service address")
		}
		until := now.Add(time.Duration(seconds) * time.Second)
		if old, ok := addresses[a]; !ok || until.Before(old) {
			addresses[a] = until
		}
		return nil
	}
	for depth := 0; depth <= 8; depth++ {
		if seen[name] {
			return result, errors.New("service alias loop")
		}
		seen[name] = true
		alias := ""
		cname := false
		type endpoint struct {
			s   serviceRecord
			ttl uint32
		}
		endpoints := []endpoint{}
		for _, rr := range reply.Answers {
			owner, e := canonicalName(rr.Header.Name.String())
			if e != nil || owner != name || rr.Header.Class != dnsmessage.ClassINET {
				continue
			}
			if rr.Header.Type == dnsmessage.TypeCNAME {
				body, ok := rr.Body.(*dnsmessage.CNAMEResource)
				if !ok {
					return result, errors.New("invalid service CNAME")
				}
				next, e := canonicalName(body.CNAME.String())
				if e != nil {
					return result, e
				}
				if alias != "" && (alias != next || !cname) {
					return result, errors.New("ambiguous service alias")
				}
				alias, cname = next, true
				ttl = min(ttl, rr.Header.TTL)
				continue
			}
			if rr.Header.Type != q.Type {
				continue
			}
			s, e := parseServiceRecord(rr)
			if e != nil {
				return result, e
			}
			if s.priority == 0 {
				if alias != "" && (alias != s.target || cname) {
					return result, errors.New("ambiguous service alias")
				}
				alias = s.target
				ttl = min(ttl, rr.Header.TTL)
			} else {
				endpoints = append(endpoints, endpoint{s, min(ttl, rr.Header.TTL)})
			}
		}
		if cname && len(endpoints) > 0 {
			return result, errors.New("CNAME owner also has service records")
		}
		if alias != "" {
			if alias == "." {
				return result, nil
			} // explicitly unavailable; no endpoint is published
			if depth == 8 {
				return result, errors.New("service alias depth limit")
			}
			if err := addRelated(alias, ttl); err != nil {
				return result, err
			}
			name = alias
			continue
		}
		for _, ep := range endpoints {
			target := ep.s.target
			if target == "." {
				target = name
			}
			if err := addRelated(target, ep.ttl); err != nil {
				return result, err
			}
			for _, a := range ep.s.hints {
				if err := addIP(a, ep.ttl); err != nil {
					return result, err
				}
			}
			// Only additional addresses for an actual service endpoint (or its
			// correlated CNAME chain) are eligible. Unrelated glue is ignored.
			for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
				n, e := dnsmessage.NewName(target + ".")
				if e != nil {
					return result, e
				}
				question := dnsmessage.Question{Name: n, Type: typ, Class: dnsmessage.ClassINET}
				additional := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{question}, Answers: reply.Additionals}
				got, e := DNSAddresses(question, additional, now)
				if e != nil {
					return result, e
				}
				limit := now.Add(time.Duration(ep.ttl) * time.Second)
				for _, a := range got.Addresses {
					until := a.Until
					if limit.Before(until) {
						until = limit
					}
					if old, ok := addresses[a.Address]; !ok || until.Before(old) {
						addresses[a.Address] = until
					}
				}
				for _, r := range got.Related {
					until := r.Until
					if limit.Before(until) {
						until = limit
					}
					if old, ok := related[r.Name]; !ok || until.Before(old) {
						related[r.Name] = until
					}
				}
			}
		}
		for a, until := range addresses {
			result.Addresses = append(result.Addresses, ResolvedAddress{a, until})
		}
		for n, until := range related {
			result.Related = append(result.Related, RelatedName{n, until})
		}
		sort.Slice(result.Addresses, func(i, j int) bool { return result.Addresses[i].Address.Less(result.Addresses[j].Address) })
		sort.Slice(result.Related, func(i, j int) bool { return result.Related[i].Name < result.Related[j].Name })
		return result, nil
	}
	return result, errors.New("service alias depth limit")
}
