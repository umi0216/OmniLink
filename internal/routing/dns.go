package routing

import (
	"errors"
	"net/netip"
	"sort"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const MaxDNSTTL = 300 * time.Second

type ResolvedAddress struct {
	Address netip.Addr `json:"address"`
	Until   time.Time  `json:"until"`
}
type DNSSelection struct {
	Name      string            `json:"name"`
	Addresses []ResolvedAddress `json:"addresses"`
	Related   []RelatedName     `json:"related,omitempty"`
}

// Related names retain the selector only for a correlated alias/endpoint's
// lifetime. They do not extend the destination authority of its binding.
type RelatedName struct {
	Name  string    `json:"name"`
	Until time.Time `json:"until"`
}

// DNSAddresses consumes a correlated response from the controlled resolver.
// Only answer records at the queried owner or its bounded CNAME chain count.
// Additional-section addresses, unrelated answers and a different question type
// can never produce routes. The result is still subject to actual IP authority.
func DNSAddresses(q dnsmessage.Question, reply dnsmessage.Message, now time.Time) (DNSSelection, error) {
	name, err := canonicalName(q.Name.String())
	result := DNSSelection{Name: name}
	if err != nil {
		return result, err
	}
	if q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA && q.Type != 64 && q.Type != 65 {
		return result, errors.New("domain routing requires an IN address or SVCB/HTTPS question")
	}
	if !reply.Response || reply.OpCode != 0 || reply.Truncated || len(reply.Questions) != 1 || reply.Questions[0].Type != q.Type || reply.Questions[0].Class != q.Class || len(reply.Answers) > 256 {
		return result, errors.New("incomplete or uncorrelated routing response")
	}
	rname, err := canonicalName(reply.Questions[0].Name.String())
	if err != nil || rname != name {
		return result, errors.New("routing response question differs")
	}
	if reply.RCode == dnsmessage.RCodeNameError {
		return result, nil
	}
	if reply.RCode != dnsmessage.RCodeSuccess {
		return result, errors.New("DNS lookup failed")
	}
	if q.Type == 64 || q.Type == 65 {
		return serviceAddresses(q, reply, now)
	}
	seen := map[string]bool{}
	ttl := uint32(MaxDNSTTL / time.Second)
	for depth := 0; depth <= 8; depth++ {
		if seen[name] {
			return result, errors.New("CNAME loop")
		}
		seen[name] = true
		alias := ""
		addresses := map[netip.Addr]uint32{}
		for _, rr := range reply.Answers {
			owner, e := canonicalName(rr.Header.Name.String())
			if e != nil || owner != name || rr.Header.Class != dnsmessage.ClassINET {
				continue
			}
			if rr.Header.Type == dnsmessage.TypeCNAME {
				body, ok := rr.Body.(*dnsmessage.CNAMEResource)
				if !ok {
					return result, errors.New("invalid CNAME body")
				}
				next, e := canonicalName(body.CNAME.String())
				if e != nil {
					return result, e
				}
				if alias != "" && alias != next {
					return result, errors.New("ambiguous CNAME")
				}
				alias = next
				ttl = min(ttl, rr.Header.TTL)
				continue
			}
			if rr.Header.Type != q.Type {
				continue
			}
			var ip netip.Addr
			switch body := rr.Body.(type) {
			case *dnsmessage.AResource:
				if q.Type == dnsmessage.TypeA {
					ip = netip.AddrFrom4(body.A)
				}
			case *dnsmessage.AAAAResource:
				if q.Type == dnsmessage.TypeAAAA {
					ip = netip.AddrFrom16(body.AAAA)
				}
			}
			if !ip.IsValid() || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() {
				return result, errors.New("unusable DNS route address")
			}
			value := min(ttl, rr.Header.TTL)
			if old, ok := addresses[ip]; !ok || value < old {
				addresses[ip] = value
			}
		}
		if alias != "" {
			if len(addresses) > 0 {
				return result, errors.New("CNAME owner also has address records")
			}
			if depth == 8 {
				return result, errors.New("CNAME depth limit")
			}
			name = alias
			if ttl == 0 {
				return result, errors.New("zero TTL alias cannot establish routing")
			}
			result.Related = append(result.Related, RelatedName{name, now.Add(time.Duration(ttl) * time.Second)})
			continue
		}
		for ip, seconds := range addresses {
			// Zero TTL cannot be promoted to a positive routing lifetime. A caller
			// must deny this routed answer instead of publishing it without a route.
			if seconds == 0 {
				return result, errors.New("zero TTL cannot establish a routed answer")
			}
			result.Addresses = append(result.Addresses, ResolvedAddress{ip, now.Add(time.Duration(seconds) * time.Second)})
		}
		sort.Slice(result.Addresses, func(i, j int) bool { return result.Addresses[i].Address.Less(result.Addresses[j].Address) })
		return result, nil
	}
	return result, errors.New("CNAME depth limit")
}
