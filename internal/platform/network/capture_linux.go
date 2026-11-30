//go:build linux

package network

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

func (l *Linux) validateCapture(r Request) error {
	if r.Capture == nil {
		for _, res := range r.Resources {
			if res.Kind == Firewall {
				g, _ := spec[GuardSpec](res)
				if g.Capture != nil {
					return errors.New("capture guard needs capture intent")
				}
			}
			if res.Kind == Rule {
				s, _ := spec[RuleSpec](res)
				if s.BypassDestination || s.LocalOnly {
					return errors.New("local capture rule needs capture intent")
				}
			}
		}
		return nil
	}
	if r.Capture.Scope == "sources" {
		return l.validateSourceCapture(r)
	}
	if r.Capture.Scope != "" || len(r.Capture.Sources) != 0 {
		return errors.New("unsupported capture scope")
	}
	if !l.capture || !r.KernelGuard || r.Mesh {
		return errors.New("default capture requires explicit helper opt-in and guarded local Packet binding")
	}
	if r.Capture.UID != nil && (*r.Capture.UID == ^uint32(0) || uint64(*r.Capture.UID) == uint64(l.uid)) {
		return errors.New("capture UID is invalid or reserved")
	}
	var iface string
	guards := 0
	for _, res := range r.Resources {
		switch res.Kind {
		case TUN:
			s, _ := spec[InterfaceSpec](res)
			if iface != "" || s.Forward {
				return errors.New("capture requires one local TUN")
			}
			iface = s.Name
		case Firewall:
			g, err := spec[GuardSpec](res)
			if err != nil || g.Interface != iface || !reflect.DeepEqual(g.Capture, r.Capture) {
				return errors.New("capture guard differs from intent")
			}
			guards++
		case TAP, Forwarding, NAT, DNS:
			return errors.New("capture does not implicitly enable forwarding or address translation")
		}
	}
	if iface == "" || guards != 1 {
		return errors.New("capture requires its own guard")
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		destination := "0.0.0.0/0"
		if family == "ipv6" {
			destination = "::/0"
		}
		var capture RuleSpec
		for _, res := range r.Resources {
			if res.Kind != Rule {
				continue
			}
			s, _ := spec[RuleSpec](res)
			if s.Priority < 29000 {
				return errors.New("default capture rules must follow specific routes")
			}
			if ruleFamily(s) != family || s.BypassService {
				continue
			}
			if !s.LocalOnly || s.Source != "" || !reflect.DeepEqual(s.UID, r.Capture.UID) {
				return errors.New("capture selectors differ from intent")
			}
			if s.BypassDestination {
				if s.Table != 254 || !slices.Contains(CaptureRouteBypasses(r.Capture), s.Destination) {
					return errors.New("undeclared capture bypass")
				}
				continue
			}
			if s.Destination != destination || capture.Priority != 0 {
				return errors.New("capture requires one default rule per family")
			}
			capture = s
		}
		if capture.Priority < 29000 {
			return errors.New("capture requires both IPv4 and IPv6; refusing family leak")
		}
		forward := false
		for _, res := range r.Resources {
			if res.Kind == Route {
				s, _ := spec[RouteSpec](res)
				if s.Table == capture.Table {
					for _, route := range s.Routes {
						if route.Destination == destination && !route.Blackhole && route.Interface == iface && route.Source != "" {
							forward = true
						}
					}
				}
			}
		}
		if !forward {
			return errors.New("capture requires a preferred authorized source for each family")
		}
		for _, text := range CaptureRouteBypasses(r.Capture) {
			if familyOf(text) != family {
				continue
			}
			found := false
			for _, res := range r.Resources {
				if res.Kind == Rule {
					s, _ := spec[RuleSpec](res)
					if s.BypassDestination && s.Destination == text && s.Priority < capture.Priority {
						found = true
					}
				}
			}
			if !found {
				return errors.New("capture bypass requires a preceding main-table rule")
			}
		}
	}
	return nil
}

// procTCP reads only bounded local socket metadata. The helper refuses a plan
// that would capture replies to an existing inbound TCP management connection.
// It neither scans remote hosts nor automatically grants them an exception.
type captureSocket struct {
	local, remote netip.AddrPort
	state         string
	uid           uint32
}

func procSocketAddress(text string) (netip.AddrPort, error) {
	parts := strings.Split(text, ":")
	if len(parts) != 2 {
		return netip.AddrPort{}, errors.New("invalid socket address")
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil || len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, errors.New("invalid socket IP")
	}
	// procfs prints native-endian 32-bit words; Linux targets supported here
	// are little endian (amd64/arm64). Detect native order for other builds.
	for i := 0; i < len(b); i += 4 {
		if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
			slices.Reverse(b[i : i+4])
		}
	}
	a, _ := netip.AddrFromSlice(b)
	p, err := strconv.ParseUint(parts[1], 16, 16)
	return netip.AddrPortFrom(a.Unmap(), uint16(p)), err
}
func parseCaptureSockets(b []byte) ([]captureSocket, error) {
	if len(b) > 4<<20 {
		return nil, errors.New("socket inventory exceeds capture safety limit")
	}
	var out []captureSocket
	lines := strings.Split(string(b), "\n")
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 10 {
			return nil, errors.New("invalid socket inventory")
		}
		local, err := procSocketAddress(f[1])
		if err != nil {
			return nil, err
		}
		remote, err := procSocketAddress(f[2])
		if err != nil {
			return nil, err
		}
		uid, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil {
			return nil, err
		}
		out = append(out, captureSocket{local, remote, f[3], uint32(uid)})
	}
	return out, nil
}
func (l *Linux) checkCaptureManagement(ctx context.Context, r Request) error {
	if r.Capture == nil || r.Capture.Scope == "sources" {
		return nil
	}
	var sockets []captureSocket
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		b, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
		f.Close()
		if err != nil {
			return err
		}
		s, err := parseCaptureSockets(b)
		if err != nil {
			return err
		}
		sockets = append(sockets, s...)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return checkCapturePeers(r.Capture, sockets, l.uid)
}

func checkCapturePeers(capture *CaptureSpec, sockets []captureSocket, serviceUID int) error {
	for _, s := range sockets {
		if s.state != "01" || uint64(s.uid) == uint64(serviceUID) || capture.UID != nil && s.uid != *capture.UID || s.remote.Addr().IsLoopback() {
			continue
		}
		incoming := false
		for _, listen := range sockets {
			if listen.state == "0A" && listen.local.Port() == s.local.Port() && (listen.local.Addr().IsUnspecified() || listen.local.Addr() == s.local.Addr()) {
				incoming = true
				break
			}
		}
		if !incoming {
			continue
		}
		covered := false
		for _, text := range capture.Bypass {
			if netip.MustParsePrefix(text).Contains(s.remote.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return fmt.Errorf("existing inbound peer %s requires an explicit capture bypass; refresh preview", s.remote.Addr())
		}
	}
	return nil
}

func (l *Linux) RestoreSafety(ctx context.Context, _ Owner, token string, r Request) error {
	if _, ok := DNSResource(r.Resources); ok {
		return l.restoreDNSSafety(ctx, token, r)
	}
	if r.Capture == nil {
		return nil
	}
	if err := l.Validate(r); err != nil {
		return err
	}
	for _, res := range r.Resources {
		if res.Kind != Firewall {
			continue
		}
		g, err := spec[GuardSpec](res)
		if err != nil {
			return err
		}
		exists, err := l.guardExists(ctx, g)
		if err != nil {
			return err
		}
		if exists {
			return l.inspectGuard(ctx, token, res, true)
		}
		// The recreated live set is empty. No source/target policy becomes
		// effective and no forwarding OS resource is replayed.
		return l.createGuard(ctx, token, res)
	}
	return errors.New("capture safety guard missing from journal")
}
