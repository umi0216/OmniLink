package network

import (
	"errors"
	"slices"
	"stunturn/internal/model"
)

// FrameGate is an expiring kernel attachment gate. Detailed per-frame IP,
// ARP/ND and flow authorization remains in the independent Frame executor.
type FrameGate struct {
	LocalMAC   string   `json:"local_mac"`
	RemoteMACs []string `json:"remote_macs"`
}

func validateFrameGate(s GuardSpec) error {
	f := s.Frame
	if s.ErrorFeedback || f == nil || s.Interface == "" || s.Capture != nil || s.PublicOnly || s.PostDNAT || s.Forwarding != nil || s.Direction != "" || len(s.Policies)+len(s.Sources)+len(s.Destinations)+len(s.Networks)+len(s.Ports) != 0 || len(f.RemoteMACs) == 0 || len(f.RemoteMACs) > 32 {
		return errors.New("invalid frame kernel gate")
	}
	if _, e := model.CanonicalMAC(f.LocalMAC); e != nil {
		return e
	}
	for i, m := range f.RemoteMACs {
		if _, e := model.CanonicalMAC(m); e != nil || m == f.LocalMAC || slices.Contains(f.RemoteMACs[:i], m) {
			return errors.New("invalid remote MAC gate")
		}
	}
	return nil
}
