package app

import (
	"errors"

	"stunturn/internal/connectivity"
	"stunturn/internal/model"
)

type meshStandby struct {
	Profile string `json:"profile"`
	Path    string `json:"path"`
}

func canonicalMeshProfile(profile string) string {
	if profile == "" {
		return connectivity.StreamWireGuardProfile
	}
	return profile
}
func validateMeshStandbys(c meshConfig) error {
	if len(c.Standbys) > 2 {
		return errors.New("maximum two warm standby sessions per grant")
	}
	seen := map[meshStandby]bool{{Profile: canonicalMeshProfile(c.Profile), Path: c.Path}: true}
	for _, p := range c.Standbys {
		if p.Profile == "" || p.Profile != connectivity.StreamWireGuardProfile && !connectivity.IsNativePacketProfile(p.Profile) || !connectivity.ValidMode(p.Path) || seen[p] {
			return errors.New("standby requires a distinct supported carrier/path pair")
		}
		seen[p] = true
	}
	if len(c.Standbys) > 0 && !c.AutoConnect {
		return errors.New("warm standby requires automatic authorized connections")
	}
	return nil
}
func meshStandbyBindingID(network, consumer string, grant model.ResourceRef, p meshStandby) string {
	return resourceRefID(network, "mesh-standby", consumer+"\x00"+model.Digest(grant)+"\x00"+p.Profile+"\x00"+p.Path)
}
func isMeshStandbyBinding(b model.AccessBinding, node string) bool {
	if b.Access.Mode != "mesh" {
		return false
	}
	return b.Ref.ID == meshStandbyBindingID(b.Ref.Network, node, b.Grant, meshStandby{Profile: canonicalMeshProfile(b.Profile), Path: b.PathPolicy})
}
func isManagedMeshBinding(b model.AccessBinding, node string) bool {
	return b.Access.Mode == "mesh" && (b.Ref.ID == meshBindingID(b.Ref.Network, node, b.Grant) || isMeshStandbyBinding(b, node))
}
