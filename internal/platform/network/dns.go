package network

import (
	"encoding/json"
	"errors"
)

// DNS is local port-53 acquisition, independent of the exit transport. The
// listener is an already-authorized AccessBinding, never an arbitrary proxy.
type DNSSpec struct {
	Port uint16  `json:"port"`
	UID  *uint32 `json:"uid,omitempty"`
}

func DecodeDNS(r Resource) (DNSSpec, error) {
	var s DNSSpec
	err := json.Unmarshal(r.Spec, &s)
	return s, err
}

func DNSResource(resources []Resource) (Resource, bool) {
	for _, r := range resources {
		if r.Kind == DNS {
			return r, true
		}
	}
	return Resource{}, false
}
func ValidateDNSRequest(r Request, serviceUID int) error {
	if len(r.Resources) != 1 || r.Resources[0].Kind != DNS || !r.KernelGuard || r.Mesh || r.Capture != nil || r.Selection != nil {
		return errors.New("DNS capture requires one independent guarded binding")
	}
	var s DNSSpec
	if err := json.Unmarshal(r.Resources[0].Spec, &s); err != nil {
		return err
	}
	if s.Port < 1024 || s.UID != nil && (*s.UID == ^uint32(0) || uint64(*s.UID) == uint64(serviceUID)) {
		return errors.New("invalid DNS listener or reserved UID")
	}
	return nil
}
