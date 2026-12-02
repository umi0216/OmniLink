package model

// Service is a persisted declaration of a local service or an authorized exit.
type Service struct {
	Protocol string         `json:"protocol,omitempty"`
	HTTP     *PrivateHTTP   `json:"private_http,omitempty"`
	Frame    *FramePolicy   `json:"frame_service,omitempty"`
	Network  *NetworkPolicy `json:"network_service,omitempty"`
	Families []string       `json:"families,omitempty"`
	Kind     string         `json:"kind,omitempty"`
	Hosts    []string       `json:"hosts,omitempty"`
	Ports    []uint16       `json:"ports,omitempty"`
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Target   string         `json:"target"`
	Enabled  bool           `json:"enabled"`
}
