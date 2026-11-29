package network

type InterfaceSpec struct {
	Name      string   `json:"name"`
	MTU       int      `json:"mtu"`
	Addresses []string `json:"addresses"`
}
type RouteEntry struct {
	Destination string `json:"destination"`
	Interface   string `json:"interface,omitempty"`
	Blackhole   bool   `json:"blackhole,omitempty"`
	Metric      int    `json:"metric"`
}
type RouteSpec struct {
	Table  int          `json:"table"`
	Routes []RouteEntry `json:"routes"`
}
type RuleSpec struct {
	Family        string `json:"family,omitempty"`
	BypassService bool   `json:"bypass_service,omitempty"`
	Table         int    `json:"table"`
	Priority      int    `json:"priority"`
	Destination   string `json:"destination"`
}
