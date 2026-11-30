package cluster

// Both addresses belong to this already trusted controller identity. Reusing
// its pinned control listener provides an independent physical port, without
// relying on online node discovery, overlay routes, or a functioning quorum.
func transportEndpoints(p Peer) []Endpoint {
	var out []Endpoint
	if p.URL != "" {
		out = append(out, Endpoint{p.URL, p.Pin})
	}
	if p.ControlURL != "" && p.ControlURL != p.URL {
		out = append(out, Endpoint{p.ControlURL, p.ControlPin})
	}
	return out
}
