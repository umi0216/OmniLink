package ipsec

import "time"

const PacketMessage byte = 1
const CarrierMessage byte = 2
const LeaseMessage byte = 3

type StartRequest struct {
	Spec  Spec      `json:"spec"`
	Until time.Time `json:"until"`
}
type LeaseRequest struct {
	Until time.Time `json:"until"`
}
type SessionState struct {
	Accepted bool   `json:"accepted,omitempty"`
	Ready    bool   `json:"ready,omitempty"`
	Error    string `json:"error,omitempty"`
}
