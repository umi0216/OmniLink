package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"stunturn/internal/control"
)

func (p *nodePlane) transfer(ctx context.Context, id string) error {
	if p.cluster == nil {
		return errors.New("Raft controller required")
	}
	if p.cluster.LeaderID() == p.config.ID {
		return p.cluster.Transfer(id)
	}
	body, _ := json.Marshal(map[string]string{"id": id})
	for _, peer := range p.controllers() {
		resp, err := p.channel.Request(ctx, peer.ID, http.MethodPost, control.InternalPrefix+"transfer", body)
		if err != nil {
			continue
		}
		var result struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			return nil
		}
		if resp.StatusCode == 409 {
			return errors.New(result.Error)
		}
	}
	return errors.New("leadership transfer result unknown; query cluster status")
}
