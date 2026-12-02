package app

import (
	"errors"
	"stunturn/internal/cluster"
)

// Fresh installations generate this ID before joining any network. Generation does
// not enable Raft, grant membership, or replace the device's enrollment NodeID.
// Legacy deployments retain their explicit cluster.id without a migration.
func resolveRaftMemberID(c *NodeConfig) (string, error) {
	id := c.RaftMemberID
	if id != "" {
		if err := cluster.ValidateMemberID(id); err != nil {
			return "", err
		}
	}
	if c.Cluster == nil {
		return id, nil
	}
	if id != "" && c.Cluster.ID != "" && c.Cluster.ID != id {
		return "", errors.New("raft_member_id 与 cluster.id 不一致；已有成员必须保留原 ID")
	}
	if id == "" {
		id = c.Cluster.ID
	}
	if err := cluster.ValidateMemberID(id); err != nil {
		return "", err
	}
	// Do not mutate the caller's shared configuration or seed membership.
	copy := *c.Cluster
	copy.ID = id
	c.Cluster = &copy
	return id, nil
}
