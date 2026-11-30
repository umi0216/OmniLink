//go:build linux

package app

import (
	"os"
	"path/filepath"
	"stunturn/internal/platform/network"
	"testing"
	"time"
)

func TestFrameGeneratedPlanSatisfiesLinuxDependencies(t *testing.T) {
	// Validation must never execute tools or need root; require the actual Linux
	// planner rather than a memory driver that accepts every resource ordering.
	dir := t.TempDir()
	for _, name := range []string{"ip", "nft"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit 99\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	driver, err := network.NewLinux(1000)
	if err != nil {
		t.Fatal(err)
	}
	if err = driver.EnableKernelGuard(); err != nil {
		t.Fatal(err)
	}
	s, _, configs := frameFixture(t)
	m := managerFixture(t)
	m.identity.NodeID = "consumer"
	m.acceptResourceView(s, time.Now().Add(time.Minute))
	m.frames.configs = []frameConfig{configs[1]}
	if err = m.frameBindings(m.frames.snapshot()); err != nil {
		t.Fatal(err)
	}
	request, _, err := m.frameRequest(configs[1])
	if err != nil {
		t.Fatal(err)
	}
	if err = driver.Validate(request); err != nil {
		t.Fatal("generated Frame request rejected", err)
	}
	// The guard still rejects selector-before-table plans, preventing transient
	// capture without a corresponding blackhole/forwarding table.
	for i := range request.Resources {
		if request.Resources[i].Kind == network.Route {
			request.Resources[i], request.Resources[i+1] = request.Resources[i+1], request.Resources[i]
			break
		}
	}
	if driver.Validate(request) == nil {
		t.Fatal("unordered routing dependencies accepted")
	}
}
