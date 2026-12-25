// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"errors"
	"testing"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestHyperVGetTemplateAndNetworkPresentErrors(t *testing.T) {
	c, topo, hosts := buildMixedFleetClient(t)
	ctx := context.Background()

	if _, err := (*Client)(nil).GetTemplate(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil GetTemplate = %v, want ErrInvalid", err)
	}
	if _, err := c.GetTemplate(ctx, "wrong-template-id"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched GetTemplate = %v, want ErrInvalid", err)
	}
	for _, h := range hosts {
		h.template.Exists = false
	}
	if _, err := c.GetTemplate(ctx, topo.TemplateID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing template = %v, want ErrNotFound", err)
	}
	for _, h := range hosts {
		h.template.Exists = true
		h.template.ReadOnly = false
	}
	if _, err := c.GetTemplate(ctx, topo.TemplateID); !errors.Is(err, ErrConflict) {
		t.Fatalf("writable template = %v, want ErrConflict", err)
	}
	for _, h := range hosts {
		h.template.ReadOnly = true
		h.template.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	}
	if _, err := c.GetTemplate(ctx, topo.TemplateID); !errors.Is(err, ErrConflict) {
		t.Fatalf("SHA mismatch template = %v, want ErrConflict", err)
	}
	for _, h := range hosts {
		h.templateErr = ErrUnavailable
	}
	if _, err := c.GetTemplate(ctx, topo.TemplateID); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable template = %v, want ErrUnavailable", err)
	}

	if _, err := (*Client)(nil).NetworkPresent(ctx, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil NetworkPresent = %v, want ErrInvalid", err)
	}
	for _, h := range hosts {
		h.switches = map[string]bool{}
	}
	if ok, err := c.NetworkPresent(ctx, topo.Network); err != nil || ok {
		t.Fatalf("missing switch NetworkPresent = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestHyperVSchedulerHeadroomAndValidIdentity(t *testing.T) {
	c, topo, _ := buildMixedFleetClient(t)
	h := HostConfig{MaxConcurrentVMs: 2, MaxVCPUs: 8, MaxMemoryMB: 16384, MaxDiskGB: 20}
	baseSnap := hostSnapshot{
		host:      h,
		reachable: true,
		status:    HostStatus{FreeMemoryMB: 16384, FreeDiskGB: 40},
	}
	if !hostHasHeadroom(baseSnap, pendingHostUsage{}, 4, 8192) {
		t.Fatal("expected headroom on empty host")
	}
	cases := []struct {
		name string
		snap hostSnapshot
		pend pendingHostUsage
	}{
		{"unreachable", hostSnapshot{host: h, reachable: false}, pendingHostUsage{}},
		{"draining", hostSnapshot{host: h, reachable: true, status: HostStatus{Draining: true, FreeMemoryMB: 16384, FreeDiskGB: 40}}, pendingHostUsage{}},
		{"max_vms", baseSnap, pendingHostUsage{vms: 2}},
		{"max_vcpus", baseSnap, pendingHostUsage{vcpus: 6}},
		{"max_mem", baseSnap, pendingHostUsage{memoryMB: 10000}},
		{"low_free_mem", hostSnapshot{host: h, reachable: true, status: HostStatus{FreeMemoryMB: 4096, FreeDiskGB: 40}}, pendingHostUsage{}},
		{"low_free_disk", hostSnapshot{host: h, reachable: true, status: HostStatus{FreeMemoryMB: 16384, FreeDiskGB: 10}}, pendingHostUsage{}},
	}
	for _, tc := range cases {
		if hostHasHeadroom(tc.snap, tc.pend, 4, 8192) {
			t.Errorf("hostHasHeadroom(%s) = true, want false", tc.name)
		}
	}
	if r := hostUtilizationRatio(h, 4, 12288); r <= 0.5 {
		t.Fatalf("mem-dominated utilization ratio = %v, want > 0.5", r)
	}
	if r := hostUtilizationRatio(h, 6, 4096); r < 0.7 {
		t.Fatalf("cpu-dominated utilization ratio = %v, want >= 0.7", r)
	}

	id := makeIdentity(topo, "hv-1", testResID1, testOpID1, "job-1")
	if !c.validIdentity(id) {
		t.Fatal("expected valid identity")
	}
	badLoc := id
	badLoc.Location = "other-loc"
	badScope := id
	badScope.Scope = "other-scope"
	badStorage := id
	badStorage.Storage = "other-storage"
	badRes := id
	badRes.ReservationID = "bad res!"
	badOp := id
	badOp.CreationOperationID = "bad op!"
	for _, bad := range []scaleset.Identity{badLoc, badScope, badStorage, badRes, badOp} {
		if c.validIdentity(bad) {
			t.Errorf("expected invalid identity rejection for %+v", bad)
		}
	}
}

func TestHyperVExecRunnerActiveFilesAndNewErrors(t *testing.T) {
	ctx := context.Background()
	ex := &SSHPowerShellExecutor{}
	if ex.runner() == nil {
		t.Fatal("default runner() must not be nil")
	}
	out, _, err := (execCommandRunner{}).Run(ctx, "sh", "-c", "printf ok")
	if err != nil || string(out) != "ok" {
		t.Fatalf("execCommandRunner ok = (%q, %v)", string(out), err)
	}
	if _, _, err := (execCommandRunner{}).Run(ctx, "sh", "-c", "exit 1"); err == nil {
		t.Fatal("expected error from failing command")
	}
	active := map[string]bool{}
	recordActiveFiles(active, &HostVM{
		VHDPaths: []string{`C:\VHDs\A.VHDX`, "  "},
		DVDPaths: []string{`C:\VHDs\Seed.ISO`},
	})
	if !active[`c:\vhds\a.vhdx`] || !active[`c:\vhds\seed.iso`] || len(active) != 2 {
		t.Fatalf("unexpected active files map: %+v", active)
	}
	if _, err := New(ProviderConfig{}, labsupply.ResolvedTopology{}, nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("New empty config = %v, want ErrInvalid", err)
	}
}

func FuzzHyperVHeadroomAndConfigHelpers(f *testing.F) {
	f.Add(4, 8192, 2, 8, 16384, 20, "abcdef0123456789")
	f.Add(8, 32768, 1, 4, 8192, 10, "")
	f.Add(1, 512, 4, 16, 65536, 50, "override-sha")

	f.Fuzz(func(t *testing.T, reqC, reqM, maxVMs, maxC, maxM, maxD int, sha string) {
		if maxC <= 0 {
			maxC = 4
		}
		if maxM <= 0 {
			maxM = 4096
		}
		h := HostConfig{
			MaxConcurrentVMs: maxVMs, MaxVCPUs: maxC, MaxMemoryMB: maxM,
			MaxDiskGB: maxD, TemplateSHA256: sha,
		}
		snap := hostSnapshot{host: h, reachable: true, status: HostStatus{FreeMemoryMB: maxM, FreeDiskGB: maxD}}
		_ = hostHasHeadroom(snap, pendingHostUsage{}, reqC, reqM)
		_ = hostUtilizationRatio(h, reqC, reqM)
		cfg := ProviderConfig{TemplateSHA256: "default-sha"}
		_ = cfg.expectedTemplateSHA256(h)
		_ = validSSHPublicKey(sha)
	})
}
