// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package hyperv

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestHyperVAdapterW35ValidationDoorsAndLifecyclePaths(t *testing.T) {
	ctx := context.Background()
	c, topo, hosts := buildMixedFleetClient(t)
	now := c.now()
	slot := topo.InstanceIDs[0]
	prof := topo.Profiles[slot]
	id := makeIdentity(topo, slot, testResID1, testOpID1, "job-w35")
	act := scaleset.Action{ID: testOpID2}
	badAct := scaleset.Action{ID: "not-uuid"}
	badID := scaleset.Identity{InstanceID: slot, Name: "wrong"}

	if _, err := c.Start(ctx, badAct, id); err == nil {
		t.Fatal("expected Start bad action error")
	}
	if _, err := c.Start(ctx, act, badID); err == nil {
		t.Fatal("expected Start bad identity error")
	}
	if _, err := c.Start(ctx, act, id); err == nil {
		t.Fatal("expected Start missing VM error")
	}

	goodIdle := scaleset.IdleProof{
		InstanceID:    id.InstanceID,
		ReservationID: id.ReservationID,
		EvidenceID:    testEvidenceID,
		ObservedAt:    now,
		Drained:       true,
		NoActiveJob:   true,
	}
	if _, err := c.Stop(ctx, badAct, id, goodIdle); err == nil {
		t.Fatal("expected Stop bad action error")
	}
	if _, err := c.Stop(ctx, act, badID, goodIdle); err == nil {
		t.Fatal("expected Stop bad identity error")
	}
	staleIdle := goodIdle
	staleIdle.ObservedAt = now.Add(-3 * time.Hour)
	if _, err := c.Stop(ctx, act, id, staleIdle); err == nil {
		t.Fatal("expected Stop stale idle proof error")
	}
	if res, err := c.Stop(ctx, act, id, goodIdle); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop missing VM = (%+v, %v)", res, err)
	}

	goodDestroy := scaleset.DestroyProof{
		IdleProof:            goodIdle,
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	if _, err := c.Destroy(ctx, badAct, id, goodDestroy); err == nil {
		t.Fatal("expected Destroy bad action error")
	}
	if _, err := c.Destroy(ctx, act, badID, goodDestroy); err == nil {
		t.Fatal("expected Destroy bad identity error")
	}
	badDestroy := goodDestroy
	badDestroy.RunnerDeregistered = false
	if _, err := c.Destroy(ctx, act, id, badDestroy); err == nil {
		t.Fatal("expected Destroy deregistered=false error")
	}
	if res, err := c.Destroy(ctx, act, id, goodDestroy); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Destroy missing VM = (%+v, %v)", res, err)
	}

	if _, err := c.Reconcile(ctx, "bad", id, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad opID error")
	}
	if _, err := c.Reconcile(ctx, act.ID, badID, "start", ""); err == nil {
		t.Fatal("expected Reconcile bad identity error")
	}
	if _, err := c.Reconcile(ctx, act.ID, id, "unknown-kind", ""); err == nil {
		t.Fatal("expected Reconcile unknown kind error")
	}
	for _, kind := range []string{"clone", "start", "stop", "destroy"} {
		_, _ = c.Reconcile(ctx, act.ID, id, kind, "")
	}

	if _, err := c.ResolveGuestSSH(ctx, "", labsupply.RunnerProfile{}); err == nil {
		t.Fatal("expected ResolveGuestSSH empty ID error")
	}
	if _, err := c.ResolveGuestSSH(ctx, slot, prof); err == nil {
		t.Fatal("expected ResolveGuestSSH missing VM error")
	}
	if err := c.ClearInheritedProtection(ctx, badID); err == nil {
		t.Fatal("expected ClearInheritedProtection bad identity error")
	}
	if err := c.ClearInheritedProtection(ctx, id); err != nil {
		t.Fatalf("ClearInheritedProtection valid: %v", err)
	}
	if _, err := c.Get(ctx, badID); err == nil {
		t.Fatal("expected Get bad identity error")
	}
	if _, err := c.Get(ctx, id); err == nil {
		t.Fatal("expected Get missing VM error")
	}

	notesRaw, err := c.buildNotesJSON(id, prof, c.cfg.Hosts[0], testTemplateSHA, now)
	if err != nil {
		t.Fatalf("buildNotesJSON: %v", err)
	}
	hosts["srv-1"].mu.Lock()
	hosts["srv-1"].vms[prof.Name] = HostVM{
		Name:  prof.Name,
		State: "Running",
		Notes: notesRaw,
	}
	hosts["srv-1"].ipByVM[prof.Name] = []string{"198.51.100.55"}
	hosts["srv-1"].mu.Unlock()

	vm, err := c.Get(ctx, id)
	if err != nil || vm.Status != "running" {
		t.Fatalf("Get running VM = (%+v, %v)", vm, err)
	}
	occ, err := c.OccupiedInstances(ctx)
	if err != nil || len(occ) != 1 {
		t.Fatalf("OccupiedInstances = (%v, %v)", occ, err)
	}
	if ok, err := c.NetworkPresent(ctx, "External-10GbE"); err != nil || !ok {
		t.Fatalf("NetworkPresent = (%v, %v)", ok, err)
	}
	if res, err := c.Start(ctx, act, id); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Start already-running = (%+v, %v)", res, err)
	}
	if _, err := c.Reconcile(ctx, act.ID, id, "start", ""); err != nil {
		t.Fatalf("Reconcile start running: %v", err)
	}
	if res, err := c.Stop(ctx, act, id, goodIdle); err != nil || res.AlreadySatisfied {
		t.Fatalf("Stop running = (%+v, %v)", res, err)
	}
	if res, err := c.Stop(ctx, act, id, goodIdle); err != nil || !res.AlreadySatisfied {
		t.Fatalf("Stop already-stopped = (%+v, %v)", res, err)
	}
	goodDestroy.ExpectedConfigDigest = vm.ConfigDigest
	if res, err := c.Destroy(ctx, act, id, goodDestroy); err != nil || res.AlreadySatisfied {
		t.Fatalf("Destroy stopped = (%+v, %v)", res, err)
	}
}

func TestHyperVAdapterW35SSHExecutorErrorPathsAndConfigValidation(t *testing.T) {
	ctx := context.Background()
	host := HostConfig{
		Name:         "srv-1",
		Role:         string(RoleWindowsServer),
		SSHHost:      "198.51.100.21",
		SSHUser:      "ci-admin",
		SSHPort:      22,
		VSwitch:      "External-10GbE",
		TemplatePath: `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`,
		VHDDir:       `D:\Hyper-V\VHDs`,
		MaxVCPUs:     8,
		MaxMemoryMB:  16384,
		MaxDiskGB:    20,
	}

	failRunner := &fakeCommandRunner{
		fn: func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
			return nil, []byte("ssh failure"), errors.New("exit status 255")
		},
	}
	ex := &SSHPowerShellExecutor{Runner: failRunner}
	if _, err := ex.ProbeHost(ctx, host); err == nil {
		t.Fatal("expected ProbeHost runner error")
	}
	if _, err := ex.VerifyTemplate(ctx, host, host.TemplatePath); err == nil {
		t.Fatal("expected VerifyTemplate runner error")
	}
	if _, err := ex.SwitchPresent(ctx, host, host.VSwitch); err == nil {
		t.Fatal("expected SwitchPresent runner error")
	}
	if _, err := ex.ListManagedVMs(ctx, host); err == nil {
		t.Fatal("expected ListManagedVMs runner error")
	}
	if _, err := ex.ListOrphanVHDs(ctx, host); err == nil {
		t.Fatal("expected ListOrphanVHDs runner error")
	}
	if err := ex.RemoveFile(ctx, host, `D:\Hyper-V\VHDs\orphan.vhdx`); err == nil {
		t.Fatal("expected RemoveFile runner error")
	}

	badJSONRunner := &fakeCommandRunner{
		fn: func(_ context.Context, _ string, _ []string, _ string) ([]byte, []byte, error) {
			return []byte("{not-json"), nil, nil
		},
	}
	exBad := &SSHPowerShellExecutor{Runner: badJSONRunner}
	if _, err := exBad.ProbeHost(ctx, host); err == nil {
		t.Fatal("expected ProbeHost bad JSON error")
	}
	if _, err := exBad.VerifyTemplate(ctx, host, host.TemplatePath); err == nil {
		t.Fatal("expected VerifyTemplate bad JSON error")
	}
	if _, err := exBad.ListManagedVMs(ctx, host); err == nil {
		t.Fatal("expected ListManagedVMs bad JSON error")
	}
	if _, err := exBad.ListOrphanVHDs(ctx, host); err == nil {
		t.Fatal("expected ListOrphanVHDs bad JSON error")
	}

	for _, badReq := range []CreateVMRequest{
		{},
		{Name: "bad name!", Cores: 4, MemoryMB: 4096},
		{Name: "ra8-hv-1", Cores: 0, MemoryMB: 4096},
		{Name: "ra8-hv-1", Cores: 4, MemoryMB: 0},
	} {
		if err := validateCreateVMRequest(badReq); err == nil {
			t.Fatalf("validateCreateVMRequest(%+v) expected error", badReq)
		}
	}

	for _, badCfg := range []string{
		`{}`,
		`{"pool_name":"p","guest_os":"bogus"}`,
		`{"pool_name":"p","guest_os":"linux","template_name":"t","template_sha256":"short","user_name":"ra8ci","cores":2,"memory_mb":2048,"scale_set":"s","hosts":[]}`,
	} {
		if _, err := (Driver{}).ResolveConfig(json.RawMessage(badCfg)); err == nil {
			t.Fatalf("ResolveConfig(%s) expected error", badCfg)
		}
	}

	for _, st := range []string{"Running", "Off", "Saved", "Starting", "Stopping", "Paused", "Other"} {
		_ = (HostVM{State: st}).NormalizedState()
	}
	if (&HostVM{Notes: "{bad"}).ParsedNotes() != nil {
		t.Fatal("expected nil ParsedNotes for invalid JSON")
	}
	if _, ok := (&VMNotes{CreatedAt: "bad"}).CreatedTime(); ok {
		t.Fatal("expected invalid CreatedTime")
	}
}

func TestHyperVAdapterW35ConcurrencyRace(t *testing.T) {
	ctx := context.Background()
	c, _, _ := buildMixedFleetClient(t)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				_, _ = c.AvailableSlots(ctx)
				_, _ = c.OccupiedInstances(ctx)
				_, _ = c.NetworkPresent(ctx, "External-10GbE")
				c.setCooldown("srv-1")
			}
		}()
	}
	wg.Wait()
}

func FuzzHyperVNotesAndParsersW35(f *testing.F) {
	f.Add(`{"managed_by":"ra8-ci","created_at":"2026-12-15T12:00:00Z"}`, `D:\Hyper-V\VHDs\ra8-1.vhdx`, `[{"Name":"a"}]`)
	f.Add(`{}`, `/unix/path/file.vhdx`, `{"Name":"single"}`)
	f.Add(`{bad`, "", "")
	f.Fuzz(func(t *testing.T, notesRaw, pathRaw, jsonRaw string) {
		n, err := ParseVMNotes(notesRaw)
		if err == nil && n != nil {
			_ = n.IsManaged()
			_, _ = n.CreatedTime()
		}
		_ = windowsBaseName(pathRaw)
		_, _ = unmarshalArrayOrSingle[HostVM]([]byte(jsonRaw))
		_, _ = encodePowerShellTransport(pathRaw)
	})
}
