// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestTerraformStopAndDestroyConvergeOnStoppedOrAbsentGuestAndCleanWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fake tofu runtime requires POSIX shell")
	}
	ctx := context.Background()
	resID, _ := store.NewID()
	createOp, _ := store.NewID()
	runID := store.ReservationRunID(resID)
	stateJSON := `{"version":4,"terraform_version":"1.9.0","serial":1,"lineage":"01234567-89ab-cdef-0123-456789abcdef","resources":[{"mode":"managed","type":"mock_vm","name":"runner","instances":[{"attributes":{"id":"vm-100","reservation_id":"` + resID + `"}}]}]}`
	rt, envDir, _ := w29SetupFakeTofuRuntime(t, stateJSON)
	stateDir := rt.runnerConfig().StateDirectory

	keys, err := NewSSHAccessStore(filepath.Join(t.TempDir(), "keys"))
	if err != nil {
		t.Fatalf("NewSSHAccessStore: %v", err)
	}
	if _, err := keys.Ensure(resID); err != nil {
		t.Fatalf("keys.Ensure: %v", err)
	}
	ident := scaleset.Identity{
		InstanceID:          "slot-1",
		Location:            "pve1",
		Scope:               "local",
		Storage:             "local-lvm",
		Name:                "ra8-runner-slot-1",
		ReservationID:       resID,
		CreationOperationID: createOp,
		RunID:               runID,
	}
	ledger := &w29FakeLedger{
		vm: store.RunnerVM{
			ID:                  resID,
			CreationOperationID: createOp,
			RunnerVMInput: store.RunnerVMInput{
				Provider:     "proxmox",
				InstanceID:   "slot-1",
				Location:     "pve1",
				Scope:        "local",
				Storage:      "local-lvm",
				Name:         "ra8-runner-slot-1",
				TemplateID:   "tmpl-1",
				TemplateName: "ra8-linux",
			},
		},
		hasState: true,
		state:    []byte(stateJSON),
		beginOK:  true,
	}
	obs := &w29FakeObserver{
		vm: scaleset.VM{
			Identity:     ident,
			Status:       "stopped",
			ConfigDigest: strings.Repeat("b", 40),
		},
		netPresent: true,
	}
	prov, err := NewTerraformRunnerProvisioner(rt, ledger, obs, keys, TerraformRunnerConfig{
		Actor:                "controller",
		ProviderEndpoint:     "https://pve.example.test:8006",
		OpenBaoAddress:       "https://bao.example.test:8200",
		OpenBaoKVMount:       "secret",
		OpenBaoSecretPath:    "ra8ci/runner",
		ModuleDirectory:      envDir,
		VMResourceType:       "mock_vm",
		VMResourceName:       "runner",
		EndpointVariableName: "provider_endpoint",
		InstanceAllowed:      func(id string) bool { return id == "slot-1" },
		Profiles: map[string]TerraformRunnerProfile{
			"slot-1": {
				InstanceID: "slot-1", GuestOS: "linux", Location: "pve1", Scope: "local", Storage: "local-lvm",
				Name: "ra8-runner-slot-1", RunnerName: "ra8-runner-slot-1", TemplateID: "tmpl-1", TemplateName: "ra8-linux",
				Network: "vmbr0", Cores: 4, MemoryMB: 4096, UserName: "runner",
			},
		},
		BuildVariables: func(in labsupply.TerraformVariablesInput) (map[string]any, error) {
			return map[string]any{"instance_id": in.InstanceID, "reservation_id": in.ReservationID}, nil
		},
		VerifyStateResource: func(_ map[string]json.RawMessage, _ labsupply.TerraformStateVerifyInput) error {
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewTerraformRunnerProvisioner: %v", err)
	}

	evID, _ := store.NewID()
	approvalID, _ := store.NewID()

	// 1. Stop on already-stopped guest converges via apply instead of deadlocking.
	opStopStopped, _ := store.NewID()
	ledger.vm.CurrentOperationID = opStopStopped
	ledger.vm.UnknownOutcome = true
	ledger.op = store.RunnerVMOperation{
		ID: opStopStopped, RunnerVMID: resID, Kind: "stop", Status: "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}
	idleProof := scaleset.IdleProof{
		EvidenceID: evID, InstanceID: ident.InstanceID, ReservationID: ident.ReservationID,
		Drained: true, NoActiveJob: true, ObservedAt: time.Now().UTC(),
	}
	if res, err := prov.Stop(ctx, scaleset.Action{ID: opStopStopped}, ident, idleProof); err != nil || res.TerraformEvidence == nil || res.TerraformEvidence.Outcome != "succeeded" {
		t.Fatalf("Stop(already stopped) = (%+v, %v), want succeeded", res, err)
	}

	// 2. Stop on out-of-band deleted guest (ErrNotFound) converges cleanly without re-creating VM.
	opStopAbsent, _ := store.NewID()
	ledger.vm.CurrentOperationID = opStopAbsent
	ledger.vm.UnknownOutcome = true
	ledger.op = store.RunnerVMOperation{
		ID: opStopAbsent, RunnerVMID: resID, Kind: "stop", Status: "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}
	obs.mu.Lock()
	obs.getErr = scaleset.ErrNotFound
	obs.mu.Unlock()
	if res, err := prov.Stop(ctx, scaleset.Action{ID: opStopAbsent}, ident, idleProof); err != nil || !res.AlreadySatisfied || res.ProviderTaskID == "" {
		t.Fatalf("Stop(ErrNotFound) = (%+v, %v), want AlreadySatisfied + ProviderTaskID", res, err)
	}

	// 3. Destroy on ErrNotFound with non-zero digest MUST still fail.
	opDestBad, _ := store.NewID()
	badDestroyProof := scaleset.DestroyProof{
		IdleProof:            idleProof,
		ApprovalID:           approvalID,
		RunnerDeregistered:   true,
		StateReconciled:      true,
		ExpectedConfigDigest: strings.Repeat("b", 40),
	}
	if _, err := prov.Destroy(ctx, scaleset.Action{ID: opDestBad}, ident, badDestroyProof); err == nil {
		t.Fatal("Destroy(ErrNotFound) with non-zero digest must fail")
	}

	// 4. Destroy on ErrNotFound with zero sentinel digest proceeds to tofu destroy AND removes reservation workspace dir.
	opDestZero, _ := store.NewID()
	ledger.vm.CurrentOperationID = opDestZero
	ledger.vm.UnknownOutcome = true
	ledger.op = store.RunnerVMOperation{
		ID: opDestZero, RunnerVMID: resID, Kind: "destroy", Status: "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}
	ledger.onApply = func() {
		ledger.hasState = false
		ledger.state = nil
	}
	wsDir := filepath.Join(stateDir, resID)
	if _, err := os.Stat(wsDir); err != nil {
		t.Fatalf("expected reservation workspace %s to exist before destroy: %v", wsDir, err)
	}
	zeroDestroyProof := scaleset.DestroyProof{
		IdleProof:            idleProof,
		ApprovalID:           approvalID,
		RunnerDeregistered:   true,
		StateReconciled:      true,
		ExpectedConfigDigest: terraformZeroConfigDigest,
	}
	if res, err := prov.Destroy(ctx, scaleset.Action{ID: opDestZero}, ident, zeroDestroyProof); err != nil || res.TerraformEvidence == nil || res.TerraformEvidence.Outcome != "succeeded" {
		t.Fatalf("Destroy(ErrNotFound + zero digest) = (%+v, %v), want succeeded", res, err)
	}
	if _, err := os.Stat(wsDir); !os.IsNotExist(err) {
		t.Fatalf("expected reservation workspace %s to be removed after destroy reconciliation, stat err = %v", wsDir, err)
	}
}
