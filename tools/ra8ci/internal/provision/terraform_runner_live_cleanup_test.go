//go:build darwin || linux

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package provision

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/proxmox"
	"github.com/bsikar/ra8ci/internal/store"
)

type cleanupTestClient struct {
	policyObserver
	present   bool
	status    string
	protected bool
	locked    bool
	lock      string
	cleared   int
	ledger    *liveRunnerLedger
}

func (c *cleanupTestClient) Get(_ context.Context, identity proxmox.Identity) (proxmox.VM, error) {
	if !c.present {
		return proxmox.VM{}, proxmox.ErrNotFound
	}
	return proxmox.VM{
		Identity:     identity,
		Status:       c.status,
		ConfigDigest: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Protected:    c.protected,
		Locked:       c.locked,
		Lock:         c.lock,
	}, nil
}

func (c *cleanupTestClient) ClearInheritedProtection(_ context.Context, _ proxmox.Identity) error {
	if c.status != "stopped" || c.locked {
		return errors.New("protection clear refused")
	}
	c.protected = false
	c.cleared++
	return nil
}

type cleanupTestRuntime struct {
	recorder  *commandRecorder
	interrupt bool
	client    *cleanupTestClient
	ledger    *liveRunnerLedger
	vm        store.RunnerVM
}

func (r *cleanupTestRuntime) runnerConfig() TerraformConfig {
	return r.recorder.config
}

func (r *cleanupTestRuntime) WithSession(ctx context.Context, reservationID string,
	callback func(*TerraformSession) error) error {
	workspace := filepath.Join(r.recorder.config.StateDirectory, reservationID)
	if err := secureDirectory(workspace); err != nil {
		return err
	}
	session := &TerraformSession{runtime: r.recorder.runtime, reservationID: reservationID,
		workspace: workspace, environment: []string{"TF_IN_AUTOMATION=1",
			"TF_DATA_DIR=" + filepath.Join(workspace, "tfdata")}}
	if err := callback(session); err != nil {
		return err
	}
	op := r.ledger.ops[r.ledger.vm.CurrentOperationID]
	if op.Kind == "clone" {
		r.client.present = true
		r.client.status = "stopped"
		r.client.protected = true
		r.ledger.state = terraformTestState(r.vm)
	} else if op.Kind == "destroy" {
		r.client.present = false
		emptyState, _ := json.Marshal(map[string]any{
			"version": 4, "serial": 2, "lineage": "2f5a13ed-f770-4f68-a246-52c1e8f7e018",
			"terraform_version": "1.13.0", "resources": []any{},
		})
		r.ledger.state = emptyState
	}
	if r.interrupt {
		r.interrupt = false
		return errApplyInterrupted
	}
	return nil
}

func newCleanupTestHarness(t *testing.T, interruptClone bool) (
	*TerraformRunnerProvisioner, *cleanupTestClient, *liveRunnerLedger, store.RunnerVM, proxmox.Identity) {
	t.Helper()
	recorder := terraformStandIn(t, "exit 0")
	runnerEnv := filepath.Join(t.TempDir(), "ra8ci-runner")
	if err := os.MkdirAll(runnerEnv, 0o700); err != nil {
		t.Fatal(err)
	}
	recorder.config.EnvironmentDirectory = runnerEnv
	recorder.runtime.config.EnvironmentDirectory = runnerEnv
	if err := os.WriteFile(filepath.Join(runnerEnv, ".terraform.lock.hcl"), []byte("lock fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	moduleDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(moduleDir, "main.tf"), []byte("module fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	identity := reservedIdentity()
	vm := reservedVM(identity)
	vm.WorkflowRunID = 12345
	identity.RunID = "0000000000003039"
	vm.TemplateName = "ra8-lab-debian-template"
	vm.TemplateDigest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	ledger := &liveRunnerLedger{vm: vm, ops: make(map[string]store.RunnerVMOperation)}
	client := &cleanupTestClient{ledger: ledger}
	runtime := &cleanupTestRuntime{recorder: recorder, interrupt: interruptClone, client: client, ledger: ledger, vm: vm}
	cfg := reviewedConfig(t)
	cfg.ModuleDirectory = moduleDir
	provisioner, err := NewTerraformRunnerProvisioner(runtime, ledger, client, mustKeys(t), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return provisioner, client, ledger, vm, identity
}

func TestLiveCleanupNamesLockAndProtectionReasons(t *testing.T) {
	provisioner, client, ledger, _, identity := newCleanupTestHarness(t, false)
	client.present = true
	client.status = "stopped"
	client.locked = true
	client.lock = "backup"
	err := cleanupLiveRunner(provisioner, client, ledger, identity)
	if err == nil || !strings.Contains(err.Error(), `runner guest lock "backup" is held`) {
		t.Fatalf("locked cleanup error = %v, want lock name", err)
	}

	client.locked = false
	client.lock = ""
	client.protected = true
	err = cleanupLiveRunner(provisioner, client, ledger, identity)
	if err == nil || !strings.Contains(err.Error(), "runner guest protection flag is enabled") {
		t.Fatalf("protected cleanup error = %v, want protection flag reason", err)
	}
}

func TestLiveCleanupRecoversInterruptedCloneWithInheritedProtection(t *testing.T) {
	provisioner, client, ledger, vm, identity := newCleanupTestHarness(t, true)
	clone := ledger.beginClone()
	_, err := provisioner.Clone(context.Background(), clone, proxmox.CloneSpec{
		Target: identity, TemplateVMID: 9001,
		TemplateName: vm.TemplateName, TemplateDigest: vm.TemplateDigest,
	})
	if !errors.Is(err, proxmox.ErrUnknownOutcome) {
		t.Fatalf("expected interrupted clone ErrUnknownOutcome, got %v", err)
	}
	if !client.present || !client.protected {
		t.Fatalf("expected interrupted clone to leave stopped guest with inherited protection: %+v", client)
	}
	if err := cleanupLiveRunner(provisioner, client, ledger, identity); err != nil {
		t.Fatalf("cleanupLiveRunner failed to recover interrupted clone: %v", err)
	}
	if client.present || client.cleared != 1 || ledger.vm.State != "released" || ledger.vm.UnknownOutcome {
		t.Fatalf("cleanup did not clear inherited protection and release guest: client=%+v vm=%+v", client, ledger.vm)
	}
}

type bridgeTestProxmoxClient struct {
	cleanupTestClient
	configuredPresent bool
	bridgeErr         error
}

func (c *bridgeTestProxmoxClient) BridgePresent(_ context.Context, name string) (bool, error) {
	if name != labCIBridge {
		return false, proxmox.ErrInvalid
	}
	if c.bridgeErr != nil {
		return false, c.bridgeErr
	}
	return c.configuredPresent, nil
}

func TestLiveRunnerObserverChecksRecipeBridgeOnlyWhenConfiguredBridgeIsAbsent(t *testing.T) {
	client := &bridgeTestProxmoxClient{}
	recipeCalls := 0
	recipePresent := true
	observer := &liveRunnerObserver{
		liveProxmoxClient: client,
		repositoryRoot:    "/repo",
		runID:             "0123456789abcdef",
		vmid:              9020,
		checkRecipeNet: func(_ context.Context, root, runID string, vmid int) (bool, error) {
			recipeCalls++
			if root != "/repo" || runID != "0123456789abcdef" || vmid != 9020 {
				t.Fatalf("unexpected recipe bridge check args: root=%q runID=%q vmid=%d", root, runID, vmid)
			}
			return recipePresent, nil
		},
	}

	if _, err := observer.BridgePresent(context.Background(), "vmbr0"); !errors.Is(err, proxmox.ErrInvalid) || recipeCalls != 0 {
		t.Fatalf("unreviewed bridge = %v, recipeCalls=%d; want ErrInvalid, 0", err, recipeCalls)
	}
	client.configuredPresent = true
	if got, err := observer.BridgePresent(context.Background(), labCIBridge); err != nil || !got || recipeCalls != 0 {
		t.Fatalf("configured bridge = %t, %v, recipeCalls=%d; want true, nil, 0", got, err, recipeCalls)
	}
	client.configuredPresent = false
	if got, err := observer.BridgePresent(context.Background(), labCIBridge); err != nil || !got || recipeCalls != 1 {
		t.Fatalf("active recipe bridge = %t, %v, recipeCalls=%d; want true, nil, 1", got, err, recipeCalls)
	}
	recipePresent = false
	if got, err := observer.BridgePresent(context.Background(), labCIBridge); err != nil || got || recipeCalls != 2 {
		t.Fatalf("absent recipe bridge = %t, %v, recipeCalls=%d; want false, nil, 2", got, err, recipeCalls)
	}
}

type laggingClusterClient struct {
	cleanupTestClient
	lagReads int
	lagErr   error
	gets     int
}

func (c *laggingClusterClient) Get(ctx context.Context, identity proxmox.Identity) (proxmox.VM, error) {
	c.gets++
	if c.lagReads > 0 {
		c.lagReads--
		return proxmox.VM{}, c.lagErr
	}
	return c.cleanupTestClient.Get(ctx, identity)
}

func TestPostApplyReconcileWaitsForProxmoxClusterBroadcastSettle(t *testing.T) {
	provisioner, baseClient, ledger, vm, identity := newCleanupTestHarness(t, false)
	lagClient := &laggingClusterClient{
		cleanupTestClient: *baseClient,
		lagReads:          2,
		lagErr:            fmt.Errorf("%w: guest name differs from reservation", proxmox.ErrConflict),
	}
	provisioner.observer = lagClient
	provisioner.runtime.(*cleanupTestRuntime).client = &lagClient.cleanupTestClient
	provisioner.postApplySettleTimeout = 100 * time.Millisecond
	provisioner.postApplySettlePoll = time.Millisecond

	// Clone reads Get once for checkCloneTargetIsFree (present=false -> ErrNotFound),
	// then reconcileAfterApply hits 2 transient pvestatd lag reads before settling.
	lagClient.lagReads = 0
	clone := ledger.beginClone()
	origWithSession := provisioner.runtime
	provisioner.runtime = &postApplyHookRuntime{inner: origWithSession, afterApply: func() {
		lagClient.lagReads = 2
	}}
	result, err := provisioner.Clone(context.Background(), clone, proxmox.CloneSpec{
		Target: identity, TemplateVMID: 9001,
		TemplateName: vm.TemplateName, TemplateDigest: vm.TemplateDigest,
	})
	if err != nil || result.TerraformEvidence == nil || result.TerraformEvidence.Outcome != "succeeded" {
		t.Fatalf("clone with transient pvestatd lag = %+v, %v", result, err)
	}
	if err := ledger.settle(clone, result); err != nil {
		t.Fatal(err)
	}

	// A permanent marker conflict must refuse on the first post-apply read without polling.
	lagClient.gets = 0
	lagClient.lagErr = fmt.Errorf("%w: reservation marker mismatch", proxmox.ErrConflict)
	provisioner.runtime = &postApplyHookRuntime{inner: origWithSession, afterApply: func() {
		lagClient.lagReads = 5
		lagClient.status = "running"
	}}
	start := ledger.begin("start")
	_, err = provisioner.Start(context.Background(), start, identity)
	if !errors.Is(err, proxmox.ErrUnknownOutcome) || !strings.Contains(err.Error(), "reservation marker mismatch") {
		t.Fatalf("permanent marker conflict = %v, want UnknownOutcome wrapping marker mismatch", err)
	}
	// 1 preflight Get in Start + 1 post-apply Reconcile Get = 2 total (no retry).
	if lagClient.gets != 2 {
		t.Fatalf("permanent marker conflict polled %d times, want 2", lagClient.gets)
	}
}

type postApplyHookRuntime struct {
	inner interface {
		WithSession(context.Context, string, func(*TerraformSession) error) error
		runnerConfig() TerraformConfig
	}
	afterApply func()
}

func (r *postApplyHookRuntime) runnerConfig() TerraformConfig { return r.inner.runnerConfig() }

func (r *postApplyHookRuntime) WithSession(ctx context.Context, id string, fn func(*TerraformSession) error) error {
	err := r.inner.WithSession(ctx, id, fn)
	if err == nil && r.afterApply != nil {
		r.afterApply()
	}
	return err
}
