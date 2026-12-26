// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	actionsscaleset "github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const (
	w37DigestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	w37DigestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	w37DigestC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	w37ValidID = "01234567-89ab-7def-8123-456789abcdef"
)

type w37ResolveLedger struct {
	stubLedger
	mu            sync.Mutex
	recordTaskErr error
	resolveErr    error
	resolveCalls  int
	lastRes       store.RunnerVMResolution
	expireCalls   int
	expireResult  bool
	expireErr     error
	vmByJob       map[string]store.RunnerVM
	vmByJobErr    error
	vmByRunner    map[int64]store.RunnerVM
	vmByRunnerErr error
	claimedCalls  int
	claimedErr    error
}

func (l *w37ResolveLedger) RecordRunnerVMProviderTaskID(_ context.Context, _, _ string, _ int64, _, _ string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.recordTaskErr
}

func (l *w37ResolveLedger) ResolveRunnerVMOperation(_ context.Context, _, id string, gen int64, _ string, res store.RunnerVMResolution) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.resolveCalls++
	l.lastRes = res
	if l.resolveErr != nil {
		return store.RunnerVM{}, l.resolveErr
	}
	return store.RunnerVM{ID: id, Generation: gen, State: "running"}, nil
}

func (l *w37ResolveLedger) ExpireUnclaimedRunnerVM(_ context.Context, _, id string) (store.RunnerVM, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expireCalls++
	return store.RunnerVM{ID: id, State: "released"}, l.expireResult, l.expireErr
}

func (l *w37ResolveLedger) GetRunnerVMByJob(_ context.Context, _ int64, jobID string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.vmByJobErr != nil {
		return store.RunnerVM{}, l.vmByJobErr
	}
	if vm, ok := l.vmByJob[jobID]; ok {
		return vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *w37ResolveLedger) GetRunnerVMByExternalRunner(_ context.Context, _ int64, runnerID int64, _ string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.vmByRunnerErr != nil {
		return store.RunnerVM{}, l.vmByRunnerErr
	}
	if vm, ok := l.vmByRunner[runnerID]; ok {
		return vm, nil
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *w37ResolveLedger) MarkRunnerVMClaimed(_ context.Context, _, id string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.claimedCalls++
	if l.claimedErr != nil {
		return store.RunnerVM{}, l.claimedErr
	}
	now := time.Now().UTC()
	return store.RunnerVM{ID: id, State: "running", ClaimedAt: &now}, nil
}

type w37ConcurrencyLedger struct {
	w37ResolveLedger
	providerActive int
	providerErr    error
	repoActive     int
	repoErr        error
}

func (l *w37ConcurrencyLedger) CountActiveRunnerVMs(_ context.Context, _, _ string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.providerActive, l.providerErr
}

func (l *w37ConcurrencyLedger) CountActiveRunnerVMsForRepoScaleSetProvider(_ context.Context, _ string, _ int64, _ string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.repoActive, l.repoErr
}

type w37RunnerAdminStub struct {
	mu          sync.Mutex
	runners     map[int]github.RunnerIdentity
	lookupErr   error
	removeErr   error
	keepAfterRm bool
	removeCalls int
}

func (a *w37RunnerAdminStub) RunnerByID(_ context.Context, id int) (github.RunnerIdentity, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lookupErr != nil {
		return github.RunnerIdentity{}, false, a.lookupErr
	}
	ident, ok := a.runners[id]
	return ident, ok, nil
}

func (a *w37RunnerAdminStub) RemoveRunner(_ context.Context, id int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.removeCalls++
	if a.removeErr != nil {
		return a.removeErr
	}
	if !a.keepAfterRm {
		delete(a.runners, id)
	}
	return nil
}

func w37BaseOptions() Options {
	return Options{
		Actor:             "ra8-ci-scaler",
		Provider:          "azure",
		Location:          "eastus",
		Scope:             "rg-ra8",
		Storage:           "st-ra8",
		ScaleSetID:        42,
		TemplateID:        "tpl-linux-1",
		TemplateName:      "ra8-linux-tpl",
		TemplateDigest:    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		CleanupApprovalID: w37ValidID,
		InstanceIDs:       []string{"slot-1", "slot-2"},
		InstanceNames:     map[string]string{"slot-1": "ra8-vm-1", "slot-2": "ra8-vm-2"},
		RunnerNames:       map[string]string{"slot-1": "runner-slot-1"},
		Repository:        "bsikar/ra8-ci",
	}
}

func TestW37ScalerResolveVerifiedTerraformAndDirectPaths(t *testing.T) {
	ledger := &w37ResolveLedger{}
	h := &Handler{config: w37BaseOptions(), ledger: ledger}
	now := time.Now().UTC()
	vm := store.RunnerVM{ID: w37ValidID, Generation: 3, State: "provisioning"}

	tfOp := store.RunnerVMOperation{
		ID:                  w37ValidID,
		Generation:          3,
		Kind:                "clone",
		ProviderKind:        store.ProviderKindTerraform,
		PlanSHA256:          w37DigestA,
		StateIdentitySHA256: w37DigestB,
	}
	badPreflights := []struct {
		name string
		op   store.RunnerVMOperation
		res  scaleset.Result
	}{
		{
			name: "with_tf_evidence",
			op:   tfOp,
			res: scaleset.Result{
				TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ObservedAt: now},
				TerraformEvidence:          &scaleset.TerraformEvidence{Outcome: "failed"},
			},
		},
		{
			name: "with_task_id",
			op:   tfOp,
			res: scaleset.Result{
				ProviderTaskID:             "task-1",
				TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ObservedAt: now},
			},
		},
		{
			name: "apply_already_started",
			op: func() store.RunnerVMOperation {
				o := tfOp
				o.TerraformApplyStartedAt = &now
				return o
			}(),
			res: scaleset.Result{
				TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ObservedAt: now},
			},
		},
		{
			name: "stale_observed_at",
			op:   tfOp,
			res: scaleset.Result{
				TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ObservedAt: now.Add(-60 * time.Second)},
			},
		},
		{
			name: "plan_mismatch",
			op:   tfOp,
			res: scaleset.Result{
				TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{PlanSHA256: w37DigestC, StateIdentitySHA256: w37DigestB, ObservedAt: now},
			},
		},
		{
			name: "direct_with_plan_digest",
			op:   store.RunnerVMOperation{ID: w37ValidID, Generation: 3, Kind: "clone", ProviderKind: store.ProviderKindDirect},
			res: scaleset.Result{
				TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{PlanSHA256: w37DigestA, ObservedAt: now},
			},
		},
	}
	for _, tc := range badPreflights {
		if _, err := h.resolveVerified(context.Background(), vm, tc.op, tc.res); err == nil {
			t.Errorf("preflight case %s: expected error, got nil", tc.name)
		}
	}

	validPreflightRes := scaleset.Result{
		TerraformPreflightNoEffect: &scaleset.TerraformPreflightNoEffect{
			PlanSHA256:          w37DigestA,
			StateIdentitySHA256: w37DigestB,
			ObservedAt:          now,
		},
	}
	ledger.resolveErr = errors.New("ledger write fail")
	if _, err := h.resolveVerified(context.Background(), vm, tfOp, validPreflightRes); !errors.Is(err, ledger.resolveErr) {
		t.Fatalf("preflight ledger err = %v, want %v", err, ledger.resolveErr)
	}
	ledger.resolveErr = nil
	resolved, err := h.resolveVerified(context.Background(), vm, tfOp, validPreflightRes)
	if err == nil || !strings.Contains(err.Error(), "Terraform preflight failed") || resolved.ID != vm.ID {
		t.Fatalf("valid preflight got resolved=%+v err=%v", resolved, err)
	}
	if ledger.lastRes.Source != "terraform_preflight" || ledger.lastRes.Outcome != "failed" {
		t.Fatalf("unexpected preflight resolution: %+v", ledger.lastRes)
	}

	badEvidence := []scaleset.Result{
		{ProviderTaskID: "t1", TerraformEvidence: &scaleset.TerraformEvidence{Outcome: "succeeded", PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ReconciliationSHA256: w37DigestC, ObservedAt: now}},
		{TerraformEvidence: &scaleset.TerraformEvidence{Outcome: "unknown", PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ReconciliationSHA256: w37DigestC, ObservedAt: now}},
		{TerraformEvidence: &scaleset.TerraformEvidence{Outcome: "succeeded", PlanSHA256: "not-hex", StateIdentitySHA256: w37DigestB, ReconciliationSHA256: w37DigestC, ObservedAt: now}},
		{TerraformEvidence: &scaleset.TerraformEvidence{Outcome: "succeeded", PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB, ReconciliationSHA256: w37DigestC, ObservedAt: now.Add(-60 * time.Second)}},
	}
	for i, res := range badEvidence {
		if _, err := h.resolveVerified(context.Background(), vm, tfOp, res); err == nil {
			t.Errorf("badEvidence[%d]: expected error, got nil", i)
		}
	}

	tfSucceeded := scaleset.Result{
		TerraformEvidence: &scaleset.TerraformEvidence{
			Outcome:              "succeeded",
			PlanSHA256:           w37DigestA,
			StateIdentitySHA256:  w37DigestB,
			ReconciliationSHA256: w37DigestC,
			StateHasVM:           true,
			VMStatus:             "running",
			ObservedAt:           now,
		},
	}
	if resolved, err := h.resolveVerified(context.Background(), vm, tfOp, tfSucceeded); err != nil || resolved.ID != vm.ID {
		t.Fatalf("tfSucceeded got resolved=%+v err=%v", resolved, err)
	}
	if ledger.lastRes.Source != "terraform_state" || ledger.lastRes.Outcome != "succeeded" {
		t.Fatalf("unexpected tfSucceeded resolution: %+v", ledger.lastRes)
	}

	tfFailed := scaleset.Result{
		TerraformEvidence: &scaleset.TerraformEvidence{
			Outcome:              "failed",
			PlanSHA256:           w37DigestA,
			StateIdentitySHA256:  w37DigestB,
			ReconciliationSHA256: w37DigestC,
			VMAbsent:             true,
			ObservedAt:           now,
		},
	}
	if resolved, err := h.resolveVerified(context.Background(), vm, tfOp, tfFailed); err == nil || !strings.Contains(err.Error(), "no effect") || resolved.ID != vm.ID {
		t.Fatalf("tfFailed got resolved=%+v err=%v", resolved, err)
	}

	ledger.resolveErr = errors.New("tf resolve err")
	if _, err := h.resolveVerified(context.Background(), vm, tfOp, tfSucceeded); !errors.Is(err, ledger.resolveErr) {
		t.Fatalf("tf resolveErr = %v, want %v", err, ledger.resolveErr)
	}
	ledger.resolveErr = nil

	directOp := store.RunnerVMOperation{ID: w37ValidID, Generation: 3, Kind: "clone", ProviderKind: store.ProviderKindDirect}
	ledger.recordTaskErr = errors.New("task id persist fail")
	if _, err := h.resolveVerified(context.Background(), vm, directOp, scaleset.Result{ProviderTaskID: "UPID:1"}); !errors.Is(err, ledger.recordTaskErr) {
		t.Fatalf("recordTaskErr = %v, want %v", err, ledger.recordTaskErr)
	}
	ledger.recordTaskErr = nil

	if _, err := h.resolveVerified(context.Background(), vm, directOp, scaleset.Result{ProviderTaskID: "UPID:1"}); err != nil {
		t.Fatalf("direct task id err = %v", err)
	}
	if ledger.lastRes.Source != "provider_task_id" {
		t.Fatalf("expected source provider_task_id, got %q", ledger.lastRes.Source)
	}

	if _, err := h.resolveVerified(context.Background(), vm, directOp, scaleset.Result{AlreadySatisfied: true, VM: &scaleset.VM{Identity: scaleset.Identity{Name: "ra8-vm-1"}}}); err != nil {
		t.Fatalf("clone_marker err = %v", err)
	}
	if ledger.lastRes.Source != "clone_marker" {
		t.Fatalf("expected source clone_marker, got %q", ledger.lastRes.Source)
	}

	if _, err := h.resolveVerified(context.Background(), vm, directOp, scaleset.Result{}); err == nil {
		t.Fatal("expected error when neither ProviderTaskID nor clone_marker present")
	}
}

func TestW37ScalerGitHubRunnerObserverAllPaths(t *testing.T) {
	admin := &w37RunnerAdminStub{
		runners: map[int]github.RunnerIdentity{
			77: {ID: 77, Name: "runner-slot-1"},
		},
	}
	if _, err := NewGitHubRunnerObserver(0, map[string]string{"slot-1": "ra8-vm-1"}, nil, admin); err == nil {
		t.Fatal("expected error for scaleSetID=0")
	}
	if _, err := NewGitHubRunnerObserver(42, nil, nil, admin); err == nil {
		t.Fatal("expected error for empty instanceNames")
	}
	if _, err := NewGitHubRunnerObserver(42, map[string]string{"slot-1": "ra8-vm-1"}, nil, nil); err == nil {
		t.Fatal("expected error for nil admin")
	}

	obs, err := NewGitHubRunnerObserver(42, map[string]string{"slot-1": "ra8-vm-1"}, map[string]string{"slot-1": "runner-slot-1"}, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver err = %v", err)
	}

	if _, err := obs.RunnerExists(context.Background(), 0); err == nil {
		t.Fatal("expected error for runnerID=0")
	}
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := obs.RunnerExists(canceledCtx, 77); err == nil {
		t.Fatal("expected error for canceled ctx")
	}
	admin.lookupErr = errors.New("gh api 500")
	if _, err := obs.RunnerExists(context.Background(), 77); err == nil {
		t.Fatal("expected error when admin.RunnerByID fails")
	}
	admin.lookupErr = nil
	exists, err := obs.RunnerExists(context.Background(), 77)
	if err != nil || !exists {
		t.Fatalf("RunnerExists(77) = %v, %v; want true, nil", exists, err)
	}
	exists, err = obs.RunnerExists(context.Background(), 999)
	if err != nil || exists {
		t.Fatalf("RunnerExists(999) = %v, %v; want false, nil", exists, err)
	}

	vm := store.RunnerVM{
		ID:              w37ValidID,
		ScaleSetID:      42,
		InstanceID:      "slot-1",
		Name:            "ra8-vm-1",
		State:           "running",
		Generation:      2,
		JobID:           "job-1",
		RunnerRequestID: 100,
		WorkflowRunID:   500,
		Repository:      "bsikar/ra8-ci",
		WorkflowRef:     "refs/heads/main",
	}
	startedJob := github.Job{
		Kind:            actionsscaleset.MessageTypeJobStarted,
		JobID:           "job-1",
		RunnerRequestID: 100,
		WorkflowRunID:   500,
		Owner:           "bsikar",
		Repository:      "ra8-ci",
		WorkflowRef:     "refs/heads/main",
		RunnerID:        77,
		RunnerName:      "runner-slot-1",
	}
	if _, err := obs.Registered(canceledCtx, vm, startedJob); err == nil {
		t.Fatal("expected Registered error on canceled ctx")
	}
	notStarted := startedJob
	notStarted.Kind = actionsscaleset.MessageTypeJobAssigned
	if _, err := obs.Registered(context.Background(), vm, notStarted); err == nil {
		t.Fatal("expected Registered error on non-started job")
	}
	wrongJob := startedJob
	wrongJob.JobID = "job-other"
	if _, err := obs.Registered(context.Background(), vm, wrongJob); err == nil {
		t.Fatal("expected Registered error on mismatched JobID")
	}
	wrongRunner := startedJob
	wrongRunner.RunnerName = "wrong-name"
	if _, err := obs.Registered(context.Background(), vm, wrongRunner); err == nil {
		t.Fatal("expected Registered error on mismatched RunnerName")
	}
	admin.lookupErr = errors.New("api down")
	if _, err := obs.Registered(context.Background(), vm, startedJob); err == nil {
		t.Fatal("expected Registered error on admin lookup error")
	}
	admin.lookupErr = nil
	admin.runners[77] = github.RunnerIdentity{ID: 77, Name: "someone-else"}
	if _, err := obs.Registered(context.Background(), vm, startedJob); err == nil {
		t.Fatal("expected Registered error on identity mismatch")
	}
	delete(admin.runners, 77)
	if _, err := obs.Registered(context.Background(), vm, startedJob); err == nil {
		t.Fatal("expected Registered error when runner missing in GitHub")
	}
	admin.runners[77] = github.RunnerIdentity{ID: 77, Name: "runner-slot-1"}
	regObs, err := obs.Registered(context.Background(), vm, startedJob)
	if err != nil || regObs.RunnerID != 77 || regObs.RunnerName != "runner-slot-1" {
		t.Fatalf("Registered happy path = %+v, %v", regObs, err)
	}

	drainVM := vm
	drainVM.State = "draining"
	drainVM.CleanupRequested = true
	drainVM.ExternalRunnerID = 77
	drainVM.ExternalRunnerName = "runner-slot-1"
	completedJob := startedJob
	completedJob.Kind = actionsscaleset.MessageTypeJobCompleted
	completedJob.Result = "succeeded"
	completedJob.FinishTime = time.Now().UTC()

	if _, err := obs.DrainAndDeregister(context.Background(), vm, completedJob); err == nil {
		t.Fatal("expected DrainAndDeregister error when not draining/cleanup")
	}
	if _, err := obs.DrainAndDeregister(context.Background(), drainVM, startedJob); err == nil {
		t.Fatal("expected DrainAndDeregister error on non-completed job")
	}
	admin.removeErr = errors.New("remove failed")
	if _, err := obs.DrainAndDeregister(context.Background(), drainVM, completedJob); err == nil {
		t.Fatal("expected DrainAndDeregister error when RemoveRunner fails")
	}
	admin.removeErr = nil
	admin.keepAfterRm = true
	if _, err := obs.DrainAndDeregister(context.Background(), drainVM, completedJob); err == nil {
		t.Fatal("expected DrainAndDeregister error when runner still exists after RemoveRunner")
	}
	admin.keepAfterRm = false
	drainObs, err := obs.DrainAndDeregister(context.Background(), drainVM, completedJob)
	if err != nil || !drainObs.Drained || !drainObs.RunnerDeregistered {
		t.Fatalf("DrainAndDeregister happy = %+v, %v", drainObs, err)
	}
}

func TestW37ScalerConcurrencyGuardrailsNewHandlerAndHelpers(t *testing.T) {
	baseCfg := w37BaseOptions()
	l := &w37ConcurrencyLedger{}
	vms := &lifecycleStubProvider{}
	meta := stubMetadata{}
	boot := stubBootstrapper{}
	runObs := stubRunnerObserver{}
	adm := stubAdmission{}

	if _, err := NewHandler(baseCfg, nil, vms, meta, boot, runObs, adm); err == nil {
		t.Fatal("expected NewHandler error for nil ledger")
	}
	dupCfg := baseCfg
	dupCfg.InstanceIDs = []string{"slot-1", "slot-1"}
	if _, err := NewHandler(dupCfg, l, vms, meta, boot, runObs, adm); err == nil {
		t.Fatal("expected NewHandler error for duplicate instance ID")
	}
	badBatch := baseCfg
	badBatch.MaxReconcileBatch = 1001
	if _, err := NewHandler(badBatch, l, vms, meta, boot, runObs, adm); err == nil {
		t.Fatal("expected NewHandler error for batch > 1000")
	}
	badRepo := baseCfg
	badRepo.Repository = "invalid-no-slash"
	if _, err := NewHandler(badRepo, l, vms, meta, boot, runObs, adm); err == nil {
		t.Fatal("expected NewHandler error for invalid repository")
	}
	badCaps := baseCfg
	badCaps.MaxConcurrentVMs = -1
	if _, err := NewHandler(badCaps, l, vms, meta, boot, runObs, adm); err == nil {
		t.Fatal("expected NewHandler error for negative MaxConcurrentVMs")
	}
	badIdle := baseCfg
	badIdle.PostBootIdleTimeout = time.Millisecond
	if _, err := NewHandler(badIdle, l, vms, meta, boot, runObs, adm); err == nil {
		t.Fatal("expected NewHandler error for invalid PostBootIdleTimeout")
	}
	if got := (Options{}).postBootIdleTimeout(); got != store.DefaultPostBootIdleTimeout {
		t.Fatalf("default postBootIdleTimeout = %v, want %v", got, store.DefaultPostBootIdleTimeout)
	}
	if got := (Options{PostBootIdleTimeout: 3 * time.Minute}).postBootIdleTimeout(); got != 3*time.Minute {
		t.Fatalf("custom postBootIdleTimeout = %v, want 3m", got)
	}

	nonGuard := &Handler{config: Options{Provider: "azure", Location: "eastus", MaxConcurrentVMs: 2}, ledger: &w37ResolveLedger{}}
	if _, _, err := nonGuard.reserveWithGuardrails(context.Background(), github.Job{JobID: "j1"}, store.RunnerVMInput{}); err == nil {
		t.Fatalf("non-guardrail ledger expected error, got nil")
	}

	var blockedPayloads []map[string]any
	cfg := baseCfg
	cfg.MaxConcurrentVMs = 2
	cfg.MaxRepoConcurrentVMs = 1
	cfg.OnConcurrencyGuardrailBlocked = func(p map[string]any) {
		blockedPayloads = append(blockedPayloads, p)
	}
	h, err := NewHandler(cfg, l, vms, meta, boot, runObs, adm)
	if err != nil {
		t.Fatalf("NewHandler valid err = %v", err)
	}

	sampleIn := store.RunnerVMInput{Repository: "bsikar/ra8-ci", Provider: "azure", Location: "eastus"}
	l.providerErr = errors.New("count provider fail")
	if _, _, err := h.reserveWithGuardrails(context.Background(), github.Job{JobID: "j1"}, sampleIn); !errors.Is(err, l.providerErr) {
		t.Fatalf("providerErr = %v", err)
	}
	l.providerErr = nil

	l.providerActive = 2
	if _, _, err := h.reserveWithGuardrails(context.Background(), github.Job{JobID: "j1"}, sampleIn); !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("provider cap err = %v, want ErrCapacityReached", err)
	}
	l.providerActive = 1
	l.repoErr = errors.New("count repo fail")
	if _, _, err := h.reserveWithGuardrails(context.Background(), github.Job{JobID: "j2"}, sampleIn); !errors.Is(err, l.repoErr) {
		t.Fatalf("repoErr = %v", err)
	}
	l.repoErr = nil
	l.repoActive = 1
	if _, _, err := h.reserveWithGuardrails(context.Background(), github.Job{JobID: "j2"}, sampleIn); !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("repo cap err = %v, want ErrCapacityReached", err)
	}
	if len(blockedPayloads) != 2 {
		t.Fatalf("blockedPayloads len = %d, want 2", len(blockedPayloads))
	}
	l.repoActive = 0
	if _, _, err := h.reserveWithGuardrails(context.Background(), github.Job{JobID: "j3"}, sampleIn); err != nil {
		t.Fatalf("under-cap reserveWithGuardrails err = %v", err)
	}

	if err := h.Process(context.Background(), github.Message{ScaleSetID: 42}); err != nil {
		t.Fatalf("empty Process err = %v", err)
	}
	var nilCtx context.Context
	if err := h.Process(nilCtx, github.Message{ScaleSetID: 42}); err == nil {
		t.Fatal("expected Process error on nil ctx")
	}
	if err := h.Process(context.Background(), github.Message{ScaleSetID: 999}); err == nil {
		t.Fatal("expected Process error on mismatched ScaleSetID")
	}
	var nilHandler *Handler
	if err := nilHandler.Process(context.Background(), github.Message{ScaleSetID: 42}); err == nil {
		t.Fatal("expected nilHandler.Process error")
	}

	woke := 0
	hookCtx := WithOnReserved(context.Background(), func() { woke++ })
	NotifySlotReserved(hookCtx)
	NotifySlotReserved(context.Background())
	if woke != 1 {
		t.Fatalf("slot reserved hook woke=%d, want 1", woke)
	}

	if !containsID([]string{"a", "b"}, "b") || containsID([]string{"a", "b"}, "c") {
		t.Fatal("containsID check failed")
	}
	if !compatibleRunnerRequestID(0, 5) || !compatibleRunnerRequestID(5, 0) || !compatibleRunnerRequestID(5, 5) || compatibleRunnerRequestID(5, 6) {
		t.Fatal("compatibleRunnerRequestID check failed")
	}
	if got := jobFullRepository(github.Job{Owner: "bsikar", Repository: "ra8-ci"}); got != "bsikar/ra8-ci" {
		t.Fatalf("jobFullRepository = %q", got)
	}
	if got := jobFullRepository(github.Job{Repository: "bsikar/ra8-ci"}); got != "" {
		t.Fatalf("jobFullRepository slash = %q", got)
	}
	if got := jobFullRepository(github.Job{Repository: "solo"}); got != "" {
		t.Fatalf("jobFullRepository solo = %q, want empty", got)
	}

	unclaimedExpired := 0
	h.config.OnUnclaimedExpired = func() { unclaimedExpired++ }
	unclaimedVM := store.RunnerVM{
		ID:         w37ValidID,
		Repository: "bsikar/ra8-ci",
		State:      "running",
	}
	l.vmByJob = map[string]store.RunnerVM{"job-cancel": unclaimedVM}
	l.expireResult = true
	if err := h.expireCanceledUnclaimed(context.Background(), github.Job{JobID: "job-cancel", Owner: "bsikar", Repository: "ra8-ci"}); err != nil {
		t.Fatalf("expireCanceledUnclaimed err = %v", err)
	}
	if unclaimedExpired != 1 {
		t.Fatalf("unclaimedExpired = %d, want 1", unclaimedExpired)
	}
}

func TestW37ScalerObserverAndResolveConcurrentRace(t *testing.T) {
	admin := &w37RunnerAdminStub{
		runners: map[int]github.RunnerIdentity{
			77: {ID: 77, Name: "runner-slot-1"},
		},
	}
	obs, err := NewGitHubRunnerObserver(42, map[string]string{"slot-1": "ra8-vm-1"}, map[string]string{"slot-1": "runner-slot-1"}, admin)
	if err != nil {
		t.Fatalf("NewGitHubRunnerObserver err = %v", err)
	}
	ledger := &w37ConcurrencyLedger{providerActive: 1, repoActive: 0}
	cfg := w37BaseOptions()
	cfg.MaxConcurrentVMs = 4
	cfg.MaxRepoConcurrentVMs = 2
	h := &Handler{config: cfg, ledger: ledger}

	vm := store.RunnerVM{
		ID: w37ValidID, ScaleSetID: 42, InstanceID: "slot-1", Name: "ra8-vm-1",
		State: "running", Generation: 2, JobID: "job-1", RunnerRequestID: 100,
		WorkflowRunID: 500, Repository: "bsikar/ra8-ci", WorkflowRef: "refs/heads/main",
	}
	job := github.Job{
		Kind: actionsscaleset.MessageTypeJobStarted, JobID: "job-1", RunnerRequestID: 100,
		WorkflowRunID: 500, Owner: "bsikar", Repository: "ra8-ci",
		WorkflowRef: "refs/heads/main", RunnerID: 77, RunnerName: "runner-slot-1",
	}
	tfOp := store.RunnerVMOperation{
		ID: w37ValidID, Generation: 2, Kind: "clone",
		ProviderKind: store.ProviderKindTerraform, PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB,
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, rErr := obs.Registered(context.Background(), vm, job); rErr != nil {
					errCh <- rErr
					return
				}
				if _, eErr := obs.RunnerExists(context.Background(), 77); eErr != nil {
					errCh <- eErr
					return
				}
				if _, _, cErr := h.reserveWithGuardrails(context.Background(), job, store.RunnerVMInput{Repository: "bsikar/ra8-ci", Provider: cfg.Provider, Location: cfg.Location}); cErr != nil {
					errCh <- cErr
					return
				}
				res := scaleset.Result{
					TerraformEvidence: &scaleset.TerraformEvidence{
						Outcome: "succeeded", PlanSHA256: w37DigestA,
						StateIdentitySHA256: w37DigestB, ReconciliationSHA256: w37DigestC,
						StateHasVM: true, ObservedAt: time.Now().UTC(),
					},
				}
				if _, vErr := h.resolveVerified(context.Background(), vm, tfOp, res); vErr != nil {
					errCh <- vErr
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent scaler race error: %v", err)
	}
}

func FuzzScalerResolveVerifiedAndHelpersW37(f *testing.F) {
	f.Add("bsikar", "ra8-ci", int64(10), int64(10), "succeeded", w37DigestA)
	f.Add("", "bsikar/ra8-ci", int64(0), int64(7), "failed", "bad")
	f.Add("owner", "repo", int64(3), int64(4), "bogus", w37DigestB)
	f.Fuzz(func(t *testing.T, owner, repo string, reqA, reqB int64, outcome, digest string) {
		full := jobFullRepository(github.Job{Owner: owner, Repository: repo})
		if full != "" && !strings.Contains(full, "/") {
			t.Fatalf("jobFullRepository(%q, %q) = %q missing slash", owner, repo, full)
		}
		compat := compatibleRunnerRequestID(reqA, reqB)
		if reqA > 0 && reqB > 0 && reqA != reqB && compat {
			t.Fatalf("compatibleRunnerRequestID(%d, %d) = true, want false", reqA, reqB)
		}
		ledger := &w37ResolveLedger{}
		h := &Handler{config: w37BaseOptions(), ledger: ledger}
		vm := store.RunnerVM{ID: w37ValidID, Generation: 1}
		op := store.RunnerVMOperation{
			ID: w37ValidID, Generation: 1, Kind: "clone",
			ProviderKind: store.ProviderKindTerraform, PlanSHA256: w37DigestA, StateIdentitySHA256: w37DigestB,
		}
		res := scaleset.Result{
			TerraformEvidence: &scaleset.TerraformEvidence{
				Outcome: outcome, PlanSHA256: digest,
				StateIdentitySHA256: w37DigestB, ReconciliationSHA256: w37DigestC,
				ObservedAt: time.Now().UTC(),
			},
		}
		_, err := h.resolveVerified(context.Background(), vm, op, res)
		if outcome != "succeeded" && err == nil {
			t.Fatalf("expected error for outcome=%q digest=%q", outcome, digest)
		}
	})
}

func (l *w37ConcurrencyLedger) CloudSpendSummary(_ context.Context, now time.Time) (store.CloudSpendSummary, error) {
	return store.CloudSpendSummary{MeasuredAt: now}, nil
}

func (l *w37ConcurrencyLedger) ReserveRunnerVMWithGuardrails(_ context.Context, _ string, in store.RunnerVMInput, _ time.Duration, guard store.CloudGuardrailOptions) (store.RunnerVM, bool, error) {
	if l.providerErr != nil {
		return store.RunnerVM{}, false, l.providerErr
	}
	if guard.MaxConcurrentVMs > 0 && l.providerActive >= guard.MaxConcurrentVMs {
		return store.RunnerVM{}, false, fmt.Errorf("%w: provider %s/%s active VMs (%d) reached max_concurrent_vms (%d)",
			store.ErrCapacityReached, in.Provider, in.Location, l.providerActive, guard.MaxConcurrentVMs)
	}
	if l.repoErr != nil {
		return store.RunnerVM{}, false, l.repoErr
	}
	if guard.MaxRepoConcurrentVMs > 0 && in.Repository != "" && l.repoActive >= guard.MaxRepoConcurrentVMs {
		return store.RunnerVM{}, false, fmt.Errorf("%w: repository %s provider %s active VMs (%d) reached max_per_repo_vms (%d)",
			store.ErrCapacityReached, in.Repository, in.Provider, l.repoActive, guard.MaxRepoConcurrentVMs)
	}
	return store.RunnerVM{ID: w37ValidID, RunnerVMInput: in}, true, nil
}
