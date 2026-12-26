// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	ghscaleset "github.com/actions/scaleset"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const approvalID = "0195a3f1-7b4d-7000-8000-000000009999"

func TestCheckBatchBranchIsolation(t *testing.T) {
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4569/merge"
	otherPR := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4571/merge"
	allowed := []string{mainRef}

	if err := CheckBatchBranchIsolation(allowed, github.Job{WorkflowRef: otherPR}, []github.Job{{WorkflowRef: prRef}}); err != nil {
		t.Fatalf("two non-HIL PR refs should not conflict: %v", err)
	}
	if err := CheckBatchBranchIsolation(allowed, github.Job{WorkflowRef: mainRef}, []github.Job{{WorkflowRef: mainRef}}); err != nil {
		t.Fatalf("identical HIL refs should not conflict: %v", err)
	}
	if err := CheckBatchBranchIsolation(allowed, github.Job{WorkflowRef: mainRef}, []github.Job{{WorkflowRef: prRef}}); !errors.Is(err, ErrHILBranchConflict) {
		t.Fatalf("main vs PR should return ErrHILBranchConflict, got %v", err)
	}
	if err := CheckBatchBranchIsolation(allowed, github.Job{WorkflowRef: prRef}, []github.Job{{WorkflowRef: mainRef}}); !errors.Is(err, ErrHILBranchConflict) {
		t.Fatalf("PR vs main should return ErrHILBranchConflict, got %v", err)
	}
}

type concurrencyLedger struct {
	mu  sync.Mutex
	vms map[string]store.RunnerVM
	ops map[string]store.RunnerVMOperation
	seq int
}

func newConcurrencyLedger() *concurrencyLedger {
	return &concurrencyLedger{
		vms: make(map[string]store.RunnerVM),
		ops: make(map[string]store.RunnerVMOperation),
	}
}

func (l *concurrencyLedger) CountActiveRunnerVMs(_ context.Context, provider, location string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, vm := range l.vms {
		if vm.State != "released" && vm.Provider == provider && vm.Location == location {
			n++
		}
	}
	return n, nil
}

func (l *concurrencyLedger) CountActiveRunnerVMsForRepoScaleSetProvider(_ context.Context, repository string, scaleSetID int64, provider string) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, vm := range l.vms {
		if vm.State != "released" && vm.Repository == repository && vm.ScaleSetID == scaleSetID && vm.Provider == provider {
			n++
		}
	}
	return n, nil
}

func (l *concurrencyLedger) GetRunnerVMByJob(_ context.Context, scaleSetID int64, jobID string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, vm := range l.vms {
		if vm.ScaleSetID == scaleSetID && vm.JobID == jobID {
			return vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *concurrencyLedger) GetRunnerVMByExternalRunner(_ context.Context, scaleSetID, runnerID int64, runnerName string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, vm := range l.vms {
		if vm.ScaleSetID == scaleSetID && vm.ExternalRunnerID == runnerID && vm.ExternalRunnerName == runnerName {
			return vm, nil
		}
	}
	return store.RunnerVM{}, store.ErrNotFound
}

func (l *concurrencyLedger) GetRunnerVM(_ context.Context, id string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm, ok := l.vms[id]
	if !ok {
		return store.RunnerVM{}, store.ErrNotFound
	}
	return vm, nil
}

func (l *concurrencyLedger) GetRunnerVMOperation(_ context.Context, id string) (store.RunnerVMOperation, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	op, ok := l.ops[id]
	if !ok {
		return store.RunnerVMOperation{}, store.ErrNotFound
	}
	return op, nil
}

func (l *concurrencyLedger) CloudSpendSummary(_ context.Context, now time.Time) (store.CloudSpendSummary, error) {
	return store.CloudSpendSummary{MeasuredAt: now}, nil
}

func (l *concurrencyLedger) ReserveRunnerVMWithGuardrails(_ context.Context, _ string, input store.RunnerVMInput, lease time.Duration, guard store.CloudGuardrailOptions) (store.RunnerVM, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	providerActive, repoActive := 0, 0
	for _, vm := range l.vms {
		if vm.State == "released" {
			continue
		}
		if vm.ScaleSetID == input.ScaleSetID && vm.JobID == input.JobID {
			return store.RunnerVM{}, false, store.ErrConflict
		}
		if vm.Provider == input.Provider && vm.Location == input.Location {
			providerActive++
		}
		if vm.Repository == input.Repository && vm.ScaleSetID == input.ScaleSetID && vm.Provider == input.Provider {
			repoActive++
		}
		if vm.Provider == input.Provider && vm.InstanceID == input.InstanceID {
			return store.RunnerVM{}, false, store.ErrConflict
		}
	}
	if guard.MaxConcurrentVMs > 0 && providerActive >= guard.MaxConcurrentVMs {
		return store.RunnerVM{}, false, fmt.Errorf("%w: provider %s/%s active VMs (%d) reached max_concurrent_vms (%d)",
			store.ErrCapacityReached, input.Provider, input.Location, providerActive, guard.MaxConcurrentVMs)
	}
	if guard.MaxRepoConcurrentVMs > 0 && input.Repository != "" && repoActive >= guard.MaxRepoConcurrentVMs {
		return store.RunnerVM{}, false, fmt.Errorf("%w: repository %s provider %s active VMs (%d) reached max_per_repo_vms (%d)",
			store.ErrCapacityReached, input.Repository, input.Provider, repoActive, guard.MaxRepoConcurrentVMs)
	}
	l.seq++
	id, _ := store.NewID()
	now := time.Now().UTC()
	vm := store.RunnerVM{
		ID:                id,
		RunnerVMInput:     input,
		State:             "reserved",
		Generation:        1,
		CreatedAt:         now,
		UpdatedAt:         now,
		UnclaimedDeadline: now.Add(lease),
	}
	l.vms[id] = vm
	return vm, true, nil
}

func (l *concurrencyLedger) ReserveRunnerVM(_ context.Context, _ string, input store.RunnerVMInput, lease time.Duration) (store.RunnerVM, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, vm := range l.vms {
		if vm.State == "released" {
			continue
		}
		if vm.ScaleSetID == input.ScaleSetID && vm.JobID == input.JobID {
			return store.RunnerVM{}, false, store.ErrConflict
		}
		if vm.Provider == input.Provider && vm.InstanceID == input.InstanceID {
			return store.RunnerVM{}, false, store.ErrConflict
		}
	}
	l.seq++
	id, _ := store.NewID()
	now := time.Now().UTC()
	vm := store.RunnerVM{
		ID:                id,
		RunnerVMInput:     input,
		State:             "reserved",
		Generation:        1,
		CreatedAt:         now,
		UpdatedAt:         now,
		UnclaimedDeadline: now.Add(lease),
	}
	l.vms[id] = vm
	return vm, true, nil
}

func (l *concurrencyLedger) BeginRunnerVMOperation(_ context.Context, _ string, vmID string, gen int64, kind string, _ store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm := l.vms[vmID]
	l.seq++
	opID, _ := store.NewID()
	op := store.RunnerVMOperation{
		ID:           opID,
		RunnerVMID:   vmID,
		Generation:   gen,
		Kind:         kind,
		ProviderKind: store.ProviderKindDirect,
		Status:       "unresolved",
	}
	l.ops[opID] = op
	vm.UnknownOutcome = true
	vm.CurrentOperationID = opID
	if kind == "clone" {
		vm.CreationOperationID = opID
	}
	l.vms[vmID] = vm
	return op, nil
}

func (l *concurrencyLedger) RecordRunnerVMProviderTaskID(_ context.Context, _ string, _ string, _ int64, opID, taskID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	op := l.ops[opID]
	op.ProviderTaskID = taskID
	l.ops[opID] = op
	return nil
}

func (l *concurrencyLedger) ResolveRunnerVMOperation(_ context.Context, _ string, vmID string, _ int64, opID string, res store.RunnerVMResolution) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	op := l.ops[opID]
	op.Status = res.Outcome
	l.ops[opID] = op
	vm := l.vms[vmID]
	vm.UnknownOutcome = false
	vm.CurrentOperationID = ""
	if res.Outcome == "succeeded" {
		switch op.Kind {
		case "clone", "stop":
			vm.State = "stopped"
		case "start":
			vm.State = "running"
		case "destroy":
			vm.State = "released"
		}
	}
	vm.Generation++
	l.vms[vmID] = vm
	return vm, nil
}

func (l *concurrencyLedger) MarkRunnerVMRegistered(_ context.Context, _ string, vmID string, _ int64, extID int64, extName string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm := l.vms[vmID]
	vm.State = "registered"
	vm.ExternalRunnerID = extID
	vm.ExternalRunnerName = extName
	vm.Generation++
	l.vms[vmID] = vm
	return vm, nil
}

func (l *concurrencyLedger) MarkRunnerVMClaimed(_ context.Context, _ string, vmID string) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm := l.vms[vmID]
	now := time.Now().UTC()
	vm.ClaimedAt = &now
	l.vms[vmID] = vm
	return vm, nil
}

func (l *concurrencyLedger) ExpireUnclaimedRunnerVM(_ context.Context, _ string, vmID string) (store.RunnerVM, bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm := l.vms[vmID]
	vm.UnclaimedDeadline = time.Now().UTC().Add(-time.Second)
	l.vms[vmID] = vm
	return vm, true, nil
}

func (l *concurrencyLedger) MarkRunnerVMDraining(_ context.Context, _ string, vmID string, _ int64) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm := l.vms[vmID]
	vm.CleanupRequested = true
	vm.State = "draining"
	vm.Generation++
	l.vms[vmID] = vm
	return vm, nil
}

func (l *concurrencyLedger) ListUnresolvedRunnerVMs(_ context.Context, scaleSetID int64, _ int) ([]store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.ScaleSetID == scaleSetID && vm.UnknownOutcome {
			out = append(out, vm)
		}
	}
	return out, nil
}

func (l *concurrencyLedger) ListExpiredUnclaimedRunnerVMs(_ context.Context, _ int64, _ time.Time, _ int) ([]store.RunnerVM, error) {
	return nil, nil
}

func (l *concurrencyLedger) RecordRunnerVMBootstrapEvidence(_ context.Context, _ string, _ store.RunnerVMBootstrapEvidence) error {
	return nil
}

func (l *concurrencyLedger) ListActiveRegisteredRunnerVMs(_ context.Context, scaleSetID int64, _ time.Time, _ int) ([]store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.ScaleSetID == scaleSetID && vm.State == "registered" && vm.ClaimedAt != nil {
			out = append(out, vm)
		}
	}
	return out, nil
}

func (l *concurrencyLedger) ReleaseOrphanedRegisteredRunnerVM(_ context.Context, _ string, reservationID string, _ int64) (store.RunnerVM, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	vm := l.vms[reservationID]
	vm.State = "released"
	vm.Generation++
	l.vms[reservationID] = vm
	return vm, nil
}

type noopMeta struct{}

func (noopMeta) Resolve(_ context.Context, job github.Job) (Metadata, error) {
	return Metadata{
		JobID:           job.JobID,
		WorkflowRunID:   job.WorkflowRunID,
		WorkflowAttempt: 1,
		Repository:      job.Owner + "/" + job.Repository,
		CommitSHA:       "0123456789abcdef0123456789abcdef01234567",
	}, nil
}

type noopAdmission struct{}

func (noopAdmission) Allow(context.Context, github.Job) error { return nil }

type noopBootstrap struct{}

func (noopBootstrap) Prepare(_ context.Context, vm store.RunnerVM) (BootstrapReceipt, error) {
	now := time.Now().UTC()
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	return BootstrapReceipt{
		ReservationID:      vm.ID,
		InstanceID:         vm.InstanceID,
		CommitSHA:          vm.CommitSHA,
		GuestOS:            "linux",
		GuestArchitecture:  "amd64",
		ServiceAccount:     "ra8ci",
		RunnerBinarySHA256: sha,
		AgentBinarySHA256:  sha,
		ReadinessSHA256:    sha,
		JITConfigSHA256:    sha,
		JITConfigExpiresAt: now.Add(time.Hour),
		EvidenceID:         approvalID,
		PreparedAt:         now,
	}, nil
}

type stubBillingObserver struct {
	runnerExists bool
}

func (o *stubBillingObserver) Registered(_ context.Context, vm store.RunnerVM, _ github.Job) (RunnerObservation, error) {
	return RunnerObservation{RunnerID: vm.ExternalRunnerID, RunnerName: vm.ExternalRunnerName, EvidenceID: approvalID, ObservedAt: time.Now().UTC()}, nil
}

func (o *stubBillingObserver) DrainAndDeregister(_ context.Context, vm store.RunnerVM, _ github.Job) (RunnerObservation, error) {
	return RunnerObservation{
		RunnerID:           vm.ExternalRunnerID,
		RunnerName:         vm.ExternalRunnerName,
		EvidenceID:         approvalID,
		ObservedAt:         time.Now().UTC(),
		Drained:            true,
		NoActiveJob:        true,
		RunnerDeregistered: true,
	}, nil
}

func (o *stubBillingObserver) RunnerExists(_ context.Context, _ int64) (bool, error) {
	return o.runnerExists, nil
}

type billingDisabledProvider struct {
	getErr       error
	stopRes      scaleset.Result
	stopErr      error
	destroyRes   scaleset.Result
	destroyErr   error
	reconcileRes scaleset.Result
	reconcileErr error
}

func (p *billingDisabledProvider) Get(_ context.Context, id scaleset.Identity) (scaleset.VM, error) {
	if p.getErr != nil {
		return scaleset.VM{}, p.getErr
	}
	return scaleset.VM{Identity: id, Status: "stopped", ConfigDigest: "0123456789abcdef0123456789abcdef01234567"}, nil
}
func (p *billingDisabledProvider) Clone(_ context.Context, action scaleset.Action, spec scaleset.CloneSpec) (scaleset.Result, error) {
	vm := scaleset.VM{Identity: spec.Target, Status: "stopped", ConfigDigest: "0123456789abcdef0123456789abcdef01234567"}
	return scaleset.Result{VM: &vm, ProviderTaskID: "task-" + action.ID}, nil
}
func (p *billingDisabledProvider) Start(_ context.Context, action scaleset.Action, id scaleset.Identity) (scaleset.Result, error) {
	vm := scaleset.VM{Identity: id, Status: "running", ConfigDigest: "0123456789abcdef0123456789abcdef01234567"}
	return scaleset.Result{VM: &vm, ProviderTaskID: "task-" + action.ID}, nil
}
func (p *billingDisabledProvider) Stop(_ context.Context, _ scaleset.Action, _ scaleset.Identity, _ scaleset.IdleProof) (scaleset.Result, error) {
	return p.stopRes, p.stopErr
}
func (p *billingDisabledProvider) Destroy(_ context.Context, _ scaleset.Action, _ scaleset.Identity, _ scaleset.DestroyProof) (scaleset.Result, error) {
	return p.destroyRes, p.destroyErr
}
func (p *billingDisabledProvider) Reconcile(_ context.Context, _ string, _ scaleset.Identity, _, _ string) (scaleset.Result, error) {
	return p.reconcileRes, p.reconcileErr
}

func TestHandlerConcurrencyGuardrailsMaxConcurrentAndPerRepoRace(t *testing.T) {
	ledger := newConcurrencyLedger()
	// Pre-seed 1 active Proxmox VM from another repository (ra8-emulator) on pve1.
	ledger.vms["other-repo-vm"] = store.RunnerVM{
		ID:    "other-repo-vm",
		State: "running",
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID: 3,
			Repository: "bsikar/ra8-emulator",
			Provider:   "proxmox",
			Location:   "pve1",
			InstanceID: "9023",
		},
	}

	var mu sync.Mutex
	var blockedEvents []map[string]any

	h, err := NewHandler(Options{
		Actor:                "ra8-ci-controller",
		ScaleSetID:           5,
		Repository:           "bsikar/ra8-firmware",
		Provider:             "proxmox",
		InstanceIDs:          []string{"9020", "9022", "9025", "9026"},
		InstanceNames:        map[string]string{"9020": "ra8-lab-ci-9020", "9022": "ra8-lab-ci-9022", "9025": "ra8-lab-ci-9025", "9026": "ra8-lab-ci-9026"},
		Location:             "pve1",
		Scope:                "ra8-tf-lab",
		Storage:              "ra8-tf-lab",
		TemplateID:           "9001",
		TemplateName:         "ra8-lab-debian-template",
		TemplateDigest:       "0123456789abcdef0123456789abcdef01234567",
		CleanupApprovalID:    approvalID,
		MaxConcurrentVMs:     3, // pve1 cap: 1 emulator VM already active -> at most 2 firmware VMs allowed!
		MaxRepoConcurrentVMs: 2,
		OnConcurrencyGuardrailBlocked: func(ev map[string]any) {
			mu.Lock()
			blockedEvents = append(blockedEvents, ev)
			mu.Unlock()
		},
	}, ledger, &billingDisabledProvider{}, noopMeta{}, noopBootstrap{}, &stubBillingObserver{}, noopAdmission{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Dispatch 4 concurrent jobs under -race; at most 2 must succeed and 2 must hit ErrCapacityReached.
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			job := github.Job{
				Kind:          ghscaleset.MessageTypeJobAssigned,
				JobID:         fmt.Sprintf("job-%d", idx),
				Owner:         "bsikar",
				Repository:    "ra8-firmware",
				WorkflowRunID: int64(100 + idx),
				WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			}
			_, errs[idx] = h.reservation(context.Background(), job)
		}(i)
	}
	wg.Wait()

	succeeded, capBlocked := 0, 0
	for _, err := range errs {
		if err == nil {
			succeeded++
		} else if errors.Is(err, store.ErrCapacityReached) {
			capBlocked++
		} else {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if succeeded != 2 || capBlocked != 2 {
		t.Fatalf("succeeded=%d capBlocked=%d, want 2 and 2", succeeded, capBlocked)
	}
	if len(blockedEvents) != 2 {
		t.Fatalf("blockedEvents=%d, want 2", len(blockedEvents))
	}
}

func TestHandlerBillingDisabledCleanupReconcileAndOrphanRelease(t *testing.T) {
	ctx := context.Background()
	ledger := newConcurrencyLedger()
	prov := &billingDisabledProvider{
		getErr:       fmt.Errorf("%w: HTTP 403 BILLING_DISABLED", scaleset.ErrBillingDisabled),
		stopRes:      scaleset.Result{ProviderTaskID: "gcp-stop-1", AlreadySatisfied: true},
		destroyRes:   scaleset.Result{ProviderTaskID: "gcp-destroy-1", AlreadySatisfied: true},
		reconcileErr: fmt.Errorf("%w: HTTP 403 BILLING_DISABLED", scaleset.ErrBillingDisabled),
	}
	obs := &stubBillingObserver{runnerExists: false}

	h, err := NewHandler(Options{
		Actor:             "ra8-ci-controller",
		ScaleSetID:        5,
		Repository:        "bsikar/ra8-firmware",
		Provider:          "gcp",
		InstanceIDs:       []string{"gcp-fw-1", "gcp-fw-2", "gcp-fw-4"},
		InstanceNames:     map[string]string{"gcp-fw-1": "ra8-gcp-fw-1", "gcp-fw-2": "ra8-gcp-fw-2", "gcp-fw-4": "ra8-gcp-fw-4"},
		Location:          "us-central1",
		Scope:             "ra8-ci-burst",
		Storage:           "pd-balanced",
		TemplateID:        "tpl-gcp",
		TemplateName:      "ra8-gcp-linux",
		TemplateDigest:    "0123456789abcdef0123456789abcdef01234567",
		CleanupApprovalID: approvalID,
	}, ledger, prov, noopMeta{}, noopBootstrap{}, obs, noopAdmission{})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	now := time.Now().UTC()
	// 1) Completed job cleanup succeeds even when h.vms.Get returns ErrBillingDisabled.
	ledger.vms["vm-fw-4"] = store.RunnerVM{
		ID:                 "vm-fw-4",
		State:              "registered",
		Generation:         2,
		ExternalRunnerID:   404,
		ExternalRunnerName: "runner-gcp-fw-4",
		ClaimedAt:          &now,
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID:     5,
			JobID:          "job-fw-4",
			WorkflowRunID:  400,
			Repository:     "bsikar/ra8-firmware",
			WorkflowRef:    "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			Provider:       "gcp",
			InstanceID:     "gcp-fw-4",
			Location:       "us-central1",
			Scope:          "ra8-ci-burst",
			Storage:        "pd-balanced",
			Name:           "ra8-gcp-fw-4",
			TemplateID:     "tpl-gcp",
			TemplateName:   "ra8-gcp-linux",
			TemplateDigest: "0123456789abcdef0123456789abcdef01234567",
		},
	}
	err = h.completed(ctx, github.Job{
		Kind:          ghscaleset.MessageTypeJobCompleted,
		JobID:         "job-fw-4",
		Owner:         "bsikar",
		Repository:    "ra8-firmware",
		WorkflowRunID: 400,
		WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
		RunnerID:      404,
		RunnerName:    "runner-gcp-fw-4",
		Result:        "failed",
		FinishTime:    now,
	})
	if err != nil {
		t.Fatalf("completed() under BILLING_DISABLED failed: %v", err)
	}
	if ledger.vms["vm-fw-4"].State != "released" {
		t.Fatalf("vm-fw-4 state = %q, want released", ledger.vms["vm-fw-4"].State)
	}

	// 2) Orphaned registered VM (like gcp-fw-1..3) is released when GitHub runner is absent and Get returns ErrBillingDisabled.
	ledger.vms["vm-fw-1"] = store.RunnerVM{
		ID:                 "vm-fw-1",
		State:              "registered",
		Generation:         2,
		ExternalRunnerID:   401,
		ExternalRunnerName: "runner-gcp-fw-1",
		ClaimedAt:          &now,
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID:     5,
			JobID:          "job-fw-1",
			WorkflowRunID:  401,
			Repository:     "bsikar/ra8-firmware",
			WorkflowRef:    "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			Provider:       "gcp",
			InstanceID:     "gcp-fw-1",
			Location:       "us-central1",
			Scope:          "ra8-ci-burst",
			Storage:        "pd-balanced",
			Name:           "ra8-gcp-fw-1",
			TemplateID:     "tpl-gcp",
			TemplateName:   "ra8-gcp-linux",
			TemplateDigest: "0123456789abcdef0123456789abcdef01234567",
		},
	}
	if err := h.reconcileOrphanedRegistered(ctx); err != nil {
		t.Fatalf("reconcileOrphanedRegistered: %v", err)
	}
	if ledger.vms["vm-fw-1"].State != "released" {
		t.Fatalf("vm-fw-1 state = %q, want released", ledger.vms["vm-fw-1"].State)
	}

	// 3) Unresolved direct clone operation interrupted by BILLING_DISABLED settles cleanly instead of staying unknown_outcome=true.
	ledger.ops["op-clone-2"] = store.RunnerVMOperation{
		ID:             "op-clone-2",
		RunnerVMID:     "vm-fw-2",
		Generation:     1,
		Kind:           "clone",
		ProviderKind:   store.ProviderKindDirect,
		ProviderTaskID: "gcp-clone-2",
		Status:         "unresolved",
	}
	ledger.vms["vm-fw-2"] = store.RunnerVM{
		ID:                 "vm-fw-2",
		State:              "reserved",
		Generation:         1,
		UnknownOutcome:     true,
		CurrentOperationID: "op-clone-2",
		RunnerVMInput: store.RunnerVMInput{
			ScaleSetID:     5,
			JobID:          "job-fw-2",
			WorkflowRunID:  402,
			Repository:     "bsikar/ra8-firmware",
			WorkflowRef:    "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
			Provider:       "gcp",
			InstanceID:     "gcp-fw-2",
			Location:       "us-central1",
			Scope:          "ra8-ci-burst",
			Storage:        "pd-balanced",
			Name:           "ra8-gcp-fw-2",
			TemplateID:     "tpl-gcp",
			TemplateName:   "ra8-gcp-linux",
			TemplateDigest: "0123456789abcdef0123456789abcdef01234567",
		},
	}
	resolved, err := h.reconcileOne(ctx, ledger.vms["vm-fw-2"])
	if err != nil {
		t.Fatalf("reconcileOne(clone under BILLING_DISABLED): %v", err)
	}
	if resolved.UnknownOutcome {
		t.Fatal("expected resolved.UnknownOutcome=false after BILLING_DISABLED clone reconciliation")
	}
}
