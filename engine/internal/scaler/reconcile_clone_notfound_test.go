// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type cloneNotFoundVMs struct {
	reconcileCalls int
}

func (f *cloneNotFoundVMs) Get(context.Context, scaleset.Identity) (scaleset.VM, error) {
	return scaleset.VM{}, scaleset.ErrNotFound
}

func (f *cloneNotFoundVMs) Clone(context.Context, scaleset.Action, scaleset.CloneSpec) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *cloneNotFoundVMs) Start(context.Context, scaleset.Action, scaleset.Identity) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *cloneNotFoundVMs) Stop(context.Context, scaleset.Action, scaleset.Identity, scaleset.IdleProof) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *cloneNotFoundVMs) Destroy(context.Context, scaleset.Action, scaleset.Identity, scaleset.DestroyProof) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *cloneNotFoundVMs) Reconcile(context.Context, string, scaleset.Identity, string, string) (scaleset.Result, error) {
	f.reconcileCalls++
	return scaleset.Result{}, scaleset.ErrNotFound
}

type recordingCloneNotFoundLedger struct {
	*multiVMDirectLedger
	lastProof      store.RunnerVMResolution
	resolveCalls   int
	recordedTaskID string
	taskCtxErr     error
}

func (l *recordingCloneNotFoundLedger) RecordRunnerVMProviderTaskID(ctx context.Context, _ string, _ string, _ int64, _ string, taskID string) error {
	l.taskCtxErr = ctx.Err()
	if err := ctx.Err(); err != nil {
		return err
	}
	l.recordedTaskID = taskID
	return nil
}

func (l *recordingCloneNotFoundLedger) BeginRunnerVMOperation(ctx context.Context, actor, reservationID string, generation int64, kind string, proof store.RunnerVMSafetyEvidence) (store.RunnerVMOperation, error) {
	op, err := l.multiVMDirectLedger.BeginRunnerVMOperation(ctx, actor, reservationID, generation, kind, proof)
	if err != nil {
		return op, err
	}
	for _, entry := range l.vms {
		if entry.ID == reservationID && kind == "clone" {
			entry.UnknownOutcome = true
			entry.State = "cloning"
			entry.CurrentOperationID = op.ID
		}
	}
	return op, nil
}

func (l *recordingCloneNotFoundLedger) ResolveRunnerVMOperation(ctx context.Context, actor, reservationID string, expectedGeneration int64, operationID string, proof store.RunnerVMResolution) (store.RunnerVM, error) {
	l.resolveCalls++
	l.lastProof = proof
	vm, err := l.multiVMDirectLedger.ResolveRunnerVMOperation(ctx, actor, reservationID, expectedGeneration, operationID, proof)
	if err != nil {
		return vm, err
	}
	for _, entry := range l.vms {
		if entry.ID == reservationID {
			entry.UnknownOutcome = false
			if proof.Outcome == "failed" {
				entry.State = "reserved"
			}
			return *entry, nil
		}
	}
	return vm, nil
}

func TestReconcileDirectCloneNotFoundWithTaskIDResolvesFailed(t *testing.T) {
	ledger := &recordingCloneNotFoundLedger{multiVMDirectLedger: newMultiVMDirectLedger()}
	vmID, _ := store.NewID()
	opID, _ := store.NewID()
	vm := &store.RunnerVM{
		ID:                  vmID,
		RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-1", Provider: "azure", Location: "azure-us", Scope: "sub", Storage: "ephemeral", InstanceID: "az-fw-9", Name: "ra8-azfw-az-fw-9", TemplateID: "img", TemplateName: "img-name", TemplateDigest: strings.Repeat("a", 40)},
		CreationOperationID: opID,
		State:               "cloning",
		Generation:          2,
		UnknownOutcome:      true,
		CurrentOperationID:  opID,
		UnclaimedDeadline:   time.Now().UTC().Add(30 * time.Minute),
	}
	ledger.vms = append(ledger.vms, vm)
	ledger.ops[opID] = store.RunnerVMOperation{
		ID:             opID,
		RunnerVMID:     vmID,
		Kind:           "clone",
		FromState:      "reserved",
		PendingState:   "cloning",
		Generation:     2,
		Status:         "unresolved",
		ProviderKind:   store.ProviderKindDirect,
		ProviderTaskID: "az-clone-" + opID,
	}

	vms := &cloneNotFoundVMs{}
	h := &Handler{
		ledger: ledger,
		vms:    vms,
		config: Options{
			Actor:          "ra8-ci-controller",
			ScaleSetID:     5,
			Provider:       "azure",
			Location:       "azure-us",
			Scope:          "sub",
			Storage:        "ephemeral",
			TemplateID:     "img",
			TemplateName:   "img-name",
			TemplateDigest: strings.Repeat("a", 40),
			InstanceIDs:    []string{"az-fw-9"},
			InstanceNames:  map[string]string{"az-fw-9": "ra8-azfw-az-fw-9"},
		},
	}

	resolved, err := h.reconcileOne(context.Background(), *vm)
	if err != nil {
		t.Fatalf("reconcileOne(direct clone ErrNotFound with task ID) returned error: %v", err)
	}
	if vms.reconcileCalls != 1 {
		t.Fatalf("reconcileCalls = %d, want 1", vms.reconcileCalls)
	}
	if resolved.UnknownOutcome || resolved.State != "reserved" {
		t.Fatalf("resolved = (%+v), want UnknownOutcome=false State=reserved", resolved)
	}
	if ledger.lastProof.Outcome != "failed" || ledger.lastProof.Source != "provider_task_id" || !ledger.lastProof.PostStateVerified {
		t.Fatalf("lastProof = %+v, want failed/provider_task_id/PostStateVerified", ledger.lastProof)
	}
	if ledger.ops[opID].Status != "failed" {
		t.Fatalf("op.Status = %q, want failed", ledger.ops[opID].Status)
	}
}

type scriptedCloneVMs struct {
	cloneErr       error
	reconcileCalls int
}

func (f *scriptedCloneVMs) Get(context.Context, scaleset.Identity) (scaleset.VM, error) {
	return scaleset.VM{}, scaleset.ErrNotFound
}

func (f *scriptedCloneVMs) Clone(context.Context, scaleset.Action, scaleset.CloneSpec) (scaleset.Result, error) {
	return scaleset.Result{}, f.cloneErr
}

func (f *scriptedCloneVMs) Start(context.Context, scaleset.Action, scaleset.Identity) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *scriptedCloneVMs) Stop(context.Context, scaleset.Action, scaleset.Identity, scaleset.IdleProof) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *scriptedCloneVMs) Destroy(context.Context, scaleset.Action, scaleset.Identity, scaleset.DestroyProof) (scaleset.Result, error) {
	return scaleset.Result{}, nil
}

func (f *scriptedCloneVMs) Reconcile(context.Context, string, scaleset.Identity, string, string) (scaleset.Result, error) {
	f.reconcileCalls++
	return scaleset.Result{}, scaleset.ErrNotFound
}

func TestExecuteDirectCloneErrUnavailableClearsUnknownOutcomeAndExpires(t *testing.T) {
	ledger := &recordingCloneNotFoundLedger{multiVMDirectLedger: newMultiVMDirectLedger()}
	vmID, _ := store.NewID()
	vm := &store.RunnerVM{
		ID:                vmID,
		RunnerVMInput:     store.RunnerVMInput{ScaleSetID: 5, JobID: "job-quota", Provider: "azure", Location: "azure-us", Scope: "sub", Storage: "ephemeral", InstanceID: "az-fw-5", Name: "ra8-azfw-az-fw-5", TemplateID: "img", TemplateName: "img-name", TemplateDigest: strings.Repeat("a", 40)},
		State:             "reserved",
		Generation:        1,
		UnclaimedDeadline: time.Now().UTC().Add(30 * time.Minute),
	}
	ledger.vms = append(ledger.vms, vm)

	expiredCallbackCount := 0
	quotaErr := scaleset.ErrUnavailable
	h := &Handler{
		ledger: ledger,
		vms:    &scriptedCloneVMs{cloneErr: quotaErr},
		config: Options{
			Actor:              "ra8-ci-controller",
			ScaleSetID:         5,
			Provider:           "azure",
			Location:           "azure-us",
			Scope:              "sub",
			Storage:            "ephemeral",
			TemplateID:         "img",
			TemplateName:       "img-name",
			TemplateDigest:     strings.Repeat("a", 40),
			InstanceIDs:        []string{"az-fw-5"},
			InstanceNames:      map[string]string{"az-fw-5": "ra8-azfw-az-fw-5"},
			OnUnclaimedExpired: func() { expiredCallbackCount++ },
		},
	}

	_, err := h.execute(context.Background(), *vm, "clone", store.RunnerVMSafetyEvidence{})
	if !errors.Is(err, scaleset.ErrUnavailable) {
		t.Fatalf("execute err = %v, want scaleset.ErrUnavailable", err)
	}
	if vm.UnknownOutcome || vm.State != "reserved" {
		t.Fatalf("vm after definitive pre-creation clone failure = (UnknownOutcome=%v, State=%q), want (false, reserved)", vm.UnknownOutcome, vm.State)
	}
	if ledger.lastProof.Outcome != "failed" || ledger.lastProof.Source != "terraform_preflight" {
		t.Fatalf("resolution = %+v, want failed/terraform_preflight", ledger.lastProof)
	}
	if expiredCallbackCount != 1 {
		t.Fatalf("OnUnclaimedExpired calls = %d, want 1", expiredCallbackCount)
	}
}

func TestExecuteDirectCloneUnknownOutcomeErrorPreservesUnknownOutcome(t *testing.T) {
	ledger := &recordingCloneNotFoundLedger{multiVMDirectLedger: newMultiVMDirectLedger()}
	vmID, _ := store.NewID()
	vm := &store.RunnerVM{
		ID:                vmID,
		RunnerVMInput:     store.RunnerVMInput{ScaleSetID: 5, JobID: "job-ambig", Provider: "azure", Location: "azure-us", Scope: "sub", Storage: "ephemeral", InstanceID: "az-fw-6", Name: "ra8-azfw-az-fw-6", TemplateID: "img", TemplateName: "img-name", TemplateDigest: strings.Repeat("a", 40)},
		State:             "reserved",
		Generation:        1,
		UnclaimedDeadline: time.Now().UTC().Add(30 * time.Minute),
	}
	ledger.vms = append(ledger.vms, vm)

	ambigErr := &scaleset.UnknownOutcomeError{
		OperationID:    "op-ambig",
		ProviderTaskID: "az-clone-op-ambig",
		Cause:          scaleset.ErrUnavailable,
	}
	h := &Handler{
		ledger: ledger,
		vms:    &scriptedCloneVMs{cloneErr: ambigErr},
		config: Options{
			Actor:          "ra8-ci-controller",
			ScaleSetID:     5,
			Provider:       "azure",
			Location:       "azure-us",
			Scope:          "sub",
			Storage:        "ephemeral",
			TemplateID:     "img",
			TemplateName:   "img-name",
			TemplateDigest: strings.Repeat("a", 40),
			InstanceIDs:    []string{"az-fw-6"},
			InstanceNames:  map[string]string{"az-fw-6": "ra8-azfw-az-fw-6"},
		},
	}

	_, err := h.execute(context.Background(), *vm, "clone", store.RunnerVMSafetyEvidence{})
	var gotUnknown *scaleset.UnknownOutcomeError
	if !errors.As(err, &gotUnknown) {
		t.Fatalf("execute err = %v, want *scaleset.UnknownOutcomeError", err)
	}
	if !vm.UnknownOutcome || vm.State != "cloning" || ledger.resolveCalls != 0 {
		t.Fatalf("vm after UnknownOutcomeError = (UnknownOutcome=%v, State=%q, resolveCalls=%d), want (true, cloning, 0)", vm.UnknownOutcome, vm.State, ledger.resolveCalls)
	}
}

func TestReconcileDirectCloneNotFoundWithoutTaskIDResolvesWithoutError(t *testing.T) {
	ledger := &recordingCloneNotFoundLedger{multiVMDirectLedger: newMultiVMDirectLedger()}
	vmID, _ := store.NewID()
	opID, _ := store.NewID()
	vm := &store.RunnerVM{
		ID:                  vmID,
		RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-1", Provider: "azure", Location: "azure-us", Scope: "sub", Storage: "ephemeral", InstanceID: "az-fw-5", Name: "ra8-azfw-az-fw-5", TemplateID: "img", TemplateName: "img-name", TemplateDigest: strings.Repeat("a", 40)},
		CreationOperationID: opID,
		State:               "cloning",
		Generation:          2,
		UnknownOutcome:      true,
		CurrentOperationID:  opID,
		UnclaimedDeadline:   time.Now().UTC().Add(30 * time.Minute),
	}
	ledger.vms = append(ledger.vms, vm)
	ledger.ops[opID] = store.RunnerVMOperation{
		ID:           opID,
		RunnerVMID:   vmID,
		Kind:         "clone",
		FromState:    "reserved",
		PendingState: "cloning",
		Generation:   2,
		Status:       "unresolved",
		ProviderKind: store.ProviderKindDirect,
	}

	expiredCallbackCount := 0
	vms := &scriptedCloneVMs{}
	h := &Handler{
		ledger: ledger,
		vms:    vms,
		config: Options{
			Actor:              "ra8-ci-controller",
			ScaleSetID:         5,
			Provider:           "azure",
			Location:           "azure-us",
			Scope:              "sub",
			Storage:            "ephemeral",
			TemplateID:         "img",
			TemplateName:       "img-name",
			TemplateDigest:     strings.Repeat("a", 40),
			InstanceIDs:        []string{"az-fw-5"},
			InstanceNames:      map[string]string{"az-fw-5": "ra8-azfw-az-fw-5"},
			OnUnclaimedExpired: func() { expiredCallbackCount++ },
		},
	}

	resolved, err := h.reconcileOne(context.Background(), *vm)
	if err != nil {
		t.Fatalf("reconcileOne(direct clone ErrNotFound without task ID) returned error: %v", err)
	}
	if vms.reconcileCalls != 1 {
		t.Fatalf("reconcileCalls = %d, want 1", vms.reconcileCalls)
	}
	if resolved.UnknownOutcome || resolved.State != "reserved" {
		t.Fatalf("resolved = (%+v), want UnknownOutcome=false State=reserved", resolved)
	}
	if ledger.lastProof.Outcome != "failed" || ledger.lastProof.Source != "terraform_preflight" {
		t.Fatalf("lastProof = (%+v), want Outcome=failed Source=terraform_preflight", ledger.lastProof)
	}
	if expiredCallbackCount != 1 {
		t.Fatalf("OnUnclaimedExpired calls = %d, want 1", expiredCallbackCount)
	}
}

type canceledUnknownOutcomeVMs struct {
	scriptedCloneVMs
	cancel func()
}

func (v *canceledUnknownOutcomeVMs) Clone(_ context.Context, action scaleset.Action, _ scaleset.CloneSpec) (scaleset.Result, error) {
	if v.cancel != nil {
		v.cancel()
	}
	return scaleset.Result{}, &scaleset.UnknownOutcomeError{
		OperationID:    action.ID,
		ProviderTaskID: "az-clone-" + action.ID,
		Cause:          context.DeadlineExceeded,
	}
}

func TestExecuteUnknownOutcomeWithCanceledCtxStillRecordsTaskID(t *testing.T) {
	ledger := &recordingCloneNotFoundLedger{multiVMDirectLedger: newMultiVMDirectLedger()}
	vmID, _ := store.NewID()
	opID, _ := store.NewID()
	vm := &store.RunnerVM{
		ID:                  vmID,
		RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-1", Provider: "azure", Location: "azure-us", Scope: "sub", Storage: "ephemeral", InstanceID: "az-fw-10", Name: "ra8-azfw-az-fw-10", TemplateID: "img", TemplateName: "img-name", TemplateDigest: strings.Repeat("a", 40)},
		CreationOperationID: opID,
		State:               "reserved",
		Generation:          1,
		UnclaimedDeadline:   time.Now().UTC().Add(30 * time.Minute),
	}
	ledger.vms = append(ledger.vms, vm)

	ctx, cancel := context.WithCancel(context.Background())
	vms := &canceledUnknownOutcomeVMs{cancel: cancel}
	h := &Handler{
		ledger: ledger,
		vms:    vms,
		config: Options{
			Actor:          "ra8-ci-controller",
			ScaleSetID:     5,
			Provider:       "azure",
			Location:       "azure-us",
			Scope:          "sub",
			Storage:        "ephemeral",
			TemplateID:     "img",
			TemplateName:   "img-name",
			TemplateDigest: strings.Repeat("a", 40),
			InstanceIDs:    []string{"az-fw-10"},
			InstanceNames:  map[string]string{"az-fw-10": "ra8-azfw-az-fw-10"},
		},
	}

	_, err := h.execute(ctx, *vm, "clone", store.RunnerVMSafetyEvidence{})
	var gotUnknown *scaleset.UnknownOutcomeError
	if !errors.As(err, &gotUnknown) {
		t.Fatalf("execute err = %v, want *scaleset.UnknownOutcomeError", err)
	}
	if ledger.taskCtxErr != nil {
		t.Fatalf("RecordRunnerVMProviderTaskID saw canceled ctx err = %v, want nil", ledger.taskCtxErr)
	}
	if ledger.recordedTaskID == "" {
		t.Fatal("expected RecordRunnerVMProviderTaskID to record task ID even after caller ctx cancellation")
	}
}
