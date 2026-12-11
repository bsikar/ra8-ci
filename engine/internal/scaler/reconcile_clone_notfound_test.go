// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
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
	lastProof store.RunnerVMResolution
}

func (l *recordingCloneNotFoundLedger) ResolveRunnerVMOperation(ctx context.Context, actor, reservationID string, expectedGeneration int64, operationID string, proof store.RunnerVMResolution) (store.RunnerVM, error) {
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
