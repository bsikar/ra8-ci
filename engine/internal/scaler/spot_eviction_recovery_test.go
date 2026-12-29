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

func TestReconcileDirectStartNotFoundResolvesFailedAndExpiresUnclaimed(t *testing.T) {
	ledger := &recordingCloneNotFoundLedger{multiVMDirectLedger: newMultiVMDirectLedger()}
	vmID, _ := store.NewID()
	cloneOpID, _ := store.NewID()
	startOpID, _ := store.NewID()
	vm := &store.RunnerVM{
		ID:                  vmID,
		RunnerVMInput:       store.RunnerVMInput{ScaleSetID: 5, JobID: "job-spot-evict-1", Provider: "azure", Location: "azure-us", Scope: "sub", Storage: "managed", InstanceID: "az-stu-01", Name: "ra8-az-stu-az-stu-01", TemplateID: "img", TemplateName: "img-name", TemplateDigest: strings.Repeat("a", 40)},
		CreationOperationID: cloneOpID,
		State:               "starting",
		Generation:          3,
		UnknownOutcome:      true,
		CurrentOperationID:  startOpID,
		UnclaimedDeadline:   time.Now().UTC().Add(30 * time.Minute),
	}
	ledger.vms = append(ledger.vms, vm)
	ledger.ops[startOpID] = store.RunnerVMOperation{
		ID:             startOpID,
		RunnerVMID:     vmID,
		Kind:           "start",
		FromState:      "stopped",
		PendingState:   "starting",
		Generation:     3,
		Status:         "unresolved",
		ProviderKind:   store.ProviderKindDirect,
		ProviderTaskID: "az-start-" + startOpID,
	}

	woke := 0
	vms := &cloneNotFoundVMs{}
	h := &Handler{
		ledger: ledger,
		vms:    vms,
		config: Options{
			Actor:              "ra8-ci-controller",
			ScaleSetID:         5,
			Provider:           "azure",
			Location:           "azure-us",
			Scope:              "sub",
			Storage:            "managed",
			TemplateID:         "img",
			TemplateName:       "img-name",
			TemplateDigest:     strings.Repeat("a", 40),
			InstanceIDs:        []string{"az-stu-01"},
			InstanceNames:      map[string]string{"az-stu-01": "ra8-az-stu-az-stu-01"},
			OnUnclaimedExpired: func() { woke++ },
		},
	}

	resolved, err := h.reconcileOne(context.Background(), *vm)
	if err != nil {
		t.Fatalf("reconcileOne(direct start ErrNotFound) error = %v", err)
	}
	if vms.reconcileCalls != 1 {
		t.Fatalf("reconcileCalls = %d, want 1", vms.reconcileCalls)
	}
	if resolved.UnknownOutcome {
		t.Fatalf("expected UnknownOutcome=false after evicted start reconcile, got %+v", resolved)
	}
	if ledger.lastProof.Outcome != "failed" || ledger.lastProof.Source != "provider_task_id" || !ledger.lastProof.PostStateVerified {
		t.Fatalf("lastProof = %+v, want failed/provider_task_id/PostStateVerified", ledger.lastProof)
	}
	if woke != 1 {
		t.Fatalf("expected unclaimed reaper wakeup after evicted start recovery, woke=%d", woke)
	}
	if ledger.vms[0].UnclaimedDeadline.After(time.Now().UTC().Add(time.Second)) {
		t.Fatalf("expected evicted unclaimed reservation deadline expired immediately, got %v", ledger.vms[0].UnclaimedDeadline)
	}
}

func TestIsDefinitivePreCreationCloneErrorIncludesErrDenied(t *testing.T) {
	if !isDefinitivePreCreationCloneError(scaleset.ErrDenied) {
		t.Fatal("expected scaleset.ErrDenied to be treated as definitive pre-creation clone failure")
	}
}
