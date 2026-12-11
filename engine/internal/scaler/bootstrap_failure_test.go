// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ghscaleset "github.com/actions/scaleset"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type failingBootstrapper struct {
	err error
}

func (f failingBootstrapper) Prepare(context.Context, store.RunnerVM) (BootstrapReceipt, error) {
	return BootstrapReceipt{}, f.err
}

func TestBootstrapFailureExpiresUnclaimedReservationAndWakesReaper(t *testing.T) {
	ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
	woke := 0
	h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, &woke)
	h.bootstrap = failingBootstrapper{err: errors.New("timed out waiting for disposable guest SSH")}

	err := h.Process(context.Background(), github.Message{
		ScaleSetID: 3,
		Assigned: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobAssigned,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			JobID:         "job-ssh-fail",
			DisplayName:   "eil-fpb-ra8e1",
			WorkflowRunID: 48800001,
			WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "timed out waiting for disposable guest SSH") {
		t.Fatalf("Process() error = %v, want SSH timeout error", err)
	}
	if woke != 1 {
		t.Fatalf("OnUnclaimedExpired wake count = %d, want 1", woke)
	}
	if len(ledger.vms) != 1 {
		t.Fatalf("reserved VMs = %d, want 1", len(ledger.vms))
	}
	for _, vm := range ledger.vms {
		if !store.UnclaimedExpired(*vm, time.Now().UTC()) {
			t.Fatalf("VM %s unclaimed_deadline = %v, want expired immediately after bootstrap failure", vm.ID, vm.UnclaimedDeadline)
		}
	}
}

func TestProcessSkipsAssignedWhenCompletedSucceededInSameMessage(t *testing.T) {
	ledger := &trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}
	h, _, _ := newTrackingTestHandler(t, ledger, "bsikar/ra8-firmware", nil, nil)
	now := time.Now().UTC()
	err := h.Process(context.Background(), github.Message{
		ScaleSetID: 3,
		Assigned: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobAssigned,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			JobID:         "job-already-done",
			DisplayName:   "eil-fpb-ra8e1",
			WorkflowRunID: 48800002,
			WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
		}},
		Completed: []github.Job{{
			Kind:          ghscaleset.MessageTypeJobCompleted,
			Owner:         "bsikar",
			Repository:    "ra8-firmware",
			JobID:         "job-already-done",
			DisplayName:   "eil-fpb-ra8e1",
			WorkflowRunID: 48800002,
			WorkflowRef:   "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
			Result:        "succeeded",
			FinishTime:    now,
		}},
	})
	if err != nil {
		t.Fatalf("Process() error = %v, want nil", err)
	}
	if len(ledger.vms) != 0 {
		t.Fatalf("reserved VMs = %d, want 0 (must not provision for already-completed job)", len(ledger.vms))
	}
}
