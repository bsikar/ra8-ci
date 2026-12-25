// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

func TestControllerAcquireGateBlocksCrossBranchAndPending(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 7, 39, 0, 0, time.UTC)
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	prRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/4569/merge"
	repo := "bsikar/ra8-firmware"

	lister := &stubHybridUnclaimedLister{
		vms: []store.RunnerVM{
			{
				ID:                "vm-gcp-fw-2",
				State:             "running",
				CreatedAt:         now.Add(-2 * time.Minute),
				UnclaimedDeadline: now.Add(10 * time.Minute),
				RunnerVMInput: store.RunnerVMInput{
					ScaleSetID:  5,
					Repository:  repo,
					WorkflowRef: prRef,
					Provider:    "gcp",
					InstanceID:  "gcp-fw-2",
				},
			},
		},
	}

	hybrid := &hybridControllerHandler{
		hilAllowedRefs: []string{mainRef},
		now:            func() time.Time { return now },
	}
	var events []map[string]any
	gate := newControllerAcquireGate(
		lister,
		[]string{mainRef},
		repo,
		5,
		30*time.Minute,
		func() time.Time { return now },
		hybrid.CheckPendingBranchConflict,
		func(ev any) {
			if m, ok := ev.(map[string]any); ok {
				events = append(events, m)
			}
		},
		nil,
	)

	// 1) main job must be deferred while PR runner is unclaimed in DB.
	mainJob := github.Job{JobID: "eil-fpb-ra4t1", WorkflowRef: mainRef}
	if err := gate(ctx, mainJob, nil); !errors.Is(err, scaler.ErrHILBranchConflict) {
		t.Fatalf("gate(main with unclaimed PR runner) = %v, want ErrHILBranchConflict", err)
	}

	// 2) Same-domain PR job is allowed while PR runner is unclaimed.
	prJob := github.Job{JobID: "pr-4569-lint", WorkflowRef: prRef}
	if err := gate(ctx, prJob, nil); err != nil {
		t.Fatalf("gate(PR with unclaimed PR runner) = %v, want nil", err)
	}

	// 3) Once PR runner is claimed (DB empty), mixed batch still blocks main after PR in same message.
	lister.vms = nil
	if err := gate(ctx, mainJob, []github.Job{prJob}); !errors.Is(err, scaler.ErrHILBranchConflict) {
		t.Fatalf("gate(main in batch containing PR) = %v, want ErrHILBranchConflict", err)
	}

	// 4) Pending in-flight PR dispatch blocks main before DB commit.
	hybrid.pendingWorkflowRefs = map[string]int{prRef: 1}
	hybrid.pendingWorkflowStarted = map[string]time.Time{prRef: now.Add(-5 * time.Second)}
	if err := gate(ctx, mainJob, nil); !errors.Is(err, scaler.ErrHILBranchConflict) {
		t.Fatalf("gate(main with pending PR dispatch) = %v, want ErrHILBranchConflict", err)
	}

	// 5) Once pending clears and DB has no conflicting unclaimed runners, main is admitted.
	hybrid.pendingWorkflowRefs = nil
	if err := gate(ctx, mainJob, nil); err != nil {
		t.Fatalf("gate(main with no conflicts) = %v, want nil", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 branch_isolation_deferred events, got %d", len(events))
	}
}

type billingFailingHandler struct {
	processErr error
	called     int
}

func (h *billingFailingHandler) Process(_ context.Context, _ github.Message) error {
	h.called++
	return h.processErr
}
func (h *billingFailingHandler) Reconcile(context.Context, github.Statistics) error { return nil }

func TestHybridControllerOverflowBillingDisabledDoesNotCrashLifecycle(t *testing.T) {
	var mu sync.RWMutex
	primary := &billingFailingHandler{}
	gcpTier := &billingFailingHandler{processErr: fmt.Errorf("completed job: %w", scaleset.ErrBillingDisabled)}
	pveTier := &billingFailingHandler{}

	var events []map[string]any
	h := &hybridControllerHandler{
		mu:              &mu,
		primaryProvider: "azure",
		primary:         primary,
		overflowTiers: []*overflowTier{
			{provider: "gcp", priority: 1, handler: gcpTier, parallel: true},
			{provider: "proxmox", priority: 2, handler: pveTier, parallel: true},
		},
		encodeEvent: func(ev any) {
			if m, ok := ev.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	msg := github.Message{
		ScaleSetID: 5,
		Completed:  []github.Job{{JobID: "job-gcp-4", Result: "failed"}},
	}
	if err := h.Process(context.Background(), msg); err != nil {
		t.Fatalf("Process() returned error on overflow ErrBillingDisabled: %v", err)
	}
	if primary.called != 1 || gcpTier.called != 1 || pveTier.called != 1 {
		t.Fatalf("expected all tiers called (1,1,1), got (%d,%d,%d)", primary.called, gcpTier.called, pveTier.called)
	}
	if len(events) != 1 || events[0]["event"] != "overflow_billing_disabled" || events[0]["provider"] != "gcp" {
		t.Fatalf("unexpected events: %+v", events)
	}
}
