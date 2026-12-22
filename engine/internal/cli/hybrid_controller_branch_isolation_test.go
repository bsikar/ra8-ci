// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"sync"
	"testing"
	"time"
)

type stubHybridUnclaimedLister struct {
	vms []store.RunnerVM
	err error
}

func (s *stubHybridUnclaimedLister) ListActiveUnclaimedRunnerVMs(_ context.Context, repository string, scaleSetID int64) ([]store.RunnerVM, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []store.RunnerVM
	for _, vm := range s.vms {
		if vm.ScaleSetID != scaleSetID || vm.State == "released" || vm.ClaimedAt != nil || vm.WorkflowRef == "" {
			continue
		}
		if repository != "" && vm.Repository != repository {
			continue
		}
		out = append(out, vm)
	}
	return out, nil
}

func TestHybridControllerBranchIsolationTTLAndEnrichedPayloads(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	repo := "bsikar/ra8-firmware"
	const scaleSetID int64 = 5

	makeVM := func(id, instanceID, ref, state string, unknownOutcome bool, createdAt, deadline time.Time) store.RunnerVM {
		return store.RunnerVM{
			ID:                id,
			State:             state,
			UnknownOutcome:    unknownOutcome,
			CreatedAt:         createdAt,
			UpdatedAt:         createdAt,
			UnclaimedDeadline: deadline,
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID:  scaleSetID,
				Repository:  repo,
				WorkflowRef: ref,
				Provider:    "azure",
				InstanceID:  instanceID,
			},
		}
	}

	t.Run("fresh conflicting unclaimed row defers with vmid, unknown_outcome, and age_seconds", func(t *testing.T) {
		var mu sync.RWMutex
		var events []map[string]any
		encodeEvent := func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		}
		lister := &stubHybridUnclaimedLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-fresh-1", "az-01", devRef, "running", false, now.Add(-75*time.Second), now.Add(13*time.Minute)),
			},
		}
		primaryCalls := 0
		overflowCalls := 0
		reapWakes := 0
		h := &hybridControllerHandler{
			mu:              &mu,
			primaryProvider: "azure",
			primary: &funcGHHandler{process: func(context.Context, github.Message) error {
				primaryCalls++
				return nil
			}},
			overflowTiers: []*overflowTier{{
				provider: "hyperv",
				priority: 10,
				slots:    1,
				handler: &funcGHHandler{process: func(context.Context, github.Message) error {
					overflowCalls++
					return nil
				}},
				availableSlots: func(context.Context) (int, error) { return 1, nil },
			}},
			hilAllowedRefs: []string{mainRef},
			checkBranchConflict: newHybridBranchConflictChecker(
				lister, []string{mainRef}, repo, scaleSetID, 15*time.Minute,
				func() time.Time { return now }, encodeEvent, func() { reapWakes++ },
			),
			primaryAvailableSlots: func(context.Context) (int, error) { return 2, nil },
			encodeEvent:           encodeEvent,
		}

		err := h.Process(ctx, github.Message{
			ScaleSetID: int(scaleSetID),
			Assigned:   []github.Job{{JobID: "main-1", WorkflowRef: mainRef}},
		})
		if !errors.Is(err, scaler.ErrHILBranchConflict) || !errors.Is(err, store.ErrCapacityReached) {
			t.Fatalf("Process err = %v, want ErrHILBranchConflict", err)
		}
		if primaryCalls != 0 || overflowCalls != 0 || reapWakes != 0 {
			t.Fatalf("primary=%d overflow=%d reapWakes=%d, want 0/0/0", primaryCalls, overflowCalls, reapWakes)
		}
		if len(events) != 1 {
			t.Fatalf("events len = %d, want 1 (%+v)", len(events), events)
		}
		ev := events[0]
		if ev["event"] != "branch_isolation_deferred" ||
			ev["vmid"] != "vm-dev-fresh-1" ||
			ev["unknown_outcome"] != false ||
			ev["age_seconds"] != int64(75) ||
			ev["conflicting_ref"] != devRef ||
			ev["job_id"] != "main-1" {
			t.Fatalf("unexpected branch_isolation_deferred event: %+v", ev)
		}
	})

	t.Run("stale reserved ghost row emits branch_isolation_stale_reservation, wakes reaper, and unblocks main without duplicate alerts", func(t *testing.T) {
		var mu sync.RWMutex
		var events []map[string]any
		encodeEvent := func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		}
		lister := &stubHybridUnclaimedLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-ghost-1", "az-02", devRef, "reserved", false, now.Add(-20*time.Minute), now.Add(-5*time.Minute)),
			},
		}
		primaryCalls := 0
		reapWakes := 0
		checkFn := newHybridBranchConflictChecker(
			lister, []string{mainRef}, repo, scaleSetID, 15*time.Minute,
			func() time.Time { return now }, encodeEvent, func() { reapWakes++ },
		)
		h := &hybridControllerHandler{
			mu:              &mu,
			primaryProvider: "azure",
			primary: &funcGHHandler{process: func(callCtx context.Context, msg github.Message) error {
				primaryCalls++
				// Simulate inner scaler.Handler re-checking branch isolation on the same ctx.
				return checkFn(callCtx, msg.Assigned[0])
			}},
			hilAllowedRefs:        []string{mainRef},
			checkBranchConflict:   checkFn,
			primaryAvailableSlots: func(context.Context) (int, error) { return 2, nil },
			encodeEvent:           encodeEvent,
		}

		if err := h.Process(ctx, github.Message{
			ScaleSetID: int(scaleSetID),
			Assigned:   []github.Job{{JobID: "main-2", WorkflowRef: mainRef}},
		}); err != nil {
			t.Fatalf("Process err = %v, want nil (stale ghost row must not deadlock main)", err)
		}
		if primaryCalls != 1 {
			t.Fatalf("primaryCalls = %d, want 1", primaryCalls)
		}
		if reapWakes != 1 {
			t.Fatalf("reapWakes = %d, want 1 (deduped across pre-check and inner check)", reapWakes)
		}
		if len(events) != 1 {
			t.Fatalf("events len = %d, want 1 deduped stale alert (%+v)", len(events), events)
		}
		ev := events[0]
		if ev["event"] != "branch_isolation_stale_reservation" ||
			ev["vmid"] != "vm-dev-ghost-1" ||
			ev["unknown_outcome"] != false ||
			ev["age_seconds"] != int64(1200) ||
			ev["repository"] != repo ||
			ev["scale_set_id"] != scaleSetID ||
			ev["branch"] != "dev" {
			t.Fatalf("unexpected stale alert payload: %+v", ev)
		}
	})

	t.Run("stale unknown_outcome=true ghost row emits alert and unblocks main without reaper wake", func(t *testing.T) {
		var mu sync.RWMutex
		var events []map[string]any
		encodeEvent := func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		}
		lister := &stubHybridUnclaimedLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-unknown-1", "az-03", devRef, "reserved", true, now.Add(-40*time.Minute), now.Add(-25*time.Minute)),
			},
		}
		primaryCalls := 0
		reapWakes := 0
		h := &hybridControllerHandler{
			mu:              &mu,
			primaryProvider: "azure",
			primary: &funcGHHandler{process: func(context.Context, github.Message) error {
				primaryCalls++
				return nil
			}},
			hilAllowedRefs: []string{mainRef},
			checkBranchConflict: newHybridBranchConflictChecker(
				lister, []string{mainRef}, repo, scaleSetID, 15*time.Minute,
				func() time.Time { return now }, encodeEvent, func() { reapWakes++ },
			),
			primaryAvailableSlots: func(context.Context) (int, error) { return 2, nil },
			encodeEvent:           encodeEvent,
		}

		if err := h.Process(ctx, github.Message{
			ScaleSetID: int(scaleSetID),
			Assigned:   []github.Job{{JobID: "main-3", WorkflowRef: mainRef}},
		}); err != nil {
			t.Fatalf("Process err = %v, want nil for stale unknown_outcome=true ghost row", err)
		}
		if primaryCalls != 1 || reapWakes != 0 {
			t.Fatalf("primaryCalls=%d reapWakes=%d, want 1/0", primaryCalls, reapWakes)
		}
		if len(events) != 1 {
			t.Fatalf("events len = %d, want 1 (%+v)", len(events), events)
		}
		ev := events[0]
		if ev["event"] != "branch_isolation_stale_reservation" ||
			ev["vmid"] != "vm-dev-unknown-1" ||
			ev["unknown_outcome"] != true ||
			ev["age_seconds"] != int64(2400) ||
			ev["repository"] != repo ||
			ev["scale_set_id"] != scaleSetID ||
			ev["branch"] != "dev" {
			t.Fatalf("unexpected stale unknown_outcome alert payload: %+v", ev)
		}
	})

	t.Run("fresh unknown_outcome=true row still defers with unknown_outcome=true in payload", func(t *testing.T) {
		var mu sync.RWMutex
		var events []map[string]any
		encodeEvent := func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		}
		lister := &stubHybridUnclaimedLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-cloning-1", "az-04", devRef, "cloning", true, now.Add(-60*time.Second), now.Add(14*time.Minute)),
			},
		}
		primaryCalls := 0
		h := &hybridControllerHandler{
			mu:              &mu,
			primaryProvider: "azure",
			primary: &funcGHHandler{process: func(context.Context, github.Message) error {
				primaryCalls++
				return nil
			}},
			hilAllowedRefs: []string{mainRef},
			checkBranchConflict: newHybridBranchConflictChecker(
				lister, []string{mainRef}, repo, scaleSetID, 15*time.Minute,
				func() time.Time { return now }, encodeEvent, nil,
			),
			primaryAvailableSlots: func(context.Context) (int, error) { return 2, nil },
			encodeEvent:           encodeEvent,
		}

		err := h.Process(ctx, github.Message{
			ScaleSetID: int(scaleSetID),
			Assigned:   []github.Job{{JobID: "main-4", WorkflowRef: mainRef}},
		})
		if !errors.Is(err, scaler.ErrHILBranchConflict) {
			t.Fatalf("Process err = %v, want ErrHILBranchConflict", err)
		}
		if primaryCalls != 0 {
			t.Fatalf("primaryCalls = %d, want 0", primaryCalls)
		}
		if len(events) != 1 || events[0]["event"] != "branch_isolation_deferred" ||
			events[0]["vmid"] != "vm-dev-cloning-1" ||
			events[0]["unknown_outcome"] != true ||
			events[0]["age_seconds"] != int64(60) {
			t.Fatalf("unexpected deferred events: %+v", events)
		}
	})

	t.Run("maxBranchIsolationAge selects longest configured tier lease or default", func(t *testing.T) {
		if got := maxBranchIsolationAge(0, 0); got != scaler.DefaultBranchIsolationMaxAge {
			t.Fatalf("maxBranchIsolationAge(0, 0) = %s, want %s", got, scaler.DefaultBranchIsolationMaxAge)
		}
		if got := maxBranchIsolationAge(900, 1800, 600); got != 30*time.Minute {
			t.Fatalf("maxBranchIsolationAge(900, 1800, 600) = %s, want 30m", got)
		}
	})
}
