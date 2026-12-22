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

type stubUnclaimedVMLister struct {
	vms []store.RunnerVM
	err error
}

func (s *stubUnclaimedVMLister) ListActiveUnclaimedRunnerVMs(_ context.Context, repository string, scaleSetID int64) ([]store.RunnerVM, error) {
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

type vmAwareTrackingLedger struct {
	trackingLedger
}

func (l *vmAwareTrackingLedger) ListActiveUnclaimedRunnerVMs(_ context.Context, repository string, scaleSetID int64) ([]store.RunnerVM, error) {
	if l.unclaimedRefErr != nil {
		return nil, l.unclaimedRefErr
	}
	var out []store.RunnerVM
	for _, vm := range l.vms {
		if vm.ScaleSetID != scaleSetID || vm.State == "released" || vm.ClaimedAt != nil || vm.WorkflowRef == "" {
			continue
		}
		if repository != "" && vm.Repository != repository {
			continue
		}
		out = append(out, *vm)
	}
	return out, nil
}

var _ UnclaimedRunnerVMLister = (*vmAwareTrackingLedger)(nil)

func TestWorkflowRefBranch(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main", "main"},
		{"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/release/v1", "release/v1"},
		{"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/42/merge", "refs/pull/42/merge"},
		{"refs/heads/dev", "refs/heads/dev"},
	}
	for _, tc := range cases {
		if got := workflowRefBranch(tc.in); got != tc.want {
			t.Fatalf("WorkflowRefBranch(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCheckBranchIsolationBoundedTTLAndAlerts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	repo := "bsikar/ra8-firmware"
	const scaleSetID int64 = 5

	mainJob := github.Job{
		Kind:          ghscaleset.MessageTypeJobAssigned,
		JobID:         "job-main-1",
		WorkflowRunID: 800001,
		Owner:         "bsikar",
		Repository:    "ra8-firmware",
		WorkflowRef:   mainRef,
	}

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

	t.Run("healthy fresh conflicting unclaimed row defers with enriched error metadata", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-fresh", "az-01", devRef, "running", false, now.Add(-45*time.Second), now.Add(14*time.Minute)),
			},
		}
		var events []map[string]any
		reapWakes := 0
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			MaxAge:              15 * time.Minute,
			Now:                 func() time.Time { return now },
			EmitEvent:           func(ev map[string]any) { events = append(events, ev) },
			OnStaleReapable:     func(store.RunnerVM) { reapWakes++ },
		}, mainJob)
		if !errors.Is(err, ErrHILBranchConflict) || !errors.Is(err, store.ErrCapacityReached) {
			t.Fatalf("err = %v, want ErrHILBranchConflict / store.ErrCapacityReached", err)
		}
		var conflictErr *HILBranchConflictError
		if !errors.As(err, &conflictErr) {
			t.Fatalf("err type = %T, want *HILBranchConflictError", err)
		}
		if conflictErr.VMID != "vm-dev-fresh" || conflictErr.UnknownOutcome || conflictErr.AgeSeconds != 45 || conflictErr.ConflictingRef != devRef {
			t.Fatalf("unexpected conflictErr: %+v", conflictErr)
		}
		if len(events) != 0 || reapWakes != 0 {
			t.Fatalf("unexpected stale alerts=%+v reapWakes=%d for fresh row", events, reapWakes)
		}
		payload := BranchIsolationDeferredPayload(mainJob, err)
		if payload["event"] != "branch_isolation_deferred" ||
			payload["vmid"] != "vm-dev-fresh" ||
			payload["unknown_outcome"] != false ||
			payload["age_seconds"] != int64(45) {
			t.Fatalf("unexpected deferred payload: %+v", payload)
		}
	})

	t.Run("fresh unknown_outcome=true provisioning row within deadline still preserves isolation", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-cloning", "az-02", devRef, "cloning", true, now.Add(-90*time.Second), now.Add(13*time.Minute)),
			},
		}
		var events []map[string]any
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			MaxAge:              15 * time.Minute,
			Now:                 func() time.Time { return now },
			EmitEvent:           func(ev map[string]any) { events = append(events, ev) },
		}, mainJob)
		if !errors.Is(err, ErrHILBranchConflict) {
			t.Fatalf("err = %v, want ErrHILBranchConflict for healthy in-flight unknown_outcome=true row", err)
		}
		payload := BranchIsolationDeferredPayload(mainJob, err)
		if payload["vmid"] != "vm-dev-cloning" || payload["unknown_outcome"] != true || payload["age_seconds"] != int64(90) {
			t.Fatalf("unexpected deferred payload for in-flight unknown_outcome row: %+v", payload)
		}
		if len(events) != 0 {
			t.Fatalf("expected no stale alert for fresh cloning row, got %+v", events)
		}
	})

	t.Run("stale reserved ghost row past deadline emits branch_isolation_stale_reservation and unblocks", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-ghost", "az-03", devRef, "reserved", false, now.Add(-20*time.Minute), now.Add(-5*time.Minute)),
			},
		}
		var events []map[string]any
		reapWakes := 0
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			MaxAge:              15 * time.Minute,
			Now:                 func() time.Time { return now },
			EmitEvent:           func(ev map[string]any) { events = append(events, ev) },
			OnStaleReapable:     func(store.RunnerVM) { reapWakes++ },
		}, mainJob)
		if err != nil {
			t.Fatalf("err = %v, want nil (stale ghost row must not deadlock main)", err)
		}
		if reapWakes != 1 {
			t.Fatalf("reapWakes = %d, want 1 for reapable stale ghost row", reapWakes)
		}
		if len(events) != 1 {
			t.Fatalf("events len = %d, want 1 (%+v)", len(events), events)
		}
		ev := events[0]
		if ev["event"] != "branch_isolation_stale_reservation" ||
			ev["vmid"] != "vm-dev-ghost" ||
			ev["unknown_outcome"] != false ||
			ev["age_seconds"] != int64(1200) ||
			ev["repository"] != repo ||
			ev["scale_set_id"] != scaleSetID ||
			ev["branch"] != "dev" {
			t.Fatalf("unexpected stale alert payload: %+v", ev)
		}
	})

	t.Run("stale unknown_outcome=true ghost row emits alert, skips reaper wake, and does not deadlock", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{
			vms: []store.RunnerVM{
				makeVM("vm-dev-unknown-ghost", "az-04", devRef, "reserved", true, now.Add(-35*time.Minute), now.Add(-20*time.Minute)),
			},
		}
		var events []map[string]any
		reapWakes := 0
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			MaxAge:              15 * time.Minute,
			Now:                 func() time.Time { return now },
			EmitEvent:           func(ev map[string]any) { events = append(events, ev) },
			OnStaleReapable:     func(store.RunnerVM) { reapWakes++ },
		}, mainJob)
		if err != nil {
			t.Fatalf("err = %v, want nil (stale unknown_outcome=true row must not deadlock main)", err)
		}
		if reapWakes != 0 {
			t.Fatalf("reapWakes = %d, want 0 (unknown_outcome=true requires reconciliation, not unclaimed reap)", reapWakes)
		}
		if len(events) != 1 {
			t.Fatalf("events len = %d, want 1 (%+v)", len(events), events)
		}
		ev := events[0]
		if ev["event"] != "branch_isolation_stale_reservation" ||
			ev["vmid"] != "vm-dev-unknown-ghost" ||
			ev["unknown_outcome"] != true ||
			ev["age_seconds"] != int64(2100) ||
			ev["repository"] != repo ||
			ev["scale_set_id"] != scaleSetID ||
			ev["branch"] != "dev" {
			t.Fatalf("unexpected stale unknown_outcome alert payload: %+v", ev)
		}
	})

	t.Run("row without UnclaimedDeadline is still bounded by MaxAge", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{
			vms: []store.RunnerVM{
				makeVM("vm-no-deadline", "az-05", devRef, "reserved", true, now.Add(-31*time.Minute), time.Time{}),
			},
		}
		var events []map[string]any
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			MaxAge:              0, // defaults to DefaultBranchIsolationMaxAge (30m)
			Now:                 func() time.Time { return now },
			EmitEvent:           func(ev map[string]any) { events = append(events, ev) },
		}, mainJob)
		if err != nil {
			t.Fatalf("err = %v, want nil when age exceeds DefaultBranchIsolationMaxAge", err)
		}
		if len(events) != 1 || events[0]["event"] != "branch_isolation_stale_reservation" || events[0]["vmid"] != "vm-no-deadline" {
			t.Fatalf("expected stale alert for vm-no-deadline, got %+v", events)
		}
	})

	t.Run("stale ghost row alerts while concurrent fresh conflicting row still defers", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{
			vms: []store.RunnerVM{
				makeVM("vm-stale-1", "az-06", devRef, "reserved", true, now.Add(-40*time.Minute), now.Add(-10*time.Minute)),
				makeVM("vm-fresh-2", "az-07", devRef, "running", false, now.Add(-30*time.Second), now.Add(14*time.Minute)),
			},
		}
		var events []map[string]any
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			MaxAge:              15 * time.Minute,
			Now:                 func() time.Time { return now },
			EmitEvent:           func(ev map[string]any) { events = append(events, ev) },
		}, mainJob)
		if !errors.Is(err, ErrHILBranchConflict) {
			t.Fatalf("err = %v, want ErrHILBranchConflict from fresh row", err)
		}
		var conflictErr *HILBranchConflictError
		if !errors.As(err, &conflictErr) || conflictErr.VMID != "vm-fresh-2" || conflictErr.AgeSeconds != 30 {
			t.Fatalf("expected deferral on vm-fresh-2, got %+v", conflictErr)
		}
		if len(events) != 1 || events[0]["event"] != "branch_isolation_stale_reservation" || events[0]["vmid"] != "vm-stale-1" {
			t.Fatalf("expected stale alert for vm-stale-1, got %+v", events)
		}
	})

	t.Run("fails closed on lister error", func(t *testing.T) {
		lister := &stubUnclaimedVMLister{err: errors.New("postgres unavailable")}
		err := CheckBranchIsolation(ctx, lister, BranchIsolationCheckConfig{
			AllowedWorkflowRefs: []string{mainRef},
			Repository:          repo,
			ScaleSetID:          scaleSetID,
			Now:                 func() time.Time { return now },
		}, mainJob)
		if err == nil || errors.Is(err, ErrHILBranchConflict) {
			t.Fatalf("err = %v, want non-HIL storage error", err)
		}
	})
}

func TestHandlerBranchIsolationStaleGhostRowUnblocksAndAlerts(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 22, 15, 30, 0, 0, time.UTC)
	mainRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"
	devRef := "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev"
	repo := "bsikar/ra8-firmware"

	makeVM := func(id, jobID, ref, state string, unknownOutcome bool, createdAt, deadline time.Time) *store.RunnerVM {
		return &store.RunnerVM{
			ID:                id,
			State:             state,
			Generation:        2,
			UnknownOutcome:    unknownOutcome,
			CreatedAt:         createdAt,
			UpdatedAt:         createdAt,
			UnclaimedDeadline: deadline,
			RunnerVMInput: store.RunnerVMInput{
				ScaleSetID: 3, JobID: jobID, WorkflowRunID: 700001,
				Repository: repo, WorkflowRef: ref,
				CommitSHA: strings.Repeat("a", 40), Provider: "proxmox", InstanceID: "9020",
				Location: "pve1", Scope: "ra8-tf-lab", Storage: "ra8-tf-lab", Name: "ra8-lab-ci-9020",
				TemplateID: "9001", TemplateName: "ra8-lab-debian-template", TemplateDigest: strings.Repeat("b", 40),
			},
		}
	}
	mainJob := github.Job{
		Kind:            ghscaleset.MessageTypeJobAssigned,
		JobID:           "main-unblock-1",
		RunnerRequestID: 710001,
		WorkflowRunID:   710001,
		Owner:           "bsikar",
		Repository:      "ra8-firmware",
		WorkflowRef:     mainRef,
		DisplayName:     "test-suites",
		EventName:       "push",
	}

	t.Run("handler defers on fresh conflicting row and emits enriched branch_isolation_deferred", func(t *testing.T) {
		ledger := &vmAwareTrackingLedger{trackingLedger: trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}}
		ledger.vms = append(ledger.vms, makeVM(
			"0195a3f1-7b4d-7000-8000-000000007001", "dev-fresh", devRef, "running", false,
			now.Add(-2*time.Minute), now.Add(13*time.Minute),
		))
		var events []map[string]any
		woke := 0
		h, _, _ := newTrackingTestHandler(t, &ledger.trackingLedger, repo, []string{mainRef}, &woke)
		h.ledger = ledger
		h.config.UnclaimedLease = 15 * time.Minute
		h.config.Now = func() time.Time { return now }
		h.config.OnBranchIsolationEvent = func(ev map[string]any) { events = append(events, ev) }

		err := h.checkBranchDispatchAdmission(ctx, repo, mainJob)
		if !errors.Is(err, ErrHILBranchConflict) {
			t.Fatalf("err = %v, want ErrHILBranchConflict", err)
		}
		if len(events) != 1 || events[0]["event"] != "branch_isolation_deferred" ||
			events[0]["vmid"] != "0195a3f1-7b4d-7000-8000-000000007001" ||
			events[0]["unknown_outcome"] != false ||
			events[0]["age_seconds"] != int64(120) {
			t.Fatalf("unexpected events: %+v", events)
		}
		if woke != 0 {
			t.Fatalf("woke = %d, want 0", woke)
		}
	})

	t.Run("handler unblocks main when conflicting reserved ghost row is stale and wakes reaper", func(t *testing.T) {
		ledger := &vmAwareTrackingLedger{trackingLedger: trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}}
		ledger.vms = append(ledger.vms, makeVM(
			"0195a3f1-7b4d-7000-8000-000000007002", "dev-stale", devRef, "reserved", false,
			now.Add(-25*time.Minute), now.Add(-10*time.Minute),
		))
		var events []map[string]any
		woke := 0
		h, _, _ := newTrackingTestHandler(t, &ledger.trackingLedger, repo, []string{mainRef}, &woke)
		h.ledger = ledger
		h.config.UnclaimedLease = 15 * time.Minute
		h.config.Now = func() time.Time { return now }
		h.config.OnBranchIsolationEvent = func(ev map[string]any) { events = append(events, ev) }

		if err := h.checkBranchDispatchAdmission(ctx, repo, mainJob); err != nil {
			t.Fatalf("checkBranchDispatchAdmission() = %v, want nil for stale ghost row", err)
		}
		if woke != 1 {
			t.Fatalf("woke = %d, want 1", woke)
		}
		if len(events) != 1 || events[0]["event"] != "branch_isolation_stale_reservation" ||
			events[0]["vmid"] != "0195a3f1-7b4d-7000-8000-000000007002" ||
			events[0]["unknown_outcome"] != false ||
			events[0]["age_seconds"] != int64(1500) ||
			events[0]["repository"] != repo ||
			events[0]["scale_set_id"] != int64(3) ||
			events[0]["branch"] != "dev" {
			t.Fatalf("unexpected stale alert events: %+v", events)
		}
	})

	t.Run("handler unblocks main when conflicting unknown_outcome=true row is stale without waking reaper", func(t *testing.T) {
		ledger := &vmAwareTrackingLedger{trackingLedger: trackingLedger{multiVMDirectLedger: *newMultiVMDirectLedger()}}
		ledger.vms = append(ledger.vms, makeVM(
			"0195a3f1-7b4d-7000-8000-000000007003", "dev-unknown-stale", devRef, "reserved", true,
			now.Add(-40*time.Minute), now.Add(-25*time.Minute),
		))
		var events []map[string]any
		woke := 0
		h, _, _ := newTrackingTestHandler(t, &ledger.trackingLedger, repo, []string{mainRef}, &woke)
		h.ledger = ledger
		h.config.UnclaimedLease = 15 * time.Minute
		h.config.Now = func() time.Time { return now }
		h.config.OnBranchIsolationEvent = func(ev map[string]any) { events = append(events, ev) }

		if err := h.checkBranchDispatchAdmission(ctx, repo, mainJob); err != nil {
			t.Fatalf("checkBranchDispatchAdmission() = %v, want nil for stale unknown_outcome row", err)
		}
		if woke != 0 {
			t.Fatalf("woke = %d, want 0 for unknown_outcome=true stale row", woke)
		}
		if len(events) != 1 || events[0]["event"] != "branch_isolation_stale_reservation" ||
			events[0]["vmid"] != "0195a3f1-7b4d-7000-8000-000000007003" ||
			events[0]["unknown_outcome"] != true ||
			events[0]["age_seconds"] != int64(2400) ||
			events[0]["branch"] != "dev" {
			t.Fatalf("unexpected stale unknown_outcome events: %+v", events)
		}
	})
}
