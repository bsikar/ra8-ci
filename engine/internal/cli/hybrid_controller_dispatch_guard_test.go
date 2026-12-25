// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubJobHandler struct {
	err   error
	calls int
	jobs  []github.Job
}

func (s *stubJobHandler) Reconcile(context.Context, github.Statistics) error { return nil }

func (s *stubJobHandler) Process(_ context.Context, msg github.Message) error {
	s.calls++
	s.jobs = append(s.jobs, msg.Assigned...)
	return s.err
}

func TestWorkflowDispatchStaysOnCloudTierAndNeverOverflowsToLab(t *testing.T) {
	ctx := context.Background()

	// Primary Azure tier is at capacity; overflow tiers are home-lab Proxmox & Hyper-V.
	azPrimary := &stubJobHandler{err: store.ErrCapacityReached}
	pveOverflow := &stubJobHandler{}
	hvOverflow := &stubJobHandler{}

	var events []map[string]any
	hybrid := &hybridControllerHandler{
		mu:              &sync.RWMutex{},
		primaryProvider: "azure",
		primary:         azPrimary,
		overflowTiers: []*overflowTier{
			{
				provider:       "proxmox",
				priority:       10,
				slots:          2,
				handler:        pveOverflow,
				availableSlots: func(context.Context) (int, error) { return 2, nil },
				eligible:       buildOverflowJobEligibility("proxmox", nil, true),
			},
			{
				provider:       "hyperv",
				priority:       20,
				slots:          2,
				handler:        hvOverflow,
				availableSlots: func(context.Context) (int, error) { return 2, nil },
				eligible:       buildOverflowJobEligibility("hyperv", nil, true),
			},
		},
		encodeEvent: func(ev any) {
			if m, ok := ev.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	// 1. workflow_dispatch (--test-only candidate override) MUST NOT overflow to Proxmox/Hyper-V.
	dispatchJob := github.Job{
		JobID:       "job-dispatch-1",
		DisplayName: "eil-harness",
		EventName:   "workflow_dispatch",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/dev",
	}
	err := hybrid.Process(ctx, github.Message{Assigned: []github.Job{dispatchJob}})
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected ErrCapacityReached when cloud primary is full for workflow_dispatch, got %v", err)
	}
	if pveOverflow.calls != 0 || hvOverflow.calls != 0 {
		t.Fatalf("security boundary breached: workflow_dispatch overflowed to lab (proxmox=%d, hyperv=%d)", pveOverflow.calls, hvOverflow.calls)
	}

	// 2. Normal pull_request job CAN overflow to Proxmox when Azure primary is at capacity.
	prJob := github.Job{
		JobID:       "job-pr-1",
		DisplayName: "eil-ek-ra8d2",
		EventName:   "pull_request",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/pull/42/merge",
	}
	if err := hybrid.Process(ctx, github.Message{Assigned: []github.Job{prJob}}); err != nil {
		t.Fatalf("expected pull_request to overflow to proxmox cleanly, got %v", err)
	}
	if pveOverflow.calls != 1 {
		t.Fatalf("expected proxmox overflow calls=1, got %d", pveOverflow.calls)
	}

	// 3. HIL-restricted main ref still blocked on non-HIL overflow tiers.
	hilBlocked := buildOverflowJobEligibility("proxmox", []string{"bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main"}, true)
	if hilBlocked(github.Job{
		EventName:   "push",
		WorkflowRef: "bsikar/ra8-firmware/.github/workflows/ci.yml@refs/heads/main",
	}) {
		t.Fatal("expected HIL-restricted main workflow_ref to remain blocked on non-HIL overflow tier")
	}

	// 4. Cloud overflow tier (e.g. GCP burst) remains eligible for workflow_dispatch.
	gcpEligible := buildOverflowJobEligibility("gcp", nil, true)
	if !gcpEligible(dispatchJob) {
		t.Fatal("expected cloud overflow tier (gcp) to remain eligible for workflow_dispatch")
	}
	_ = events
}
