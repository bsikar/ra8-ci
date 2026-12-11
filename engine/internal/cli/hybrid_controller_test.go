// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type recordingHandler struct {
	assigned  []string
	started   []string
	completed []string
	reconcile int
	err       error
}

func (r *recordingHandler) Process(_ context.Context, msg github.Message) error {
	for _, j := range msg.Assigned {
		r.assigned = append(r.assigned, j.JobID)
	}
	for _, j := range msg.Started {
		r.started = append(r.started, j.JobID)
	}
	for _, j := range msg.Completed {
		r.completed = append(r.completed, j.JobID)
	}
	return r.err
}

func (r *recordingHandler) Reconcile(context.Context, github.Statistics) error {
	r.reconcile++
	return r.err
}

func TestHybridControllerRoutesPrimaryThenOverflowThenDefers(t *testing.T) {
	var mu sync.RWMutex
	primary := &recordingHandler{}
	overflow := &recordingHandler{}
	var primarySlots atomic.Int32
	var overflowSlots atomic.Int32
	primarySlots.Store(1)
	overflowSlots.Store(1)
	var events []map[string]any

	h := &hybridControllerHandler{
		mu:               &mu,
		primaryProvider:  "azure",
		overflowProvider: "proxmox",
		primary:          primary,
		overflow:         overflow,
		primaryAvailableSlots: func(context.Context) (int, error) {
			return int(primarySlots.Load()), nil
		},
		overflowAvailableSlots: func(context.Context) (int, error) {
			return int(overflowSlots.Load()), nil
		},
		encodeEvent: func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	ctx := context.Background()

	// 1. Primary has a free slot -> routes to Azure.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-1"}},
	}); err != nil {
		t.Fatalf("primary dispatch failed: %v", err)
	}
	if len(primary.assigned) != 1 || primary.assigned[0] != "job-1" || len(overflow.assigned) != 0 {
		t.Fatalf("expected job-1 on primary, got primary=%v overflow=%v", primary.assigned, overflow.assigned)
	}

	// 2. Primary full (0 slots), overflow has 1 slot -> bursts to Proxmox.
	primarySlots.Store(0)
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-2"}},
	}); err != nil {
		t.Fatalf("overflow dispatch failed: %v", err)
	}
	if len(overflow.assigned) != 1 || overflow.assigned[0] != "job-2" {
		t.Fatalf("expected job-2 on overflow, got primary=%v overflow=%v", primary.assigned, overflow.assigned)
	}
	if len(events) != 1 || events[0]["event"] != "overflow_dispatch" || events[0]["to"] != "proxmox" {
		t.Fatalf("expected overflow_dispatch event, got %+v", events)
	}

	// 3. Both primary and overflow full -> returns ErrCapacityReached (defers cleanly).
	overflowSlots.Store(0)
	err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-3"}},
	})
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected ErrCapacityReached when both full, got %v", err)
	}

	// 4. Started/Completed fan out to both handlers cleanly, and Reconcile hits both.
	if err := h.Process(ctx, github.Message{
		ScaleSetID: 5,
		Started:    []github.Job{{JobID: "job-2"}},
		Completed:  []github.Job{{JobID: "job-1"}},
	}); err != nil {
		t.Fatalf("lifecycle fan-out failed: %v", err)
	}
	if len(primary.started) != 1 || len(overflow.started) != 1 || len(primary.completed) != 1 || len(overflow.completed) != 1 {
		t.Fatalf("unexpected lifecycle fan-out: primary=%+v overflow=%+v", primary, overflow)
	}
	if err := h.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}
	if primary.reconcile != 1 || overflow.reconcile != 1 {
		t.Fatalf("expected Reconcile on both handlers, got primary=%d overflow=%d", primary.reconcile, overflow.reconcile)
	}

	// 5. Merge unclaimed reports combines counts and steps.
	merged := mergeUnclaimedReports(
		scaler.UnclaimedReport{Scanned: 2, Reaped: 1, Steps: map[string]int{"destroy_guest": 1}},
		scaler.UnclaimedReport{Scanned: 3, Claimed: 1, Reaped: 2, Steps: map[string]int{"destroy_guest": 2, "release_lease": 2}},
	)
	if merged.Scanned != 5 || merged.Claimed != 1 || merged.Reaped != 3 || merged.Steps["destroy_guest"] != 3 || merged.Steps["release_lease"] != 2 {
		t.Fatalf("unexpected merged report: %+v", merged)
	}
}
