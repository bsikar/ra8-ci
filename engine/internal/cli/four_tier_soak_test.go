// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type soakSlotPool struct {
	mu       sync.Mutex
	capacity int
	active   map[string]struct{}
	history  []string
}

func newSoakSlotPool(capacity int) *soakSlotPool {
	return &soakSlotPool{
		capacity: capacity,
		active:   make(map[string]struct{}),
	}
}

func (p *soakSlotPool) available() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	avail := p.capacity - len(p.active)
	if avail < 0 {
		return 0
	}
	return avail
}

func (p *soakSlotPool) Process(_ context.Context, msg github.Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, job := range msg.Assigned {
		if _, exists := p.active[job.JobID]; exists {
			continue
		}
		if len(p.active) >= p.capacity {
			return store.ErrCapacityReached
		}
		p.active[job.JobID] = struct{}{}
		p.history = append(p.history, job.JobID)
	}
	for _, job := range msg.Completed {
		delete(p.active, job.JobID)
	}
	return nil
}

func (p *soakSlotPool) Reconcile(context.Context, github.Statistics) error {
	return nil
}

func (p *soakSlotPool) activeCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.active)
}

func (p *soakSlotPool) assignedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.history)
}

func TestFourTierLinuxOverflowSpendCapAndDrainSoak(t *testing.T) {
	var mu sync.RWMutex
	azPool := newSoakSlotPool(4)
	gcpPool := newSoakSlotPool(2)
	pvePool := newSoakSlotPool(3)
	hvPool := newSoakSlotPool(1)

	var azSpend24h atomic.Int64  // cents
	var gcpSpend24h atomic.Int64 // cents
	var eventsMu sync.Mutex
	var events []map[string]any
	encodeEvent := func(v any) {
		if m, ok := v.(map[string]any); ok {
			eventsMu.Lock()
			events = append(events, m)
			eventsMu.Unlock()
		}
	}

	azCfg := controllerConfig{
		Provider:         "azure",
		DailySpendCapUSD: 15.0,
		MaxCloudVMs:      4,
		Policy:           controllerPolicyCfg{Repository: "bsikar/ra8-firmware"},
	}
	azCfg.topology.InstanceIDs = []string{"az-1", "az-2", "az-3", "az-4"}

	gcpCfg := controllerConfig{
		Provider:         "gcp",
		DailySpendCapUSD: 5.0,
		MaxCloudVMs:      2,
		Policy:           controllerPolicyCfg{Repository: "bsikar/ra8-firmware"},
	}
	gcpCfg.topology.InstanceIDs = []string{"gcp-1", "gcp-2"}

	azProbe := wrapCloudAvailableSlots(
		azCfg,
		func(context.Context) (store.CloudSpendSummary, error) {
			return store.CloudSpendSummary{
				ActiveCloudVMs: azPool.activeCount(),
				Spend24hUSD:    float64(azSpend24h.Load()) / 100.0,
				MeasuredAt:     time.Now().UTC(),
			}, nil
		},
		func(context.Context) (int, error) { return azPool.available(), nil },
		encodeEvent,
	)
	gcpProbe := wrapCloudAvailableSlots(
		gcpCfg,
		func(context.Context) (store.CloudSpendSummary, error) {
			return store.CloudSpendSummary{
				ActiveCloudVMs: gcpPool.activeCount(),
				Spend24hUSD:    float64(gcpSpend24h.Load()) / 100.0,
				MeasuredAt:     time.Now().UTC(),
			}, nil
		},
		func(context.Context) (int, error) { return gcpPool.available(), nil },
		encodeEvent,
	)

	h := &hybridControllerHandler{
		mu:                    &mu,
		primaryProvider:       "azure",
		primary:               azPool,
		primaryAvailableSlots: azProbe,
		encodeEvent:           encodeEvent,
		overflowTiers: []*overflowTier{
			{
				provider:       "gcp",
				priority:       5,
				slots:          2,
				parallel:       providerSupportsParallel("gcp"),
				handler:        gcpPool,
				availableSlots: gcpProbe,
			},
			{
				provider:       "proxmox",
				priority:       10,
				slots:          3,
				parallel:       providerSupportsParallel("proxmox"),
				handler:        pvePool,
				availableSlots: func(context.Context) (int, error) { return pvePool.available(), nil },
			},
			{
				provider:       "hyperv",
				priority:       20,
				slots:          1,
				parallel:       providerSupportsParallel("hyperv"),
				handler:        hvPool,
				availableSlots: func(context.Context) (int, error) { return hvPool.available(), nil },
			},
		},
	}

	ctx := context.Background()
	completeJobs := func(ids []string) {
		for _, id := range ids {
			if err := h.Process(ctx, github.Message{
				ScaleSetID: 5,
				Completed:  []github.Job{{JobID: id, Result: "succeeded"}},
			}); err != nil {
				t.Fatalf("complete %s: %v", id, err)
			}
		}
	}

	// Wave 1: 10 concurrent-capacity jobs saturate Azure(4) -> GCP(2) -> Proxmox(3) -> Hyper-V(1).
	wave1 := make([]string, 0, 10)
	for i := 1; i <= 10; i++ {
		id := fmt.Sprintf("soak-w1-%02d", i)
		wave1 = append(wave1, id)
		if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: id}}}); err != nil {
			t.Fatalf("wave1 %s failed: %v", id, err)
		}
	}
	if azPool.activeCount() != 4 || gcpPool.activeCount() != 2 || pvePool.activeCount() != 3 || hvPool.activeCount() != 1 {
		t.Fatalf("unexpected wave1 tier fill: az=%d gcp=%d pve=%d hv=%d",
			azPool.activeCount(), gcpPool.activeCount(), pvePool.activeCount(), hvPool.activeCount())
	}

	// Wave 1 overflow 11th job must fail with ErrCapacityReached when all 4 tiers are full.
	err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: "soak-w1-11"}}})
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected ErrCapacityReached when all 4 tiers saturated, got %v", err)
	}
	completeJobs(wave1)

	// Wave 2: Azure daily spend cap trips ($16.00 >= $15.00); jobs bypass Azure -> GCP(2) -> Proxmox(3) -> Hyper-V(1).
	azSpend24h.Store(1600)
	wave2 := make([]string, 0, 6)
	for i := 1; i <= 6; i++ {
		id := fmt.Sprintf("soak-w2-%02d", i)
		wave2 = append(wave2, id)
		if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: id}}}); err != nil {
			t.Fatalf("wave2 %s failed: %v", id, err)
		}
	}
	if azPool.activeCount() != 0 || gcpPool.activeCount() != 2 || pvePool.activeCount() != 3 || hvPool.activeCount() != 1 {
		t.Fatalf("unexpected wave2 spend-cap routing: az=%d gcp=%d pve=%d hv=%d",
			azPool.activeCount(), gcpPool.activeCount(), pvePool.activeCount(), hvPool.activeCount())
	}
	completeJobs(wave2)

	// Wave 3: GCP daily spend cap also trips ($5.50 >= $5.00); jobs route strictly Proxmox(3) -> Hyper-V(1).
	gcpSpend24h.Store(550)
	wave3 := make([]string, 0, 4)
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("soak-w3-%02d", i)
		wave3 = append(wave3, id)
		if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: id}}}); err != nil {
			t.Fatalf("wave3 %s failed: %v", id, err)
		}
	}
	if azPool.activeCount() != 0 || gcpPool.activeCount() != 0 || pvePool.activeCount() != 3 || hvPool.activeCount() != 1 {
		t.Fatalf("unexpected wave3 dual-cap routing: az=%d gcp=%d pve=%d hv=%d",
			azPool.activeCount(), gcpPool.activeCount(), pvePool.activeCount(), hvPool.activeCount())
	}
	completeJobs(wave3)

	// Wave 4: Spend caps clear -> demand recovers cleanly back onto Azure primary across 20 sequential soak jobs.
	azSpend24h.Store(0)
	gcpSpend24h.Store(0)
	for i := 1; i <= 20; i++ {
		id := fmt.Sprintf("soak-w4-%02d", i)
		if err := h.Process(ctx, github.Message{ScaleSetID: 5, Assigned: []github.Job{{JobID: id}}}); err != nil {
			t.Fatalf("wave4 assign %s: %v", id, err)
		}
		completeJobs([]string{id})
	}

	if err := h.Reconcile(ctx, github.Statistics{}); err != nil {
		t.Fatalf("Reconcile after soak drain failed: %v", err)
	}
	if azPool.activeCount() != 0 || gcpPool.activeCount() != 0 || pvePool.activeCount() != 0 || hvPool.activeCount() != 0 {
		t.Fatalf("expected zero leaked active VMs after soak drain, got az=%d gcp=%d pve=%d hv=%d",
			azPool.activeCount(), gcpPool.activeCount(), pvePool.activeCount(), hvPool.activeCount())
	}
	if azPool.assignedCount() != 24 || gcpPool.assignedCount() != 4 || pvePool.assignedCount() != 9 || hvPool.assignedCount() != 3 {
		t.Fatalf("unexpected total soak distribution: az=%d gcp=%d pve=%d hv=%d",
			azPool.assignedCount(), gcpPool.assignedCount(), pvePool.assignedCount(), hvPool.assignedCount())
	}

	eventsMu.Lock()
	defer eventsMu.Unlock()
	var sawAzCap, sawGcpCap bool
	for _, ev := range events {
		if ev["event"] == "cloud_guardrail_blocked" && ev["reason"] == "daily_spend_cap_reached" {
			if ev["provider"] == "azure" {
				sawAzCap = true
			}
			if ev["provider"] == "gcp" {
				sawGcpCap = true
			}
		}
	}
	if !sawAzCap || !sawGcpCap {
		t.Fatalf("expected daily_spend_cap_reached events for both azure and gcp, got %+v", events)
	}
}

func TestFourTierWindowsOverflowPriorityPlacesGCPLast(t *testing.T) {
	var mu sync.RWMutex
	azPool := newSoakSlotPool(1)
	pvePool := newSoakSlotPool(1)
	hvPool := newSoakSlotPool(1)
	gcpPool := newSoakSlotPool(1)

	h := &hybridControllerHandler{
		mu:                    &mu,
		primaryProvider:       "azure",
		primary:               azPool,
		primaryAvailableSlots: func(context.Context) (int, error) { return azPool.available(), nil },
		overflowTiers: []*overflowTier{
			{
				provider:       "proxmox",
				priority:       10,
				slots:          1,
				handler:        pvePool,
				availableSlots: func(context.Context) (int, error) { return pvePool.available(), nil },
			},
			{
				provider:       "hyperv",
				priority:       20,
				slots:          1,
				handler:        hvPool,
				availableSlots: func(context.Context) (int, error) { return hvPool.available(), nil },
			},
			{
				provider:       "gcp",
				priority:       30,
				slots:          1,
				handler:        gcpPool,
				availableSlots: func(context.Context) (int, error) { return gcpPool.available(), nil },
			},
		},
	}

	ctx := context.Background()
	expected := []struct {
		job  string
		pool *soakSlotPool
		name string
	}{
		{"win-1", azPool, "azure"},
		{"win-2", pvePool, "proxmox"},
		{"win-3", hvPool, "hyperv"},
		{"win-4", gcpPool, "gcp"},
	}
	for _, step := range expected {
		if err := h.Process(ctx, github.Message{ScaleSetID: 9, Assigned: []github.Job{{JobID: step.job}}}); err != nil {
			t.Fatalf("windows dispatch %s: %v", step.job, err)
		}
		if step.pool.assignedCount() != 1 || step.pool.history[0] != step.job {
			t.Fatalf("expected %s on %s, got %v", step.job, step.name, step.pool.history)
		}
	}
	for _, step := range expected {
		if err := h.Process(ctx, github.Message{ScaleSetID: 9, Completed: []github.Job{{JobID: step.job, Result: "succeeded"}}}); err != nil {
			t.Fatalf("windows complete %s: %v", step.job, err)
		}
	}
	if azPool.activeCount() != 0 || pvePool.activeCount() != 0 || hvPool.activeCount() != 0 || gcpPool.activeCount() != 0 {
		t.Fatal("expected zero active windows slots after drain")
	}
}
