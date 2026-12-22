// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func TestEvaluateNightlyBudgetRoutingThresholdBoundaries(t *testing.T) {
	base := nightlyRoutingInput{
		PrimaryProvider:       "azure",
		OverflowProviders:     []string{"proxmox", "hyperv"},
		DailySpendCapUSD:      25.0,
		MonthlySpendCapUSD:    180.0,
		PrimaryAvailableSlots: 4,
		OverflowAvailableSlots: map[string]int{
			"proxmox": 3,
			"hyperv":  2,
		},
	}

	// Below 80% ($19.99 / $25.00 = 79.96%) -> stays on primary cloud.
	under := base
	under.SpendSummary = store.CloudSpendSummary{Spend24hUSD: 19.99, Spend30dUSD: 50.0}
	dUnder := evaluateNightlyBudgetRouting(under)
	if dUnder.ReroutedToLocal || dUnder.SelectedProvider != "azure" || dUnder.Reason != "within_budget" {
		t.Fatalf("below 80%% should stay on azure, got %+v", dUnder)
	}

	// Exactly 80% ($20.00 / $25.00 = 80.0%) -> stays on primary cloud (>80% triggers reroute).
	at80 := base
	at80.SpendSummary = store.CloudSpendSummary{Spend24hUSD: 20.00, Spend30dUSD: 50.0}
	dAt80 := evaluateNightlyBudgetRouting(at80)
	if dAt80.ReroutedToLocal || dAt80.SelectedProvider != "azure" {
		t.Fatalf("at exact 80%% should stay on azure, got %+v", dAt80)
	}

	// Exceeds 80% ($20.05 / $25.00 = 80.2%) -> routes to Proxmox.
	over80 := base
	over80.SpendSummary = store.CloudSpendSummary{Spend24hUSD: 20.05, Spend30dUSD: 50.0}
	dOver80 := evaluateNightlyBudgetRouting(over80)
	if !dOver80.ReroutedToLocal || dOver80.SelectedProvider != "proxmox" || dOver80.Reason != "nightly_cloud_budget_exceeded" {
		t.Fatalf("above 80%% should route to proxmox, got %+v", dOver80)
	}

	// When Proxmox is full (0 slots), routes to Hyper-V.
	noPve := over80
	noPve.OverflowAvailableSlots = map[string]int{"proxmox": 0, "hyperv": 2}
	dHyperV := evaluateNightlyBudgetRouting(noPve)
	if !dHyperV.ReroutedToLocal || dHyperV.SelectedProvider != "hyperv" {
		t.Fatalf("when proxmox full should route to hyperv, got %+v", dHyperV)
	}

	// Live provider BudgetSnapshot exceeding 80% triggers reroute even if ledger is lower.
	snapOver := under
	snapOver.BudgetSnapshot = &labsupply.BudgetSnapshot{
		Provider:      "azure",
		DailySpendUSD: 16.50,
		DailyLimitUSD: 20.00,
		PercentUsed:   82.5,
	}
	dSnap := evaluateNightlyBudgetRouting(snapOver)
	if !dSnap.ReroutedToLocal || dSnap.SelectedProvider != "proxmox" || dSnap.Reason != "nightly_cloud_budget_exceeded" {
		t.Fatalf("snapshot >80%% should route to proxmox, got %+v", dSnap)
	}
}

func TestHybridControllerReroutesNightlyJobsToProxmoxOrHyperVAbove80Percent(t *testing.T) {
	var mu sync.RWMutex
	primary := &recordingHandler{}
	proxmox := &recordingHandler{}
	hyperv := &recordingHandler{}
	var events []map[string]any

	summary := store.CloudSpendSummary{
		Spend24hUSD: 21.0, // 84% of $25 daily cap
		Spend30dUSD: 60.0,
		MeasuredAt:  time.Now().UTC(),
	}
	cfg := controllerConfig{
		Provider:         "azure",
		DailySpendCapUSD: 25.0,
		Policy:           controllerPolicyCfg{Repository: "ra8-firmware"},
	}

	h := &hybridControllerHandler{
		mu:                    &mu,
		primaryProvider:       "azure",
		primary:               primary,
		primaryAvailableSlots: func(context.Context) (int, error) { return 4, nil },
		primaryEligibleForJob: nightlyPrimaryEligibilityProbe(
			cfg,
			defaultNightlyCloudBudgetThresholdPercent,
			func(context.Context) (store.CloudSpendSummary, error) { return summary, nil },
			nil,
			func(v any) {
				if m, ok := v.(map[string]any); ok {
					events = append(events, m)
				}
			},
		),
		overflowTiers: []*overflowTier{
			{
				provider:       "proxmox",
				priority:       10,
				handler:        proxmox,
				availableSlots: func(context.Context) (int, error) { return 2, nil },
			},
			{
				provider:       "hyperv",
				priority:       20,
				handler:        hyperv,
				availableSlots: func(context.Context) (int, error) { return 1, nil },
			},
		},
	}

	// Regular PR job (<100% cap) still uses primary Azure.
	prMsg := github.Message{
		Assigned: []github.Job{{
			JobID:       "pr-1",
			EventName:   "pull_request",
			WorkflowRef: ".github/workflows/ci.yml",
		}},
	}
	if err := h.Process(context.Background(), prMsg); err != nil {
		t.Fatalf("PR Process: %v", err)
	}
	if len(primary.assigned) != 1 || len(proxmox.assigned) != 0 {
		t.Fatalf("PR job should use primary azure: primary=%d proxmox=%d", len(primary.assigned), len(proxmox.assigned))
	}

	// Nightly scheduled job (>80% daily cloud budget) bypasses Azure and routes to Proxmox.
	nightlyMsg := github.Message{
		Assigned: []github.Job{{
			JobID:       "nightly-1",
			EventName:   "schedule",
			WorkflowRef: ".github/workflows/nightly.yml",
		}},
	}
	if err := h.Process(context.Background(), nightlyMsg); err != nil {
		t.Fatalf("Nightly Process: %v", err)
	}
	if len(primary.assigned) != 1 || len(proxmox.assigned) != 1 {
		t.Fatalf("nightly job >80%% should route to proxmox: primary=%d proxmox=%d", len(primary.assigned), len(proxmox.assigned))
	}
	if len(events) != 1 || events[0]["event"] != "nightly_budget_reroute" {
		t.Fatalf("expected nightly_budget_reroute event, got %+v", events)
	}
}
