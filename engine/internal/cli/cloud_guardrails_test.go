// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestControllerConfigCloudGuardrailValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := writeValidTestControllerConfig(t, dir, "cloud-default", "fake-budget", "ra8-firmware", "")
	cfg, err := loadControllerConfig(path)
	if err != nil {
		t.Fatalf("default config without cloud guardrails rejected: %v", err)
	}
	if cfg.MaxCloudVMs != 0 || cfg.HourlyCostUSD != 0 || cfg.DailySpendCapUSD != 0 || cfg.MonthlySpendCapUSD != 0 {
		t.Fatalf("expected zero defaults, got %+v", cfg)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["max_cloud_vms"] = 6
	m["hourly_cost_usd"] = 0.19
	m["daily_spend_cap_usd"] = 25.0
	m["monthly_spend_cap_usd"] = 180.0
	updated, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(path, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadControllerConfig(path)
	if err != nil {
		t.Fatalf("valid cloud guardrail config rejected: %v", err)
	}
	if cfg.MaxCloudVMs != 6 || cfg.HourlyCostUSD != 0.19 || cfg.DailySpendCapUSD != 25.0 || cfg.MonthlySpendCapUSD != 180.0 {
		t.Fatalf("unexpected decoded cloud guardrails: %+v", cfg)
	}

	for field, badVal := range map[string]any{
		"max_cloud_vms":         -1,
		"hourly_cost_usd":       -0.5,
		"daily_spend_cap_usd":   -10.0,
		"monthly_spend_cap_usd": -100.0,
	} {
		var bad map[string]any
		_ = json.Unmarshal(updated, &bad)
		bad[field] = badVal
		b, _ := json.MarshalIndent(bad, "", "  ")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadControllerConfig(path); err == nil {
			t.Fatalf("invalid %s=%v was accepted", field, badVal)
		}
	}
}

func TestWrapCloudAvailableSlotsEnforcesConcurrencyAndSpendCaps(t *testing.T) {
	baseCfg := controllerConfig{
		Provider:           "azure",
		MaxCloudVMs:        4,
		DailySpendCapUSD:   25.0,
		MonthlySpendCapUSD: 180.0,
		Policy:             controllerPolicyCfg{Repository: "ra8-firmware"},
	}
	var summary store.CloudSpendSummary
	var events []map[string]any
	encode := func(v any) {
		if m, ok := v.(map[string]any); ok {
			events = append(events, m)
		}
	}
	wrapped := wrapCloudAvailableSlots(
		baseCfg,
		func(context.Context) (store.CloudSpendSummary, error) { return summary, nil },
		func(context.Context) (int, error) { return 4, nil },
		encode,
	)

	// Under all caps: 2 active cloud VMs -> 2 slots left (4 - 2).
	summary = store.CloudSpendSummary{ActiveCloudVMs: 2, Spend24hUSD: 5.0, Spend30dUSD: 40.0, MeasuredAt: time.Now().UTC()}
	avail, err := wrapped(context.Background())
	if err != nil || avail != 2 {
		t.Fatalf("under-cap avail = (%d, %v), want (2, nil)", avail, err)
	}

	// Global max_cloud_vms hit -> 0 slots + structured event.
	summary.ActiveCloudVMs = 4
	avail, err = wrapped(context.Background())
	if err != nil || avail != 0 {
		t.Fatalf("max_cloud_vms avail = (%d, %v), want (0, nil)", avail, err)
	}
	if len(events) != 1 || events[0]["reason"] != "max_cloud_vms_reached" {
		t.Fatalf("expected max_cloud_vms_reached event, got %+v", events)
	}

	// Daily spend cap hit -> 0 slots + structured event.
	summary = store.CloudSpendSummary{ActiveCloudVMs: 0, Spend24hUSD: 25.0, Spend30dUSD: 40.0}
	avail, err = wrapped(context.Background())
	if err != nil || avail != 0 {
		t.Fatalf("daily cap avail = (%d, %v), want (0, nil)", avail, err)
	}
	if len(events) != 2 || events[1]["reason"] != "daily_spend_cap_reached" {
		t.Fatalf("expected daily_spend_cap_reached event, got %+v", events)
	}

	// Monthly spend cap hit -> 0 slots + structured event.
	summary = store.CloudSpendSummary{ActiveCloudVMs: 0, Spend24hUSD: 1.0, Spend30dUSD: 180.5}
	avail, err = wrapped(context.Background())
	if err != nil || avail != 0 {
		t.Fatalf("monthly cap avail = (%d, %v), want (0, nil)", avail, err)
	}
	if len(events) != 3 || events[2]["reason"] != "monthly_spend_cap_reached" {
		t.Fatalf("expected monthly_spend_cap_reached event, got %+v", events)
	}
}

func TestHybridControllerFallsBackToOverflowWhenPrimaryHitsCloudSpendOrCapRace(t *testing.T) {
	var mu sync.RWMutex
	primary := &recordingHandler{err: store.ErrCloudSpendCapReached}
	overflow := &recordingHandler{}
	overflowAvail := 1
	var events []map[string]any

	h := &hybridControllerHandler{
		mu:                    &mu,
		primaryProvider:       "azure",
		primary:               primary,
		primaryAvailableSlots: func(context.Context) (int, error) { return 1, nil },
		overflowTiers: []*overflowTier{{
			provider:       "proxmox",
			priority:       1,
			handler:        overflow,
			availableSlots: func(context.Context) (int, error) { return overflowAvail, nil },
		}},
		encodeEvent: func(v any) {
			if m, ok := v.(map[string]any); ok {
				events = append(events, m)
			}
		},
	}

	// Race: primary slot probe reported 1, but atomic Postgres reservation returned ErrCloudSpendCapReached -> falls back to Proxmox overflow cleanly!
	if err := h.Process(context.Background(), github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-race-1"}},
	}); err != nil {
		t.Fatalf("expected clean fallback to overflow, got err = %v", err)
	}
	if len(overflow.assigned) != 1 || overflow.assigned[0] != "job-race-1" {
		t.Fatalf("expected job-race-1 on overflow, got %v", overflow.assigned)
	}
	if len(events) != 1 || events[0]["event"] != "overflow_dispatch" || events[0]["to"] != "proxmox" {
		t.Fatalf("expected overflow_dispatch event, got %+v", events)
	}

	// If overflow is also full when primary hits spend cap -> defers cleanly with ErrCapacityReached.
	overflowAvail = 0
	err := h.Process(context.Background(), github.Message{
		ScaleSetID: 5,
		Assigned:   []github.Job{{JobID: "job-race-2"}},
	})
	if !errors.Is(err, store.ErrCapacityReached) {
		t.Fatalf("expected ErrCapacityReached when overflow full, got %v", err)
	}
}
