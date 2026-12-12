// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeBillingAPI struct {
	info ProjectBillingInfo
	err  error
	hits int
}

func (f *fakeBillingAPI) GetProjectBillingInfo(_ context.Context, projectID string) (ProjectBillingInfo, error) {
	f.hits++
	if f.err != nil {
		return ProjectBillingInfo{}, f.err
	}
	out := f.info
	if out.ProjectID == "" {
		out.ProjectID = projectID
	}
	return out, nil
}

func mustResolveGCPConfig(t *testing.T, raw string) ProviderConfig {
	t.Helper()
	topo, err := (Driver{}).ResolveConfig(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("ResolveConfig failed: %v", err)
	}
	return *topo.ProviderParsed.(*ProviderConfig)
}

func TestBudgetBillingEnabledAndKillSwitchRefusal(t *testing.T) {
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"billing_account_name": "billingAccounts/000000-000000-000000",
			"budget_limit_usd": 100.0,
			"max_spend_usd": 80.0
		}
	}`)
	api := &fakeBillingAPI{info: ProjectBillingInfo{
		BillingAccountName: "billingAccounts/000000-000000-000000",
		BillingEnabled:     true,
	}}
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })

	snap, err := tracker.CheckBillingAndBudget(context.Background(), true)
	if err != nil {
		t.Fatalf("CheckBillingAndBudget unexpected error: %v", err)
	}
	if snap.LimitReached {
		t.Fatalf("expected LimitReached=false, got %+v", snap)
	}

	// Simulate kill-switch unlinking billing from project.
	api.info.BillingEnabled = false
	snap, err = tracker.CheckBillingAndBudget(context.Background(), true)
	if err != nil {
		t.Fatalf("CheckBillingAndBudget unexpected error: %v", err)
	}
	if !snap.LimitReached || !strings.Contains(snap.LimitReason, "billingEnabled=false") {
		t.Fatalf("expected kill-switch LimitReached=true, got %+v", snap)
	}

	// Simulate billing account mismatch.
	api.info.BillingEnabled = true
	api.info.BillingAccountName = "billingAccounts/999999-999999-999999"
	snap, err = tracker.CheckBillingAndBudget(context.Background(), true)
	if err != nil {
		t.Fatalf("CheckBillingAndBudget unexpected error: %v", err)
	}
	if !snap.LimitReached || !strings.Contains(snap.LimitReason, "differs from expected") {
		t.Fatalf("expected billing account mismatch LimitReached=true, got %+v", snap)
	}

	// Nil billing API with require_billing_enabled=true must fail closed.
	nilTracker := newBudgetTracker(cfg, nil, func() time.Time { return now })
	snap, err = nilTracker.CheckBillingAndBudget(context.Background(), false)
	if err != nil {
		t.Fatalf("CheckBillingAndBudget unexpected error: %v", err)
	}
	if !snap.LimitReached {
		t.Fatalf("expected LimitReached=true when billing API is nil")
	}
}

func TestBudgetLocalLedgerSpendCapsAndPersistence(t *testing.T) {
	dir := t.TempDir()
	ledgerFile := filepath.Join(dir, "gcp-budget-ledger.json")
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": false,
			"budget_limit_usd": 10.0,
			"max_spend_usd": 5.0,
			"max_budget_percent": 60.0,
			"daily_spend_limit_usd": 2.0,
			"local_ledger_file": "`+filepath.ToSlash(ledgerFile)+`",
			"machine_hourly_rates_usd": {"c3d-standard-8": 1.0}
		}
	}`)
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	tracker := newBudgetTracker(cfg, nil, func() time.Time { return now })

	if err := tracker.RecordVMStart("ra8-gcp-1", "res-1", "us-central1-a", "c3d-standard-8", now); err != nil {
		t.Fatalf("RecordVMStart: %v", err)
	}
	// Advance 90 minutes -> $1.50 inflight.
	now = now.Add(90 * time.Minute)
	snap, err := tracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget: %v", err)
	}
	if snap.LimitReached || snap.DailySpendUSD != 1.5 || snap.LocalTrackedUSD != 1.5 {
		t.Fatalf("unexpected 90m snapshot: %+v", snap)
	}

	// Advance another 45 minutes -> $2.25 daily spend >= $2.00 daily limit.
	now = now.Add(45 * time.Minute)
	snap, err = tracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget: %v", err)
	}
	if !snap.LimitReached || !strings.Contains(snap.LimitReason, "daily_spend_limit_usd") {
		t.Fatalf("expected daily limit reached, got %+v", snap)
	}

	if err := tracker.RecordVMEnd("ra8-gcp-1", "c3d-standard-8", time.Time{}, now); err != nil {
		t.Fatalf("RecordVMEnd: %v", err)
	}
	info, err := os.Stat(ledgerFile)
	if err != nil {
		t.Fatalf("stat ledger file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode = %o, want 0600", info.Mode().Perm())
	}

	// Reload from disk next day -> daily spend resets, period spend retained.
	now = now.Add(24 * time.Hour)
	reloaded := newBudgetTracker(cfg, nil, func() time.Time { return now })
	snap2, err := reloaded.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("reloaded CheckBudget: %v", err)
	}
	if snap2.LocalTrackedUSD != 2.25 || snap2.DailySpendUSD != 0 {
		t.Fatalf("unexpected next-day snapshot: %+v", snap2)
	}
}
