// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeBillingAPI struct {
	mu   sync.Mutex
	info ProjectBillingInfo
	err  error
	hits int
}

func (f *fakeBillingAPI) GetProjectBillingInfo(_ context.Context, projectID string) (ProjectBillingInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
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

func TestBudgetCheckPersistsLedgerTimestamps(t *testing.T) {
	dir := t.TempDir()
	ledgerFile := filepath.Join(dir, "gcp-budget-ledger.json")
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": true,
			"billing_account_name": "billingAccounts/000000-000000-000000",
			"budget_name": "ra8-ci-burst-net-zero-killswitch",
			"budget_limit_usd": 100.0,
			"max_spend_usd": 90.0,
			"poll_interval_seconds": 60,
			"local_ledger_file": "`+filepath.ToSlash(ledgerFile)+`"
		}
	}`)
	api := &fakeBillingAPI{info: ProjectBillingInfo{
		BillingAccountName: "billingAccounts/000000-000000-000000",
		BillingEnabled:     true,
	}}
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })

	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("initial CheckBudget: %v", err)
	}
	raw, err := os.ReadFile(ledgerFile)
	if err != nil {
		t.Fatalf("expected ledger file to be created on CheckBudget: %v", err)
	}
	var first budgetLedger
	if err := json.Unmarshal(raw, &first); err != nil {
		t.Fatalf("decode first ledger: %v", err)
	}
	if !first.LastUpdated.Equal(now) || !first.LastPollAt.Equal(now) {
		t.Fatalf("unexpected first timestamps: last_updated=%v last_poll_at=%v want=%v", first.LastUpdated, first.LastPollAt, now)
	}
	if first.BillingEnabled == nil || !*first.BillingEnabled {
		t.Fatalf("expected billing_enabled=true, got %v", first.BillingEnabled)
	}

	now = now.Add(61 * time.Second)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("second CheckBudget: %v", err)
	}
	raw2, err := os.ReadFile(ledgerFile)
	if err != nil {
		t.Fatalf("read updated ledger: %v", err)
	}
	var second budgetLedger
	if err := json.Unmarshal(raw2, &second); err != nil {
		t.Fatalf("decode second ledger: %v", err)
	}
	if !second.LastUpdated.Equal(now) || !second.LastPollAt.Equal(now) {
		t.Fatalf("expected refreshed timestamps %v, got last_updated=%v last_poll_at=%v", now, second.LastUpdated, second.LastPollAt)
	}
}

func TestBudgetCheckFailureDoesNotAdvanceTimestampAndRecovers(t *testing.T) {
	dir := t.TempDir()
	ledgerFile := filepath.Join(dir, "gcp-budget-ledger.json")
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "e2-standard-4",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": true,
			"billing_account_name": "billingAccounts/000000-000000-000000",
			"budget_name": "ra8-ci-burst-net-zero-killswitch",
			"budget_limit_usd": 100.0,
			"max_spend_usd": 90.0,
			"poll_interval_seconds": 60,
			"local_ledger_file": "`+filepath.ToSlash(ledgerFile)+`"
		}
	}`)
	api := &fakeBillingAPI{info: ProjectBillingInfo{
		BillingAccountName: "billingAccounts/000000-000000-000000",
		BillingEnabled:     true,
	}}
	now := time.Date(2026, 12, 19, 22, 46, 26, 0, time.UTC)
	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })

	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("initial CheckBudget: %v", err)
	}
	readLedger := func() budgetLedger {
		t.Helper()
		raw, err := os.ReadFile(ledgerFile)
		if err != nil {
			t.Fatalf("read ledger: %v", err)
		}
		var l budgetLedger
		if err := json.Unmarshal(raw, &l); err != nil {
			t.Fatalf("unmarshal ledger: %v", err)
		}
		return l
	}
	initial := readLedger()
	if !initial.LastUpdated.Equal(now) {
		t.Fatalf("initial LastUpdated = %v, want %v", initial.LastUpdated, now)
	}

	// Simulate transient billing API failure on next poll; timestamp must stay at initial.
	api.err = errors.New("temporary billing error")
	now = now.Add(2 * time.Minute)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("CheckBudget with cached billing state should not fail hard: %v", err)
	}
	afterFail := readLedger()
	if !afterFail.LastUpdated.Equal(initial.LastUpdated) {
		t.Fatalf("LastUpdated advanced on failed poll: got %v, want %v", afterFail.LastUpdated, initial.LastUpdated)
	}

	// Recovery on next poll must advance both last_updated and last_poll_at.
	api.err = nil
	now = now.Add(2 * time.Minute)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatalf("recovered CheckBudget: %v", err)
	}
	recovered := readLedger()
	if !recovered.LastUpdated.Equal(now) || !recovered.LastPollAt.Equal(now) {
		t.Fatalf("expected recovered timestamps %v, got last_updated=%v last_poll_at=%v", now, recovered.LastUpdated, recovered.LastPollAt)
	}
}

func TestBudgetTrackerNilReceiverNoPanic(t *testing.T) {
	var nilTracker *budgetTracker
	snap, err := nilTracker.CheckBillingAndBudget(context.Background(), false)
	if err != nil {
		t.Fatalf("CheckBillingAndBudget(nil) unexpected error: %v", err)
	}
	if snap.Provider != providerName {
		t.Fatalf("Provider = %q, want %q", snap.Provider, providerName)
	}
	if snap.CheckedAt.IsZero() {
		t.Fatal("expected non-zero CheckedAt for nil tracker")
	}
	snap2, err := nilTracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget(nil) unexpected error: %v", err)
	}
	if snap2.CheckedAt.IsZero() {
		t.Fatal("expected non-zero CheckedAt from CheckBudget(nil)")
	}
}

func TestBudgetLedgerFailClosedOnCorruptOversizedAndUnreadable(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	newCfg := func(ledgerPath string) ProviderConfig {
		return mustResolveGCPConfig(t, `{
			"project_id": "ra8-ci-burst-example",
			"machine_type": "c3d-standard-8",
			"source_image": "img-1",
			"user_name": "ra8ci",
			"guest_os": "linux",
			"allowed_slots": ["gcp-1"],
			"budget": {
				"require_billing_enabled": false,
				"budget_limit_usd": 100.0,
				"max_spend_usd": 80.0,
				"local_ledger_file": "`+filepath.ToSlash(ledgerPath)+`"
			}
		}`)
	}

	// Corrupt JSON must fail closed with ErrProtocol (not silently zero spend).
	corruptPath := filepath.Join(t.TempDir(), "corrupt-ledger.json")
	if err := os.WriteFile(corruptPath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptTracker := newBudgetTracker(newCfg(corruptPath), nil, func() time.Time { return now })
	if _, err := corruptTracker.CheckBudget(context.Background()); !errors.Is(err, ErrProtocol) {
		t.Fatalf("expected ErrProtocol on corrupt ledger, got %v", err)
	}

	// Oversized ledger must fail closed with ErrInvalid.
	bigPath := filepath.Join(t.TempDir(), "big-ledger.json")
	bigData := make([]byte, maxBudgetLedgerBytes+1)
	for i := range bigData {
		bigData[i] = ' '
	}
	if err := os.WriteFile(bigPath, bigData, 0o600); err != nil {
		t.Fatal(err)
	}
	bigTracker := newBudgetTracker(newCfg(bigPath), nil, func() time.Time { return now })
	if _, err := bigTracker.CheckBudget(context.Background()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid on oversized ledger, got %v", err)
	}

	// Unreadable ledger (directory with mode 0600 passes privatefile? No, use chmod 0000 file only when non-root or check ErrUnavailable/ErrDenied).
	unreadablePath := filepath.Join(t.TempDir(), "dir-as-ledger")
	if err := os.Mkdir(unreadablePath, 0o600); err != nil {
		t.Fatal(err)
	}
	dirTracker := newBudgetTracker(newCfg(unreadablePath), nil, func() time.Time { return now })
	if _, err := dirTracker.CheckBudget(context.Background()); err == nil {
		t.Fatal("expected error when ledger path is a directory")
	}
}

func TestBudgetSaveLedgerAtomicTempNoLeakedTmp(t *testing.T) {
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "gcp-budget-ledger.json")
	cfg := mustResolveGCPConfig(t, `{
		"project_id": "ra8-ci-burst-example",
		"machine_type": "c3d-standard-8",
		"source_image": "img-1",
		"user_name": "ra8ci",
		"guest_os": "linux",
		"allowed_slots": ["gcp-1"],
		"budget": {
			"require_billing_enabled": false,
			"budget_limit_usd": 100.0,
			"max_spend_usd": 80.0,
			"local_ledger_file": "`+filepath.ToSlash(ledgerPath)+`"
		}
	}`)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tracker := newBudgetTracker(cfg, nil, func() time.Time { return now })
	if err := tracker.RecordVMStart("vm-1", "res-1", "us-central1-a", "c3d-standard-8", now); err != nil {
		t.Fatalf("RecordVMStart: %v", err)
	}
	info, err := os.Stat(ledgerPath)
	if err != nil {
		t.Fatalf("Stat(%s): %v", ledgerPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode = %o, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leaked temp file: %s", e.Name())
		}
	}
}

func TestBudgetLedgerSharedAcrossTrackersNoClobber(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "gcp-budget-ledger.json")
	baseNow := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	cfg := ProviderConfig{
		ProjectID: "ra8-ci-burst-example",
		GuestOS:   "linux",
		Budget: &BudgetConfig{
			LocalLedgerFile: ledgerPath,
			MaxSpendUSD:     100,
			BudgetLimitUSD:  100,
		},
	}
	t1 := newBudgetTracker(cfg, nil, func() time.Time { return baseNow })
	t2 := newBudgetTracker(cfg, nil, func() time.Time { return baseNow })

	if err := t1.RecordVMStart("vm-alpha", "res-1", "us-central1-a", "c3d-standard-4", baseNow); err != nil {
		t.Fatalf("t1 RecordVMStart: %v", err)
	}
	if err := t2.RecordVMStart("vm-beta", "res-2", "us-central1-b", "c3d-standard-4", baseNow); err != nil {
		t.Fatalf("t2 RecordVMStart: %v", err)
	}
	// Reload via t1 (which already loaded once) and verify vm-beta is preserved!
	if err := t1.RecordVMEnd("vm-alpha", "c3d-standard-4", baseNow, baseNow.Add(time.Hour)); err != nil {
		t.Fatalf("t1 RecordVMEnd: %v", err)
	}
	if err := t2.RecordVMEnd("vm-beta", "c3d-standard-4", baseNow, baseNow.Add(time.Hour)); err != nil {
		t.Fatalf("t2 RecordVMEnd: %v", err)
	}
	snap, err := t1.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget: %v", err)
	}
	// Each c3d-standard-4 runs for 1h at $0.050/h -> combined $0.100.
	if math.Abs(snap.LocalTrackedUSD-0.10) > 1e-6 {
		t.Fatalf("LocalTrackedUSD = %v, want 0.10 (no clobber between trackers)", snap.LocalTrackedUSD)
	}
}
