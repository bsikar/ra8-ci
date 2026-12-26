// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package azure

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/bsikar/ra8-ci/engine/labsupply"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

type budgetFakeTokenCred struct {
	token string
	err   error
}

func (f budgetFakeTokenCred) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if f.err != nil {
		return azcore.AccessToken{}, f.err
	}
	return azcore.AccessToken{Token: f.token, ExpiresOn: time.Now().Add(time.Hour)}, nil
}

type fakeBudgetAPI struct {
	info  AzureBudgetInfo
	err   error
	calls atomic.Int32
}

func (f *fakeBudgetAPI) GetBudget(_ context.Context, _, _ string) (AzureBudgetInfo, error) {
	f.calls.Add(1)
	if f.err != nil {
		return AzureBudgetInfo{}, f.err
	}
	return f.info, nil
}

func TestBudgetConfigValidation(t *testing.T) {
	decodeWithBudget := func(b *BudgetConfig) error {
		var cfg ProviderConfig
		if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
			t.Fatal(err)
		}
		cfg.Budget = b
		raw, _ := json.Marshal(cfg)
		_, err := resolveProviderTopology(raw)
		return err
	}

	if err := decodeWithBudget(&BudgetConfig{
		BudgetName:         "ra8ci-free-trial-200",
		BudgetLimitUSD:     200,
		MaxSpendUSD:        180,
		MaxBudgetPercent:   90,
		DailySpendLimitUSD: 25,
		LocalLedgerFile:    filepath.Join(t.TempDir(), "ledger.json"),
	}); err != nil {
		t.Fatalf("valid budget config failed: %v", err)
	}

	cases := []struct {
		name string
		cfg  *BudgetConfig
	}{
		{name: "bad budget name", cfg: &BudgetConfig{BudgetName: "bad/name"}},
		{name: "negative max spend", cfg: &BudgetConfig{MaxSpendUSD: -1}},
		{name: "percent over 100", cfg: &BudgetConfig{BudgetLimitUSD: 100, MaxBudgetPercent: 101}},
		{name: "percent without limit or name", cfg: &BudgetConfig{MaxBudgetPercent: 80}},
		{name: "relative ledger path", cfg: &BudgetConfig{LocalLedgerFile: "relative.json"}},
		{name: "poll interval out of bounds", cfg: &BudgetConfig{PollIntervalSeconds: 90000}},
		{name: "empty sku key", cfg: &BudgetConfig{SKUHourlyRatesUSD: map[string]float64{"": 0.2}}},
		{name: "negative sku rate", cfg: &BudgetConfig{SKUHourlyRatesUSD: map[string]float64{"Standard_D4alds_v7": -0.1}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := decodeWithBudget(tc.cfg); !errors.Is(err, ErrInvalid) {
				t.Fatalf("got err=%v, want ErrInvalid", err)
			}
		})
	}
}

func TestARMBudgetClientHTTP(t *testing.T) {
	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !strings.Contains(r.URL.Path, "/providers/Microsoft.Consumption/budgets/ra8ci-free-trial-200") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	client := &armBudgetClient{
		cred:       budgetFakeTokenCred{token: "test-tok"},
		httpClient: srv.Client(),
		baseURL:    srv.URL,
	}

	status = http.StatusOK
	body = `{
		"name": "ra8ci-free-trial-200",
		"properties": {
			"amount": 200.0,
			"currentSpend": {"amount": 42.5, "unit": "USD"},
			"timePeriod": {"startDate": "2026-12-01T00:00:00Z", "endDate": "2027-01-31T00:00:00Z"}
		}
	}`
	info, err := client.GetBudget(context.Background(), testSubID, "ra8ci-free-trial-200")
	if err != nil {
		t.Fatalf("GetBudget() error = %v", err)
	}
	if info.LimitUSD != 200 || info.CurrentSpend != 42.5 || info.Unit != "USD" || info.PeriodStart.Year() != 2026 {
		t.Fatalf("unexpected AzureBudgetInfo: %+v", info)
	}

	status = http.StatusForbidden
	body = "denied"
	if _, err := client.GetBudget(context.Background(), testSubID, "ra8ci-free-trial-200"); !errors.Is(err, ErrDenied) {
		t.Fatalf("403 error = %v, want ErrDenied", err)
	}

	status = http.StatusNotFound
	if _, err := client.GetBudget(context.Background(), testSubID, "ra8ci-free-trial-200"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("404 error = %v, want ErrNotFound", err)
	}

	status = http.StatusServiceUnavailable
	if _, err := client.GetBudget(context.Background(), testSubID, "ra8ci-free-trial-200"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("503 error = %v, want ErrUnavailable", err)
	}

	errClient := &armBudgetClient{cred: budgetFakeTokenCred{err: errors.New("boom")}, baseURL: srv.URL}
	if _, err := errClient.GetBudget(context.Background(), testSubID, "ra8ci-free-trial-200"); !errors.Is(err, ErrDenied) {
		t.Fatalf("token error = %v, want ErrDenied", err)
	}
}

func TestBudgetTrackerCachingLedgerAndCaps(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "budget-ledger.json")

	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Budget = &BudgetConfig{
		BudgetName:          "ra8ci-free-trial-200",
		BudgetLimitUSD:      200.0,
		MaxSpendUSD:         180.0,
		MaxBudgetPercent:    90.0,
		DailySpendLimitUSD:  1.0,
		PollIntervalSeconds: 300,
		LocalLedgerFile:     ledgerPath,
	}
	if err := validateAndNormalizeConfig(&cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 9, 23, 0, 0, 0, time.UTC)
	api := &fakeBudgetAPI{
		info: AzureBudgetInfo{
			Name:         "ra8ci-free-trial-200",
			LimitUSD:     200.0,
			CurrentSpend: 10.0,
			Unit:         "USD",
			PeriodStart:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			PeriodEnd:    time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		},
	}

	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })

	// Start a Standard_D4alds_v7 Linux VM ($0.190/hr) at 23:00 UTC.
	if err := tracker.RecordVMStart("ra8-az-1", testResID1, "centralus", "Standard_D4alds_v7", now); err != nil {
		t.Fatalf("RecordVMStart() error = %v", err)
	}
	info, err := os.Stat(ledgerPath)
	if err != nil {
		t.Fatalf("Stat(%s) error = %v", ledgerPath, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("ledger mode = %o, want 0600", info.Mode().Perm())
	}

	// Advance 30 minutes: inflight = 0.095, azureReported = 10.0 => effective = 10.0.
	now = now.Add(30 * time.Minute)
	snap, err := tracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget() error = %v", err)
	}
	if api.calls.Load() != 1 {
		t.Fatalf("api calls = %d, want 1", api.calls.Load())
	}
	if snap.EffectiveSpendUSD != 10.0 || snap.DollarsRemaining != 190.0 || snap.PercentUsed != 5.0 || snap.PercentRemaining != 95.0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if snap.DailySpendUSD != 0.095 || snap.LimitReached {
		t.Fatalf("unexpected daily/limit snapshot: %+v", snap)
	}

	// Second check within poll_interval_seconds uses cached Azure response.
	now = now.Add(60 * time.Second)
	if _, err := tracker.CheckBudget(context.Background()); err != nil {
		t.Fatal(err)
	}
	if api.calls.Load() != 1 {
		t.Fatalf("expected cached Azure budget poll, got %d calls", api.calls.Load())
	}

	// Cross UTC midnight (00:30 next day): 1.5h total, 1.0h on Dec 9, 0.5h on Dec 10.
	now = time.Date(2026, 12, 10, 0, 30, 0, 0, time.UTC)
	snap, err = tracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if api.calls.Load() != 2 {
		t.Fatalf("expected second Azure budget poll after interval, got %d", api.calls.Load())
	}
	if snap.DailySpendUSD != 0.095 {
		t.Fatalf("post-midnight daily spend = %v, want 0.095 (30m on Dec 10)", snap.DailySpendUSD)
	}

	// Finalize VM on a fresh tracker loaded from the persisted 0600 ledger file.
	tracker2 := newBudgetTracker(cfg, api, func() time.Time { return now })
	if err := tracker2.RecordVMEnd("ra8-az-1", "Standard_D4alds_v7", time.Time{}, now); err != nil {
		t.Fatalf("RecordVMEnd() error = %v", err)
	}
	snap2, err := tracker2.CheckBudget(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap2.LocalTrackedUSD != 0.285 || snap2.DailySpendUSD != 0.095 {
		t.Fatalf("reloaded ledger spend = (%v, daily=%v), want (0.285, 0.095)", snap2.LocalTrackedUSD, snap2.DailySpendUSD)
	}

	// Simulate Azure API failure: falls back to cached/budget_limit_usd without error.
	api.err = errors.New("azure transient error")
	now = now.Add(10 * time.Minute)
	if _, err := tracker2.CheckBudget(context.Background()); err != nil {
		t.Fatalf("CheckBudget with API error and fallback limit failed: %v", err)
	}

	// Test daily limit trigger and UTC midnight reset recovery.
	cfg.Budget.DailySpendLimitUSD = 0.095
	tracker3 := newBudgetTracker(cfg, nil, func() time.Time { return now })
	snap3, err := tracker3.CheckBudget(context.Background())
	if err != nil || !snap3.LimitReached || !strings.Contains(snap3.LimitReason, "daily_spend_limit_usd") {
		t.Fatalf("expected daily limit reached, got %+v (err=%v)", snap3, err)
	}
	// Next UTC day recovers.
	now = time.Date(2026, 12, 11, 0, 1, 0, 0, time.UTC)
	snap4, err := tracker3.CheckBudget(context.Background())
	if err != nil || snap4.LimitReached {
		t.Fatalf("expected UTC midnight reset recovery, got %+v (err=%v)", snap4, err)
	}

	// Test max_budget_percent trigger (90% of $200 = $180).
	api.err = nil
	api.info.CurrentSpend = 180.0
	tracker4 := newBudgetTracker(cfg, api, func() time.Time { return now })
	snap5, err := tracker4.CheckBudget(context.Background())
	if err != nil || !snap5.LimitReached {
		t.Fatalf("expected max_spend_usd / max_budget_percent limit reached, got %+v (err=%v)", snap5, err)
	}
}

func TestClientCloneBudgetEnforcementAndLifecycleLedger(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "azure-ledger.json")

	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("windows"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Budget = &BudgetConfig{
		BudgetName:         "ra8ci-free-trial-200",
		BudgetLimitUSD:     200.0,
		MaxSpendUSD:        0.50,
		MaxBudgetPercent:   90.0,
		DailySpendLimitUSD: 0.40,
		LocalLedgerFile:    ledgerPath,
	}
	rawCfg, _ := json.Marshal(cfg)
	topo, err := Driver{}.ResolveConfig(rawCfg)
	if err != nil {
		t.Fatal(err)
	}

	backend := newFakeAzureBackend()
	api := &fakeBudgetAPI{
		info: AzureBudgetInfo{
			Name:         "ra8ci-free-trial-200",
			LimitUSD:     200.0,
			CurrentSpend: 0.0,
		},
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	drv := Driver{
		NewClients: func(_ ProviderConfig, _ azcore.TokenCredential) (ComputeAPI, NetworkAPI, error) {
			return backend, backend, nil
		},
		NewBudgetAPI: func(_ ProviderConfig, _ azcore.TokenCredential) BudgetAPI {
			return api
		},
	}
	rt, closeFn, err := drv.Gather(context.Background(), labsupply.GatherInput{}, topo)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFn()

	ctrl, err := drv.NewController(context.Background(), rt, topo)
	if err != nil {
		t.Fatal(err)
	}
	client := ctrl.(*Client)
	client.now = func() time.Time { return now }

	if err := rt.SetReservationSSHPublicKey(testResID1, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	tpl, err := client.GetTemplate(context.Background(), topo.TemplateID)
	if err != nil {
		t.Fatal(err)
	}

	// Clone succeeds under budget and records VM start.
	id1 := scaleset.Identity{
		InstanceID:          "az-1",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                topo.Profiles["az-1"].Name,
		ReservationID:       testResID1,
		CreationOperationID: testOpID1,
		RunID:               "run-1",
	}
	res, err := client.Clone(context.Background(), scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id1,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	})
	if err != nil {
		t.Fatalf("Clone() error = %v", err)
	}

	// Advance clock by 1 hour: Standard_D4ads_v7 Windows = $0.412/hr > daily limit $0.40.
	now = now.Add(time.Hour)
	snap, err := rt.CheckBudget(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !snap.LimitReached || snap.DailySpendUSD != 0.412 {
		t.Fatalf("expected daily limit reached at $0.412, got %+v", snap)
	}

	// Destroy finalizes spend into ledger.
	if _, err := client.Destroy(context.Background(), scaleset.Action{ID: testOpID2}, id1, scaleset.DestroyProof{
		IdleProof: scaleset.IdleProof{
			InstanceID:    "az-1",
			ReservationID: testResID1,
			EvidenceID:    testEvidenceID,
			ObservedAt:    now,
			Drained:       true,
			NoActiveJob:   true,
		},
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: res.VM.ConfigDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}); err != nil {
		t.Fatalf("Destroy() error = %v", err)
	}

	// Subsequent Clone is blocked BEFORE touching Azure APIs.
	resID2 := "01945000-0000-7000-8000-000000000099"
	if err := rt.SetReservationSSHPublicKey(resID2, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	id2 := scaleset.Identity{
		InstanceID:          "az-2",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                topo.Profiles["az-2"].Name,
		ReservationID:       resID2,
		CreationOperationID: testOpID3,
		RunID:               "run-2",
	}
	_, cloneErr := client.Clone(context.Background(), scaleset.Action{ID: testOpID3}, scaleset.CloneSpec{
		Target:         id2,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	})
	if !errors.Is(cloneErr, labsupply.ErrBudgetExhausted) || !errors.Is(cloneErr, scaleset.ErrUnavailable) {
		t.Fatalf("blocked Clone err = %v, want ErrBudgetExhausted + ErrUnavailable", cloneErr)
	}
	if len(backend.vms) != 0 {
		t.Fatalf("expected 0 VMs created after budget exhaustion, got %d", len(backend.vms))
	}
}

func TestReapOrphansRecordsBudgetSpend(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "reap-ledger.json")

	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Budget = &BudgetConfig{
		BudgetLimitUSD:    200.0,
		LocalLedgerFile:   ledgerPath,
		SKUHourlyRatesUSD: map[string]float64{"Standard_D4alds_v7": 0.20},
	}
	rawCfg, _ := json.Marshal(cfg)
	topo, err := resolveProviderTopology(rawCfg)
	if err != nil {
		t.Fatal(err)
	}
	backend := newFakeAzureBackend()
	client, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, backend, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	if err := client.sshKeys.Set(testResID1, testSSHPubKey); err != nil {
		t.Fatal(err)
	}
	tpl, err := client.GetTemplate(context.Background(), topo.TemplateID)
	if err != nil {
		t.Fatal(err)
	}
	id1 := scaleset.Identity{
		InstanceID:          "az-1",
		Location:            topo.Location,
		Scope:               topo.Scope,
		Storage:             topo.Storage,
		Name:                topo.Profiles["az-1"].Name,
		ReservationID:       testResID1,
		CreationOperationID: testOpID1,
		RunID:               "run-1",
	}
	if _, err := client.Clone(context.Background(), scaleset.Action{ID: testOpID1}, scaleset.CloneSpec{
		Target:         id1,
		TemplateID:     topo.TemplateID,
		TemplateName:   topo.TemplateName,
		TemplateDigest: tpl.ConfigDigest,
	}); err != nil {
		t.Fatal(err)
	}

	now = now.Add(30 * time.Minute)
	rep, err := client.ReapOrphans(context.Background(), 15*time.Minute)
	if err != nil || rep.VMsDeleted != 1 {
		t.Fatalf("ReapOrphans() = (%+v, %v), want VMsDeleted=1", rep, err)
	}
	snap, err := client.CheckBudget(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.LocalTrackedUSD != 0.1 || snap.DailySpendUSD != 0.1 {
		t.Fatalf("after ReapOrphans, spend = (%v, daily=%v), want (0.1, 0.1)", snap.LocalTrackedUSD, snap.DailySpendUSD)
	}
}

func TestClientGetFinalizesStaleBudgetLedgerEntryWhenVMAbsent(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "budget-ledger.json")
	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Budget = &BudgetConfig{
		BudgetLimitUSD:    200.0,
		LocalLedgerFile:   ledgerPath,
		SKUHourlyRatesUSD: map[string]float64{"Standard_D4alds_v7": 0.20},
	}
	rawCfg, _ := json.Marshal(cfg)
	topo, err := resolveProviderTopology(rawCfg)
	if err != nil {
		t.Fatal(err)
	}
	backend := newFakeAzureBackend()
	client, err := New(*topo.ProviderParsed.(*ProviderConfig), topo, backend, backend, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return now }

	vmName := topo.Profiles["az-1"].Name
	if err := client.budget.RecordVMStart(vmName, testResID1, "centralus", "Standard_D4alds_v7", now); err != nil {
		t.Fatalf("RecordVMStart() error = %v", err)
	}

	// Mismatched reservation ID must not evict an active VM tracked for another reservation.
	now = now.Add(30 * time.Minute)
	if _, err := client.Get(context.Background(), scaleset.Identity{
		InstanceID:    "az-1",
		Location:      topo.Location,
		Scope:         topo.Scope,
		Storage:       topo.Storage,
		Name:          vmName,
		ReservationID: "0195a3f1-7b4d-7000-8000-000000000099",
	}); !errors.Is(err, scaleset.ErrNotFound) {
		t.Fatalf("Get(mismatched res) err = %v, want ErrNotFound", err)
	}
	if err := client.budget.loadLedgerLocked(now); err != nil {
		t.Fatal(err)
	}
	if _, stillTracked := client.budget.ledger.ActiveVMs[vmName]; !stillTracked {
		t.Fatal("mismatched reservation ID evicted active VM from budget ledger")
	}

	// Matching reservation ID finalizes and removes the absent VM from active_vms.
	if _, err := client.Get(context.Background(), scaleset.Identity{
		InstanceID:    "az-1",
		Location:      topo.Location,
		Scope:         topo.Scope,
		Storage:       topo.Storage,
		Name:          vmName,
		ReservationID: testResID1,
	}); !errors.Is(err, scaleset.ErrNotFound) {
		t.Fatalf("Get(matching res) err = %v, want ErrNotFound", err)
	}
	if err := client.budget.loadLedgerLocked(now); err != nil {
		t.Fatal(err)
	}
	if _, stillTracked := client.budget.ledger.ActiveVMs[vmName]; stillTracked {
		t.Fatal("absent VM remained in active_vms after matching Get ErrNotFound")
	}
	snap, err := client.CheckBudget(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.LocalTrackedUSD != 0.1 || snap.DailySpendUSD != 0.1 {
		t.Fatalf("after Get finalize, spend = (%v, daily=%v), want (0.1, 0.1)", snap.LocalTrackedUSD, snap.DailySpendUSD)
	}
}

func TestEvaluateBudgetCapsWithoutDailyLimit(t *testing.T) {
	cfg := BudgetConfig{
		BudgetLimitUSD:   200.0,
		MaxSpendUSD:      180.0,
		MaxBudgetPercent: 90.0,
	}
	if reached, reason := evaluateBudgetCaps(cfg, 200.0, 45.0, 45.0, 22.5); reached {
		t.Fatalf("expected no cap when daily_spend_limit_usd is 0, got reached=true reason=%q", reason)
	}
	if reached, reason := evaluateBudgetCaps(cfg, 200.0, 180.0, 45.0, 90.0); !reached || !strings.Contains(reason, "max_spend_usd") {
		t.Fatalf("expected max_spend_usd cap at $180, got reached=%v reason=%q", reached, reason)
	}
	cfgPctOnly := BudgetConfig{
		BudgetLimitUSD:   200.0,
		MaxBudgetPercent: 90.0,
	}
	if reached, reason := evaluateBudgetCaps(cfgPctOnly, 200.0, 180.0, 45.0, 90.0); !reached || !strings.Contains(reason, "max_budget_percent") {
		t.Fatalf("expected max_budget_percent cap at 90%%, got reached=%v reason=%q", reached, reason)
	}
	cfgTotalOnly := BudgetConfig{
		BudgetLimitUSD: 200.0,
	}
	if reached, reason := evaluateBudgetCaps(cfgTotalOnly, 200.0, 200.0, 50.0, 100.0); !reached || !strings.Contains(reason, "budget limit") {
		t.Fatalf("expected budget limit cap at $200, got reached=%v reason=%q", reached, reason)
	}
}

func TestCheckBudgetPersistsRefreshTimestampsAndReportedSpend(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(dir, "azure-budget-ledger.json")

	var cfg ProviderConfig
	if err := json.Unmarshal(baseTestConfigJSON("linux"), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Budget = &BudgetConfig{
		BudgetName:          "ra8ci-free-trial-200",
		BudgetLimitUSD:      200.0,
		MaxSpendUSD:         180.0,
		PollIntervalSeconds: 300,
		LocalLedgerFile:     ledgerPath,
	}
	if err := validateAndNormalizeConfig(&cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	api := &fakeBudgetAPI{
		info: AzureBudgetInfo{
			Name:         "ra8ci-free-trial-200",
			LimitUSD:     200.0,
			CurrentSpend: 112.27,
			Unit:         "USD",
			PeriodStart:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			PeriodEnd:    time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		},
	}

	tracker := newBudgetTracker(cfg, api, func() time.Time { return now })
	snap, err := tracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget() error = %v", err)
	}
	if snap.AzureReportedUSD != 112.27 {
		t.Fatalf("AzureReportedUSD = %v, want 112.27", snap.AzureReportedUSD)
	}

	raw, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", ledgerPath, err)
	}
	var persisted budgetLedger
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatalf("unmarshal persisted ledger: %v", err)
	}
	if !persisted.LastUpdated.Equal(now) {
		t.Fatalf("persisted.LastUpdated = %v, want %v", persisted.LastUpdated, now)
	}
	if !persisted.LastPollAt.Equal(now) {
		t.Fatalf("persisted.LastPollAt = %v, want %v", persisted.LastPollAt, now)
	}
	if persisted.AzureReportedUSD != 112.27 {
		t.Fatalf("persisted.AzureReportedUSD = %v, want 112.27", persisted.AzureReportedUSD)
	}

	// Reloading after restart when Azure API fails preserves the last persisted
	// timestamp and reported spend without falsely bumping last_updated.
	later := now.Add(20 * time.Minute)
	failingAPI := &fakeBudgetAPI{err: errors.New("arm timeout")}
	tracker2 := newBudgetTracker(cfg, failingAPI, func() time.Time { return later })
	snap2, err := tracker2.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget() with API error failed: %v", err)
	}
	if snap2.AzureReportedUSD != 112.27 {
		t.Fatalf("reloaded AzureReportedUSD = %v, want 112.27", snap2.AzureReportedUSD)
	}

	rawAfterFail, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	var persistedAfterFail budgetLedger
	if err := json.Unmarshal(rawAfterFail, &persistedAfterFail); err != nil {
		t.Fatal(err)
	}
	if !persistedAfterFail.LastUpdated.Equal(now) {
		t.Fatalf("LastUpdated advanced on failed poll: got %v, want %v", persistedAfterFail.LastUpdated, now)
	}
}

func TestBudgetTrackerNilReceiverNoPanic(t *testing.T) {
	var nilTracker *budgetTracker
	snap, err := nilTracker.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget(nil) unexpected error: %v", err)
	}
	if snap.Provider != providerName {
		t.Fatalf("Provider = %q, want %q", snap.Provider, providerName)
	}
	if snap.CheckedAt.IsZero() {
		t.Fatal("expected non-zero CheckedAt for nil tracker")
	}
}

func TestAzureBudgetLedgerSharedAcrossTrackersNoClobber(t *testing.T) {
	ledgerPath := filepath.Join(t.TempDir(), "azure-budget-ledger.json")
	baseNow := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	cfg := ProviderConfig{
		Budget: &BudgetConfig{
			LocalLedgerFile: ledgerPath,
			MaxSpendUSD:     100,
			BudgetLimitUSD:  100,
			SKUHourlyRatesUSD: map[string]float64{
				"Standard_D4alds_v7": 0.10,
			},
		},
	}
	t1 := newBudgetTracker(cfg, nil, func() time.Time { return baseNow })
	t2 := newBudgetTracker(cfg, nil, func() time.Time { return baseNow })

	if err := t1.RecordVMStart("vm-alpha", "res-1", "eastus", "Standard_D4alds_v7", baseNow); err != nil {
		t.Fatalf("t1 RecordVMStart: %v", err)
	}
	if err := t2.RecordVMStart("vm-beta", "res-2", "westus", "Standard_D4alds_v7", baseNow); err != nil {
		t.Fatalf("t2 RecordVMStart: %v", err)
	}
	if err := t1.RecordVMEnd("vm-alpha", "Standard_D4alds_v7", baseNow, baseNow.Add(time.Hour)); err != nil {
		t.Fatalf("t1 RecordVMEnd: %v", err)
	}
	if err := t2.RecordVMEnd("vm-beta", "Standard_D4alds_v7", baseNow, baseNow.Add(time.Hour)); err != nil {
		t.Fatalf("t2 RecordVMEnd: %v", err)
	}
	snap, err := t1.CheckBudget(context.Background())
	if err != nil {
		t.Fatalf("CheckBudget: %v", err)
	}
	if math.Abs(snap.LocalTrackedUSD-0.20) > 1e-6 {
		t.Fatalf("LocalTrackedUSD = %v, want 0.20 (no clobber between trackers)", snap.LocalTrackedUSD)
	}
}
