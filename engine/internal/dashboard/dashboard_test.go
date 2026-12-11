// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type fakeStoreReader struct {
	active []store.DashboardVM
	recent []store.DashboardVM
	stats  []store.DashboardProviderStat
	err    error
}

func (f *fakeStoreReader) ListDashboardActiveVMs(context.Context) ([]store.DashboardVM, error) {
	return f.active, f.err
}

func (f *fakeStoreReader) ListDashboardRecentCompletedVMs(context.Context, int) ([]store.DashboardVM, error) {
	return f.recent, f.err
}

func (f *fakeStoreReader) ListDashboardProviderStats(context.Context) ([]store.DashboardProviderStat, error) {
	return f.stats, f.err
}

type fakeHostProber struct {
	calls int
	res   HostProbeResult
}

func (f *fakeHostProber) Probe(_ context.Context, target hostProbeTarget) HostProbeResult {
	f.calls++
	out := f.res
	out.Host = target.Name
	return out
}

func TestDashboardProviderAgnosticOverviewAndRedaction(t *testing.T) {
	now := time.Date(2026, 12, 11, 21, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	ledgerPath := filepath.Join(dir, "azure-budget-ledger.json")
	if err := os.WriteFile(ledgerPath, []byte(`{
		"date": "2026-12-11",
		"daily_spend_by_date": {"2026-12-11": 22.50},
		"total_tracked_usd": 31.25,
		"azure_reported_usd": 28.00,
		"last_updated": "2026-12-11T20:59:00Z"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	pvePath := filepath.Join(dir, "controller-ra8-firmware-proxmox.json")
	hvPath := filepath.Join(dir, "controller-ra8-firmware-hyperv.json")
	azPath := filepath.Join(dir, "controller-ra8-firmware-azure.json")

	if err := os.WriteFile(pvePath, []byte(`{
		"provider": "proxmox",
		"max_concurrent_vms": 4,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {"allowed_vmids": [9020, 9022, 9025, 9026]},
		"hil_artifact_upload": {"upload_key_file": "/etc/ra8-ci/SUPER_SECRET_UPLOAD_KEY"}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(hvPath, []byte(`{
		"provider": "hyperv",
		"max_concurrent_vms": 2,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"guest_os": "linux",
			"allowed_slots": ["hv-fw-01", "hv-fw-02"],
			"hosts": [{
				"name": "win-desk",
				"role": "desktop_pro",
				"transport": "ssh",
				"ssh_host": "192.0.2.40",
				"ssh_user": "ci-admin",
				"ssh_identity_file": "/var/lib/ra8-ci/SECRET_SSH_IDENTITY",
				"vswitch": "Default Switch",
				"drain_check_script": "D:\\Hyper-V\\scripts\\check-desktop-drain.ps1",
				"max_vcpus": 12,
				"max_memory_mb": 16384,
				"max_concurrent_vms": 2,
				"allow_privileged_hil": false
			}]
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(azPath, []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 14,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"guest_os": "linux",
			"client_secret_file": "/etc/ra8-ci/SUPER_SECRET_AZURE_SP",
			"regions": [{"location": "centralus", "max_vcpus": 4, "vcpus_per_vm": 4}],
			"allowed_slots": ["az-1","az-2","az-3","az-4","az-5","az-6","az-7","az-8","az-9","az-10","az-11","az-12","az-13","az-14"],
			"budget": {
				"budget_name": "trial-200",
				"budget_limit_usd": 200,
				"max_spend_usd": 180,
				"daily_spend_limit_usd": 25,
				"local_ledger_file": "`+ledgerPath+`"
			}
		},
		"overflow_tiers": [
			{"config_file": "`+hvPath+`", "priority": 20, "max_concurrent_vms": 2},
			{"config_file": "`+pvePath+`", "priority": 10, "max_concurrent_vms": 4}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	ended := now.Add(-2 * time.Minute)
	claimedAt := now.Add(-4 * time.Minute)
	st := &fakeStoreReader{
		active: []store.DashboardVM{
			{
				ID: "vm-az-1", Provider: "azure", InstanceID: "az-1", VMName: "ra8-az-1",
				Repository: "bsikar/ra8-firmware", ScaleSetID: 5, State: "running",
				Location: "centralus", JobID: "actions:101", WorkflowRunID: 9001,
				Claimed: true, ClaimedAt: &claimedAt, CreatedAt: now.Add(-5 * time.Minute), UpdatedAt: now,
			},
			{
				ID: "vm-tart-1", Provider: "tart", InstanceID: "tart-mac-1", VMName: "ra8-tart-1",
				Repository: "bsikar/ra8-macos", ScaleSetID: 9, State: "starting",
				Location: "mac-mini-1", JobID: "actions:202", WorkflowRunID: 9002,
				UnknownOutcome: true, CreatedAt: now.Add(-7 * time.Minute), UpdatedAt: now.Add(-6 * time.Minute),
			},
		},
		recent: []store.DashboardVM{
			{
				ID: "vm-hv-old", Provider: "hyperv", InstanceID: "hv-fw-01", VMName: "ra8-hv-fw-hv-fw-01",
				Repository: "bsikar/ra8-firmware", ScaleSetID: 5, State: "released",
				Location: "hyperv-win", JobID: "actions:303", WorkflowRunID: 9003,
				Claimed: true, CreatedAt: now.Add(-10 * time.Minute), EndedAt: &ended, UpdatedAt: ended,
			},
		},
		stats: []store.DashboardProviderStat{
			{Provider: "azure", ActiveTotal: 1, Running: 1, Completed24h: 10, Spend24hUSD: 12.34, Spend30dUSD: 45.67},
			{Provider: "hyperv", ActiveTotal: 0, Completed24h: 3},
			{Provider: "proxmox", ActiveTotal: 0, Completed24h: 5},
			{Provider: "tart", ActiveTotal: 1, Provisioning: 1, UnknownOutcome: 1, Completed24h: 1},
		},
	}

	prober := &fakeHostProber{
		res: HostProbeResult{
			Reachable:       true,
			Draining:        true,
			Reasons:         []string{"apollo_streaming"},
			ApolloStreaming: true,
			FreeMemoryMB:    20480,
			FreeDiskGB:      280,
		},
	}

	h, err := NewHandler(st, Config{
		ConfigDir:   dir,
		GitHubOwner: "bsikar",
		HostProber:  prober,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// 1. GET /api/overview returns full provider-agnostic fleet including future "tart" provider.
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, secret := range []string{"SUPER_SECRET_AZURE_SP", "SUPER_SECRET_UPLOAD_KEY", "SECRET_SSH_IDENTITY", "192.0.2.40"} {
		if strings.Contains(body, secret) {
			t.Fatalf("overview JSON leaked sensitive field %q", secret)
		}
	}

	var ov Overview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.Summary.ActiveTotal != 2 || ov.Summary.Running != 1 || ov.Summary.Provisioning != 1 || ov.Summary.UnknownOutcome != 1 || ov.Summary.Completed24h != 19 {
		t.Fatalf("unexpected summary: %+v", ov.Summary)
	}
	if len(ov.Providers) != 4 {
		t.Fatalf("expected 4 providers (azure, proxmox, hyperv, tart), got %d: %+v", len(ov.Providers), ov.Providers)
	}
	// Priority ordering: azure (0) -> proxmox (10) -> hyperv (20) -> tart (999 observed).
	gotOrder := []string{ov.Providers[0].Provider, ov.Providers[1].Provider, ov.Providers[2].Provider, ov.Providers[3].Provider}
	wantOrder := []string{"azure", "proxmox", "hyperv", "tart"}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("provider order = %v, want %v", gotOrder, wantOrder)
		}
	}
	if ov.Providers[0].Budget == nil || ov.Providers[0].Budget.DailySpendUSD != 22.50 {
		t.Fatalf("expected azure budget loaded, got %+v", ov.Providers[0].Budget)
	}
	if len(ov.Providers[2].Hosts) != 1 || !ov.Providers[2].Hosts[0].Draining || ov.Providers[2].Hosts[0].FreeMemoryMB != 20480 {
		t.Fatalf("expected hyperv host drain probe, got %+v", ov.Providers[2].Hosts)
	}
	if len(ov.Repositories) != 2 || len(ov.Repositories[0].Tiers) != 3 {
		t.Fatalf("expected 2 repos (configured ra8-firmware w/ 3 tiers + observed ra8-macos), got %+v", ov.Repositories)
	}
	if ov.Repositories[0].Tiers[0].Provider != "azure" || ov.Repositories[0].Tiers[1].Provider != "proxmox" || ov.Repositories[0].Tiers[2].Provider != "hyperv" {
		t.Fatalf("unexpected repo tier order: %+v", ov.Repositories[0].Tiers)
	}
	if ov.ActiveVMs[0].GitHubRunURL != "https://github.com/bsikar/ra8-firmware/actions/runs/9001" {
		t.Fatalf("unexpected GitHubRunURL: %q", ov.ActiveVMs[0].GitHubRunURL)
	}
	if len(ov.Alerts) < 2 {
		t.Fatalf("expected unknown_outcome + host_draining alerts, got %+v", ov.Alerts)
	}

	// Second call within TTL uses cached probe result.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if prober.calls != 1 {
		t.Fatalf("expected host prober TTL cache hit (1 call), got %d calls", prober.calls)
	}

	// 2. Strict read-only: POST/PUT/DELETE refused with 405.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(method, "/api/overview", nil))
		if r.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /api/overview status = %d, want 405", method, r.Code)
		}
	}

	// 3. Static assets serve cleanly with strict CSP and zero inline scripts.
	for _, tc := range []struct {
		path string
		ct   string
	}{
		{"/", "text/html"},
		{"/app.css", "text/css"},
		{"/app.js", "javascript"},
	} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if r.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, r.Code)
		}
		if !strings.Contains(r.Header().Get("Content-Type"), tc.ct) {
			t.Fatalf("GET %s Content-Type = %q, want %q", tc.path, r.Header().Get("Content-Type"), tc.ct)
		}
		if !strings.Contains(r.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("GET %s missing strict CSP", tc.path)
		}
		if tc.path == "/" && strings.Contains(r.Body.String(), "<script>") {
			t.Fatal("index.html must not contain inline <script> tags")
		}
	}
}

func TestDashboardIgnoresFreshInFlightUnknownOutcomeAlerts(t *testing.T) {
	now := time.Date(2026, 12, 11, 21, 30, 0, 0, time.UTC)
	st := &fakeStoreReader{
		active: []store.DashboardVM{
			{
				ID: "vm-fresh-del", Provider: "azure", InstanceID: "az-fw-5", VMName: "ra8-azfw-az-fw-5",
				Repository: "bsikar/ra8-firmware", ScaleSetID: 5, State: "deleting",
				UnknownOutcome: true, CreatedAt: now.Add(-4 * time.Minute), UpdatedAt: now.Add(-20 * time.Second),
			},
			{
				ID: "vm-stale-del", Provider: "proxmox", InstanceID: "9022", VMName: "ra8-pve-9022",
				Repository: "bsikar/ra8-firmware", ScaleSetID: 5, State: "deleting",
				UnknownOutcome: true, CreatedAt: now.Add(-10 * time.Minute), UpdatedAt: now.Add(-6 * time.Minute),
			},
			{
				ID: "vm-non-trans", Provider: "hyperv", InstanceID: "hv-fw-01", VMName: "ra8-hv-fw-01",
				Repository: "bsikar/ra8-firmware", ScaleSetID: 5, State: "running",
				UnknownOutcome: true, CreatedAt: now.Add(-2 * time.Minute), UpdatedAt: now.Add(-10 * time.Second),
			},
		},
	}
	h, err := NewHandler(st, Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatalf("BuildOverview: %v", err)
	}
	if len(ov.Alerts) != 2 {
		t.Fatalf("expected 2 alerts (stale deleting + non-transitional running), got %d: %+v", len(ov.Alerts), ov.Alerts)
	}
	for _, a := range ov.Alerts {
		if a.InstanceID == "az-fw-5" {
			t.Fatalf("fresh in-flight deleting VM az-fw-5 should not raise critical alert: %+v", a)
		}
	}
	if ov.ActiveVMs[0].UnknownOutcome {
		t.Fatal("fresh in-flight deleting VM should report UnknownOutcome=false in view")
	}
	if !ov.ActiveVMs[1].UnknownOutcome || !ov.ActiveVMs[2].UnknownOutcome {
		t.Fatalf("stale/non-transitional VMs should report UnknownOutcome=true: %+v", ov.ActiveVMs)
	}
}

func TestDashboardReadsLiveAzureBudgetLedgerSchema(t *testing.T) {
	now := time.Date(2026, 12, 11, 21, 30, 0, 0, time.UTC)
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "azure-budget-ledger.json")
	if err := os.WriteFile(ledgerPath, []byte(`{
		"version": 1,
		"period_start": "2026-12-01T00:00:00Z",
		"period_end": "2027-01-31T00:00:00Z",
		"period_spend_usd": 26.77,
		"daily_date": "2026-12-11",
		"daily_spend_usd": 23.95,
		"active_vms": {
			"ra8-azfw-az-fw-1": {
				"hourly_rate_usd": 0.20,
				"started_at": "2026-12-11T21:00:00Z"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "controller-ra8-firmware-azure.json")
	if err := os.WriteFile(cfgPath, []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 14,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"guest_os": "linux",
			"budget": {
				"budget_name": "ra8ci-free-trial-200",
				"budget_limit_usd": 200,
				"max_spend_usd": 180,
				"daily_spend_limit_usd": 25,
				"local_ledger_file": "`+ledgerPath+`"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(&fakeStoreReader{}, Config{ConfigDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.Providers) != 1 || ov.Providers[0].Budget == nil {
		t.Fatalf("expected 1 azure provider with budget, got %+v", ov.Providers)
	}
	b := ov.Providers[0].Budget
	if b.DailySpendUSD != 24.05 || b.EffectiveSpendUSD != 26.87 {
		t.Fatalf("unexpected azure ledger spend: daily=%.2f effective=%.2f (want 24.05, 26.87)", b.DailySpendUSD, b.EffectiveSpendUSD)
	}
}

func TestDashboardAzureBudgetWithoutDailyCap(t *testing.T) {
	now := time.Date(2026, 12, 11, 22, 0, 0, 0, time.UTC)

	build := func(periodSpend, dailySpend float64) Overview {
		t.Helper()
		dir := t.TempDir()
		ledgerPath := filepath.Join(dir, "azure-budget-ledger.json")
		ledgerJSON := fmt.Sprintf(`{
			"version": 1,
			"period_spend_usd": %.2f,
			"daily_date": "2026-12-11",
			"daily_spend_usd": %.2f
		}`, periodSpend, dailySpend)
		if err := os.WriteFile(ledgerPath, []byte(ledgerJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(dir, "controller-ra8-firmware-azure.json")
		if err := os.WriteFile(cfgPath, []byte(`{
			"provider": "azure",
			"max_concurrent_vms": 14,
			"policy": {"repository": "ra8-firmware"},
			"provider_config": {
				"guest_os": "linux",
				"budget": {
					"budget_name": "ra8ci-free-trial-200",
					"budget_limit_usd": 200,
					"max_spend_usd": 180,
					"local_ledger_file": "`+ledgerPath+`"
				}
			}
		}`), 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := NewHandler(&fakeStoreReader{}, Config{ConfigDir: dir, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		ov, err := h.BuildOverview(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return ov
	}

	ovUnder := build(42.50, 35.00)
	if len(ovUnder.Providers) != 1 || ovUnder.Providers[0].Budget == nil {
		t.Fatalf("expected azure budget view, got %+v", ovUnder.Providers)
	}
	b := ovUnder.Providers[0].Budget
	if b.DailyLimitUSD != 0 {
		t.Fatalf("DailyLimitUSD = %.2f, want 0", b.DailyLimitUSD)
	}
	if b.LimitReached {
		t.Fatalf("expected LimitReached=false with no daily cap and total $42.50/$200, got %+v", b)
	}
	for _, a := range ovUnder.Alerts {
		if a.Category == "budget_limit" {
			t.Fatalf("unexpected budget_limit alert when under total cap: %+v", a)
		}
	}

	ovOver := build(181.00, 35.00)
	if !ovOver.Providers[0].Budget.LimitReached {
		t.Fatalf("expected LimitReached=true when total spend reaches max_spend_usd, got %+v", ovOver.Providers[0].Budget)
	}
	foundAlert := false
	for _, a := range ovOver.Alerts {
		if a.Category == "budget_limit" && strings.Contains(a.Message, "total budget limit reached") {
			foundAlert = true
		}
	}
	if !foundAlert {
		t.Fatalf("expected total budget_limit alert, got %+v", ovOver.Alerts)
	}
}
