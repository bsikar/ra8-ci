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

	"github.com/bsikar/ra8-ci/engine/internal/board"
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

func TestDashboardGCPProviderAndKillSwitch(t *testing.T) {
	now := time.Date(2026, 12, 12, 18, 30, 0, 0, time.UTC)
	dir := t.TempDir()

	gcpLedger := filepath.Join(dir, "gcp-budget-ledger.json")
	if err := os.WriteFile(gcpLedger, []byte(`{
		"date": "2026-12-12",
		"daily_spend_by_date": {"2026-12-12": 1.45},
		"total_tracked_usd": 12.80,
		"gcp_reported_usd": 12.80,
		"billing_enabled": true,
		"kill_switch_triggered": false,
		"last_updated": "2026-12-12T18:25:00Z"
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	gcpPath := filepath.Join(dir, "controller-ra8-firmware-gcp.json")
	if err := os.WriteFile(gcpPath, []byte(`{
		"provider": "gcp",
		"max_concurrent_vms": 8,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"guest_os": "linux",
			"project_id": "ra8-ci-burst-example",
			"region": "us-central1",
			"zones": ["us-central1-a", "us-central1-b"],
			"machine_type": "c3d-standard-8",
			"provisioning_model": "SPOT",
			"credentials_file": "/etc/ra8-ci/SECRET_GCP_SA.json",
			"service_account_email": "runner-bot@example.iam.gserviceaccount.com",
			"unknown_future_field": {"nested": [1, 2, 3]},
			"budget": {
				"budget_name": "gcp-burst-credits",
				"budget_limit_usd": 100,
				"max_spend_usd": 80,
				"kill_switch_enabled": true,
				"kill_switch_threshold_usd": 1.0,
				"local_ledger_file": "`+gcpLedger+`"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	azPath := filepath.Join(dir, "controller-ra8-firmware-azure.json")
	if err := os.WriteFile(azPath, []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 14,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"guest_os": "linux",
			"regions": ["centralus"]
		},
		"provider_tiers": [
			{"config_file": "controller-ra8-firmware-gcp.json", "priority": 5, "max_concurrent_vms": 8}
		]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	st := &fakeStoreReader{
		active: []store.DashboardVM{
			{
				ID: "vm-gcp-1", Provider: "gcp", InstanceID: "gcp-spot-01", VMName: "ra8-gcp-01",
				Repository: "bsikar/ra8-firmware", ScaleSetID: 7, State: "running",
				Location: "us-central1-a", JobID: "actions:777", WorkflowRunID: 9501,
				Claimed: true, CreatedAt: now.Add(-3 * time.Minute), UpdatedAt: now,
			},
		},
		stats: []store.DashboardProviderStat{
			{Provider: "azure", ActiveTotal: 0, Completed24h: 12},
			{Provider: "gcp", ActiveTotal: 1, Running: 1, Completed24h: 4, Spend24hUSD: 1.45, Spend30dUSD: 12.80},
		},
	}

	h, err := NewHandler(st, Config{ConfigDir: dir, GitHubOwner: "bsikar", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, secret := range []string{"SECRET_GCP_SA.json", "runner-bot@example.iam.gserviceaccount.com"} {
		if strings.Contains(body, secret) {
			t.Fatalf("overview JSON leaked GCP sensitive field %q", secret)
		}
	}

	var ov Overview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if len(ov.Providers) != 2 {
		t.Fatalf("expected 2 providers (azure, gcp), got %d: %+v", len(ov.Providers), ov.Providers)
	}
	gcp := ov.Providers[1]
	if gcp.Provider != "gcp" || gcp.LowestPriority != 5 || gcp.ConfiguredCapacity != 8 || gcp.ActiveVMs != 1 {
		t.Fatalf("unexpected gcp provider view: %+v", gcp)
	}
	if gcp.ProjectLabel != "ra8-ci-burst-example" || gcp.MachineType != "c3d-standard-8" || gcp.ProvisioningModel != "SPOT" {
		t.Fatalf("unexpected gcp metadata: %+v", gcp)
	}
	if len(gcp.Regions) != 1 || gcp.Regions[0] != "us-central1" {
		t.Fatalf("unexpected gcp regions: %+v", gcp.Regions)
	}
	if gcp.Budget == nil || gcp.Budget.EffectiveSpendUSD != 12.80 || gcp.Budget.DailySpendUSD != 1.45 {
		t.Fatalf("unexpected gcp budget: %+v", gcp.Budget)
	}
	if gcp.KillSwitch == nil || !gcp.KillSwitch.Enabled || gcp.KillSwitch.Triggered || gcp.KillSwitch.State != "armed" {
		t.Fatalf("unexpected gcp kill-switch: %+v", gcp.KillSwitch)
	}
	if len(ov.Repositories) != 1 || len(ov.Repositories[0].Tiers) != 2 {
		t.Fatalf("expected 1 merged repo with 2 tiers via provider_tiers, got %+v", ov.Repositories)
	}
	if ov.Repositories[0].Tiers[1].Provider != "gcp" || ov.Repositories[0].Tiers[1].Priority != 5 {
		t.Fatalf("unexpected gcp tier in repo chain: %+v", ov.Repositories[0].Tiers[1])
	}
	for _, a := range ov.Alerts {
		if a.Category == "kill_switch" {
			t.Fatalf("unexpected kill_switch alert when billing is enabled: %+v", a)
		}
	}
}

func TestDashboardGCPBillingUnlinkedAlertAndResilientConfigShapes(t *testing.T) {
	now := time.Date(2026, 12, 12, 19, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	ledgerPath := filepath.Join(dir, "gcp-ledger.json")
	if err := os.WriteFile(ledgerPath, []byte(`{
		"period_spend_usd": 0.05,
		"billing_enabled": false,
		"kill_switch_triggered": true
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Include unusual field shape (allowed_slots as a number instead of array)
	// plus zones-only region derivation and inline provider_config.max_concurrent_vms.
	gcpPath := filepath.Join(dir, "controller-ra8-emulator-gcp.json")
	if err := os.WriteFile(gcpPath, []byte(`{
		"provider": "gcp",
		"policy": {"repository": "ra8-emulator"},
		"provider_config": {
			"project_label": "ra8-burst",
			"zones": ["us-central1-a", "us-central1-b"],
			"machine_type": "c3d-standard-4",
			"provisioning_model": "spot",
			"max_concurrent_vms": 4,
			"allowed_slots": 4,
			"budget": {
				"budget_name": "net-zero",
				"kill_switch_enabled": true,
				"local_ledger_file": "gcp-ledger.json"
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := NewHandler(&fakeStoreReader{}, Config{ConfigDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatalf("BuildOverview: %v", err)
	}
	if len(ov.Providers) != 1 {
		t.Fatalf("expected 1 gcp provider despite malformed allowed_slots field, got %+v", ov.Providers)
	}
	gcp := ov.Providers[0]
	if gcp.ConfiguredCapacity != 4 || gcp.ProjectLabel != "ra8-burst" || gcp.ProvisioningModel != "SPOT" {
		t.Fatalf("unexpected gcp resilient parse: %+v", gcp)
	}
	if len(gcp.Regions) != 1 || gcp.Regions[0] != "us-central1" {
		t.Fatalf("expected region derived from zones, got %+v", gcp.Regions)
	}
	if gcp.KillSwitch == nil || !gcp.KillSwitch.Triggered || gcp.KillSwitch.State != "billing_unlinked" {
		t.Fatalf("expected billing_unlinked kill-switch state, got %+v", gcp.KillSwitch)
	}
	foundKS := false
	for _, a := range ov.Alerts {
		if a.Category == "kill_switch" && a.Severity == "critical" && a.Provider == "gcp" {
			foundKS = true
		}
	}
	if !foundKS {
		t.Fatalf("expected critical kill_switch alert, got %+v", ov.Alerts)
	}
}

func TestDashboardSanitizedHyperVHostDrainPresentation(t *testing.T) {
	now := time.Date(2026, 12, 12, 19, 15, 0, 0, time.UTC)
	dir := t.TempDir()
	hvPath := filepath.Join(dir, "controller-ra8-firmware-hyperv.json")
	if err := os.WriteFile(hvPath, []byte(`{
		"provider": "hyperv",
		"max_concurrent_vms": 2,
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"hosts": [{
				"name": "win",
				"role": "desktop_pro",
				"transport": "ssh",
				"ssh_host": "192.0.2.50",
				"vswitch": "Default Switch",
				"max_vcpus": 12,
				"max_memory_mb": 16384,
				"max_concurrent_vms": 2
			}]
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	prober := &fakeHostProber{
		res: HostProbeResult{
			Reachable:       true,
			Draining:        true,
			Reasons:         []string{"apollo_streaming", "active_game"},
			ApolloStreaming: true,
			ActiveGames:     []string{"steam_appid:12345"},
			FreeMemoryMB:    7373,
			FreeDiskGB:      277,
			RunningVMCount:  2,
		},
	}
	h, err := NewHandler(&fakeStoreReader{}, Config{ConfigDir: dir, HostProber: prober, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.Providers) != 1 || len(ov.Providers[0].Hosts) != 1 {
		t.Fatalf("expected 1 hyperv host, got %+v", ov.Providers)
	}
	host := ov.Providers[0].Hosts[0]
	if host.DrainNote != "Host busy with local session" {
		t.Fatalf("DrainNote = %q, want %q", host.DrainNote, "Host busy with local session")
	}
	if host.RunningVMCount != 2 || host.FreeMemoryMB != 7373 || host.FreeDiskGB != 277 {
		t.Fatalf("unexpected host metrics: %+v", host)
	}
	if len(ov.Alerts) != 1 || strings.Contains(ov.Alerts[0].Message, "apollo_streaming") {
		t.Fatalf("expected sanitized host_draining alert without raw apollo_streaming token, got %+v", ov.Alerts)
	}
}

func TestDashboardGCPAdapterDefaultsAndBillingRedaction(t *testing.T) {
	now := time.Date(2026, 12, 12, 20, 0, 0, 0, time.UTC)
	dir := t.TempDir()

	gcpPath := filepath.Join(dir, "controller-ra8-firmware-gcp.json")
	if err := os.WriteFile(gcpPath, []byte(`{
		"provider": "gcp",
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"project_id": "ra8-ci-burst-example",
			"machine_type": "c3d-standard-8",
			"user_name": "ra8ci",
			"guest_os": "linux",
			"source_image_family": "ra8ci-linux-ubuntu2404",
			"auto_slots": true,
			"max_concurrent_vms": 6,
			"budget": {
				"require_billing_enabled": true,
				"billing_account_name": "billingAccounts/SECRET_BILLING_ACCT",
				"budget_name": "ra8-ci-burst-net-zero",
				"budget_limit_usd": 100,
				"max_spend_usd": 80
			}
		}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := NewHandler(&fakeStoreReader{}, Config{ConfigDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d, want 200", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "SECRET_BILLING_ACCT") {
		t.Fatal("overview JSON leaked billing_account_name")
	}

	var ov Overview
	if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	if len(ov.Providers) != 1 {
		t.Fatalf("expected 1 gcp provider, got %+v", ov.Providers)
	}
	gcp := ov.Providers[0]
	if gcp.ConfiguredCapacity != 6 || gcp.ProvisioningModel != "SPOT" || gcp.MachineType != "c3d-standard-8" {
		t.Fatalf("unexpected gcp defaults: %+v", gcp)
	}
	if len(gcp.Regions) != 1 || gcp.Regions[0] != "us-central1" {
		t.Fatalf("expected default us-central1 region, got %+v", gcp.Regions)
	}
	if gcp.KillSwitch == nil || !gcp.KillSwitch.Enabled || gcp.KillSwitch.State != "armed" {
		t.Fatalf("expected armed kill-switch from require_billing_enabled=true, got %+v", gcp.KillSwitch)
	}
}

func TestDashboardIsolatesWindowsAndLinuxControllersSharingRepository(t *testing.T) {
	now := time.Date(2026, 12, 12, 22, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	linuxCfg := filepath.Join(dir, "controller-ra8-emulator-azure.json")
	winCfg := filepath.Join(dir, "controller-ra8-emulator-windows-azure.json")
	if err := os.WriteFile(linuxCfg, []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 14,
		"policy": {"repository": "ra8-emulator"},
		"provider_config": {"guest_os": "linux", "regions": [{"location": "eastus", "max_vcpus": 4, "vcpus_per_vm": 4}]}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(winCfg, []byte(`{
		"provider": "azure",
		"max_concurrent_vms": 3,
		"policy": {"repository": "ra8-emulator"},
		"provider_config": {"guest_os": "windows", "regions": [{"location": "centralus", "max_vcpus": 4, "vcpus_per_vm": 4}]}
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	st := &fakeStoreReader{
		active: []store.DashboardVM{
			{ID: "l1", Provider: "azure", InstanceID: "az-emu-1", VMName: "ra8-azemu-az-emu-1", Repository: "bsikar/ra8-emulator", ScaleSetID: 3, State: "running", Location: "azure-us", CreatedAt: now, UpdatedAt: now},
			{ID: "l2", Provider: "azure", InstanceID: "az-emu-2", VMName: "ra8-azemu-az-emu-2", Repository: "bsikar/ra8-emulator", ScaleSetID: 3, State: "running", Location: "azure-us", CreatedAt: now, UpdatedAt: now},
			{ID: "w1", Provider: "azure", InstanceID: "01", VMName: "ra8azwin-01", Repository: "bsikar/ra8-emulator", ScaleSetID: 4, State: "running", Location: "azure-us", CreatedAt: now, UpdatedAt: now},
		},
	}
	h, err := NewHandler(st, Config{ConfigDir: dir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]RepoView, len(ov.Repositories))
	for _, r := range ov.Repositories {
		byName[r.Name] = r
	}
	linuxRepo := byName["ra8-emulator"]
	winRepo := byName["ra8-emulator-windows"]
	if linuxRepo.ActiveTotal != 2 || len(linuxRepo.Tiers) != 1 || linuxRepo.Tiers[0].ActiveVMs != 2 {
		t.Fatalf("linux ra8-emulator counts = %+v, want ActiveTotal=2 Tier[0].ActiveVMs=2", linuxRepo)
	}
	if winRepo.ActiveTotal != 1 || len(winRepo.Tiers) != 1 || winRepo.Tiers[0].ActiveVMs != 1 {
		t.Fatalf("windows ra8-emulator-windows counts = %+v, want ActiveTotal=1 Tier[0].ActiveVMs=1", winRepo)
	}
}

func TestDashboardBudgetUpdatedAtOmittedAndStaleAlerts(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 30, 0, 0, time.UTC)

	runCase := func(ledgerJSON string, pollIntervalSeconds int) (Overview, string) {
		t.Helper()
		dir := t.TempDir()
		ledgerPath := filepath.Join(dir, "azure-budget-ledger.json")
		if ledgerJSON != "" {
			if err := os.WriteFile(ledgerPath, []byte(ledgerJSON), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfgPath := filepath.Join(dir, "controller-ra8-firmware-azure.json")
		if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(`{
			"provider": "azure",
			"max_concurrent_vms": 14,
			"policy": {"repository": "ra8-firmware"},
			"provider_config": {
				"guest_os": "linux",
				"budget": {
					"budget_name": "ra8ci-free-trial-200",
					"budget_limit_usd": 200,
					"max_spend_usd": 180,
					"poll_interval_seconds": %d,
					"local_ledger_file": %q
				}
			}
		}`, pollIntervalSeconds, ledgerPath)), 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := NewHandler(&fakeStoreReader{}, Config{ConfigDir: dir, Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/overview = %d, want 200", rec.Code)
		}
		var ov Overview
		if err := json.Unmarshal(rec.Body.Bytes(), &ov); err != nil {
			t.Fatal(err)
		}
		return ov, rec.Body.String()
	}

	hasStaleAlert := func(ov Overview) bool {
		for _, a := range ov.Alerts {
			if a.Category == "budget_stale" && a.Provider == "azure" && a.Severity == "warning" {
				return true
			}
		}
		return false
	}

	// Missing last_updated: zero timestamp must never appear in JSON, and stale alert fires.
	ovZero, rawZero := runCase(`{"version":1,"period_spend_usd":40,"daily_date":"2026-12-16","daily_spend_usd":1.5}`, 300)
	if strings.Contains(rawZero, "0001-01-01") {
		t.Fatalf("overview JSON leaked Go zero timestamp: %s", rawZero)
	}
	if !ovZero.Providers[0].Budget.Stale || !hasStaleAlert(ovZero) {
		t.Fatalf("expected Stale=true and budget_stale alert for missing last_updated, got budget=%+v alerts=%+v", ovZero.Providers[0].Budget, ovZero.Alerts)
	}

	// Stale last_updated (20m old vs 15m default threshold) triggers alert.
	ovOld, _ := runCase(`{"version":1,"period_spend_usd":40,"daily_date":"2026-12-16","daily_spend_usd":1.5,"last_updated":"2026-12-16T04:10:00Z"}`, 300)
	if !ovOld.Providers[0].Budget.Stale || !hasStaleAlert(ovOld) {
		t.Fatalf("expected Stale=true and budget_stale alert for 20m-old ledger, got budget=%+v alerts=%+v", ovOld.Providers[0].Budget, ovOld.Alerts)
	}

	// Larger poll interval (600s -> 30m threshold) keeps 20m-old ledger fresh.
	ovCustomFresh, _ := runCase(`{"version":1,"period_spend_usd":40,"daily_date":"2026-12-16","daily_spend_usd":1.5,"last_updated":"2026-12-16T04:10:00Z"}`, 600)
	if ovCustomFresh.Providers[0].Budget.Stale || hasStaleAlert(ovCustomFresh) {
		t.Fatalf("expected Stale=false for 20m-old ledger with 600s poll interval, got budget=%+v alerts=%+v", ovCustomFresh.Providers[0].Budget, ovCustomFresh.Alerts)
	}

	// Fresh last_updated emits real RFC3339 timestamp and clears alert.
	ovFresh, rawFresh := runCase(`{"version":1,"period_spend_usd":40,"daily_date":"2026-12-16","daily_spend_usd":1.5,"last_updated":"2026-12-16T04:28:00Z"}`, 300)
	if !strings.Contains(rawFresh, "2026-12-16T04:28:00Z") {
		t.Fatalf("expected real updated_at timestamp in JSON, got %s", rawFresh)
	}
	if ovFresh.Providers[0].Budget.Stale || hasStaleAlert(ovFresh) {
		t.Fatalf("expected Stale=false and no budget_stale alert, got budget=%+v alerts=%+v", ovFresh.Providers[0].Budget, ovFresh.Alerts)
	}
}

type fakeBoardStoreReader struct {
	fakeStoreReader
	boards []board.Snapshot
}

func (f *fakeBoardStoreReader) ListDashboardBoards(_ context.Context) ([]board.Snapshot, error) {
	return f.boards, nil
}

func TestDashboardHILBoardDisconnectAndRecoveryAlerts(t *testing.T) {
	now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	st := &fakeBoardStoreReader{
		boards: []board.Snapshot{
			{
				BoardID:        "ek-ra8d2",
				Phase:          board.Active,
				Generation:     4,
				AgentHighWater: 4,
				Lease: &board.Lease{
					ID:                "lease-ek",
					WaiterID:          "w-ek",
					Holder:            "star-hil",
					Class:             board.ClassCI,
					Reason:            "ek-ra8d2 hil test",
					Generation:        4,
					GrantedAt:         now.Add(-10 * time.Minute),
					RequestedDuration: 25 * time.Minute,
					DeadlineVersion:   1,
					LastHeartbeatAt:   now.Add(-5 * time.Minute),
					ExpiresAt:         now.Add(15 * time.Minute),
				},
			},
			{
				BoardID:        "fpb-ra8e1",
				Phase:          board.RecoveryRequired,
				Generation:     2,
				AgentHighWater: 2,
				Lease: &board.Lease{
					ID:                "lease-e1",
					WaiterID:          "w-e1",
					Holder:            "star-hil",
					Class:             board.ClassCI,
					Reason:            "fpb-ra8e1 hil test",
					Generation:        2,
					GrantedAt:         now.Add(-20 * time.Minute),
					RequestedDuration: 18 * time.Minute,
					DeadlineVersion:   1,
					ExpiresAt:         now.Add(-2 * time.Minute),
				},
			},
			{
				BoardID:        "fpb-ra4t1",
				Phase:          board.Quarantined,
				Generation:     3,
				AgentHighWater: 5,
			},
		},
	}

	h, err := NewHandler(st, Config{
		ConfigDir:              t.TempDir(),
		Now:                    func() time.Time { return now },
		BoardHeartbeatInterval: time.Minute,
	})
	if err != nil {
		t.Fatalf("NewHandler() error = %v", err)
	}
	ov, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatalf("BuildOverview() error = %v", err)
	}
	if len(ov.Boards) != 3 {
		t.Fatalf("Boards = %d, want 3", len(ov.Boards))
	}

	seen := make(map[string]AlertItem)
	for _, a := range ov.Alerts {
		seen[a.InstanceID+":"+a.Category] = a
	}
	if a, ok := seen["ek-ra8d2:board_heartbeat_overdue"]; !ok || a.Severity != "warning" {
		t.Fatalf("missing overdue heartbeat alert for ek-ra8d2: %+v", ov.Alerts)
	}
	if a, ok := seen["fpb-ra8e1:board_recovery"]; !ok || a.Severity != "warning" {
		t.Fatalf("missing recovery alert for fpb-ra8e1: %+v", ov.Alerts)
	}
	if a, ok := seen["fpb-ra4t1:board_quarantined"]; !ok || a.Severity != "critical" {
		t.Fatalf("missing quarantined critical alert for fpb-ra4t1: %+v", ov.Alerts)
	}

	// Healthy ready or beating board produces no board alerts.
	st.boards = []board.Snapshot{
		{
			BoardID:        "ek-ra8d2",
			Phase:          board.Active,
			Generation:     4,
			AgentHighWater: 4,
			Lease: &board.Lease{
				ID:                "lease-ek",
				WaiterID:          "w-ek",
				Holder:            "star-hil",
				Class:             board.ClassCI,
				Reason:            "ek-ra8d2 hil test",
				Generation:        4,
				GrantedAt:         now.Add(-2 * time.Minute),
				RequestedDuration: 17 * time.Minute,
				DeadlineVersion:   1,
				LastHeartbeatAt:   now.Add(-30 * time.Second),
				ExpiresAt:         now.Add(15 * time.Minute),
			},
		},
	}
	ovOK, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ovOK.Alerts) != 0 {
		t.Fatalf("expected 0 alerts for healthy board, got %+v", ovOK.Alerts)
	}
}
