// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func TestSpotRecoveryDeduplicatesActiveAndRecentAndRejectsPreemptedOverflow(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	end1 := now.Add(-6 * time.Minute)
	end2 := now.Add(-4 * time.Minute)

	// Same evicted VM appears in both active and recent snapshots (query race),
	// plus 4 healthy Azure VMs so interruption rate is 1/5 = 20% (< min count 2).
	// It is recovered by a clean Proxmox VM -> must stay healthy with zero spike alert.
	evictedVM := store.DashboardVM{
		ID:            "az-stu-evict-1",
		Provider:      "azure",
		Repository:    "bsikar/ra8-firmware",
		State:         "evicted",
		WorkflowRunID: 2001,
		JobID:         "test-suites",
		CreatedAt:     now.Add(-10 * time.Minute),
		EndedAt:       &end1,
	}
	active := []store.DashboardVM{evictedVM}
	recent := []store.DashboardVM{
		evictedVM,
		{
			ID:            "pve-rec-1",
			Provider:      "proxmox",
			Repository:    "bsikar/ra8-firmware",
			State:         "released",
			WorkflowRunID: 2001,
			JobID:         "test-suites",
			CreatedAt:     end1.Add(30 * time.Second),
			EndedAt:       &end2,
		},
		{ID: "az-ok-1", Provider: "azure", State: "released", CreatedAt: now.Add(-20 * time.Minute), EndedAt: &end2},
		{ID: "az-ok-2", Provider: "azure", State: "released", CreatedAt: now.Add(-19 * time.Minute), EndedAt: &end2},
		{ID: "az-ok-3", Provider: "azure", State: "released", CreatedAt: now.Add(-18 * time.Minute), EndedAt: &end2},
		{ID: "az-ok-4", Provider: "azure", State: "released", CreatedAt: now.Add(-17 * time.Minute), EndedAt: &end2},
	}

	ov, alerts := computeSpotRecovery(active, recent, now)
	if ov.AzureObservedVMs != 5 || ov.InterruptedCount != 1 || ov.RecoveredCount != 1 || ov.UnrecoveredCount != 0 {
		t.Fatalf("unexpected deduped spot recovery: %+v", ov)
	}
	if ov.Status != "healthy" || len(alerts) != 0 {
		t.Fatalf("single deduped recovered eviction should be healthy with 0 alerts, got status=%s alerts=%+v", ov.Status, alerts)
	}

	// If the only replacement candidate was itself preempted on GCP Spot, it must NOT
	// count as a successful recovery -> UnrecoveredCount=1 and azure_spot_eviction_spike alert.
	recentPreemptedOverflow := []store.DashboardVM{
		evictedVM,
		{
			ID:            "gcp-preempt-1",
			Provider:      "gcp",
			Repository:    "bsikar/ra8-firmware",
			State:         "preempted",
			WorkflowRunID: 2001,
			JobID:         "test-suites",
			CreatedAt:     end1.Add(20 * time.Second),
			EndedAt:       &end2,
		},
	}
	ov2, alerts2 := computeSpotRecovery(nil, recentPreemptedOverflow, now)
	if ov2.RecoveredCount != 0 || ov2.UnrecoveredCount != 1 || ov2.Status != "elevated" {
		t.Fatalf("preempted overflow VM should not count as recovery: %+v", ov2)
	}
	if len(alerts2) != 1 || alerts2[0].Category != "azure_spot_eviction_spike" {
		t.Fatalf("expected azure_spot_eviction_spike alert, got %+v", alerts2)
	}
}

func TestDashboardStudentsBudgetPercentCapAlert(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "azure-students-budget-ledger.json")
	cfgPath := filepath.Join(dir, "controller-ra8-firmware-azure-students.json")

	// Configure $100 Students budget with 90% max_budget_percent (omitting max_spend_usd)
	// to verify dashboard evaluates max_budget_percent identically to adapter budget.go.
	cfgJSON := `{
		"provider": "azure",
		"policy": {"repository": "ra8-firmware"},
		"provider_config": {
			"budget": {
				"budget_name": "ra8ci-students-100",
				"budget_limit_usd": 100.0,
				"max_budget_percent": 90.0,
				"poll_interval_seconds": 300,
				"local_ledger_file": "` + filepath.ToSlash(ledgerPath) + `"
			},
			"regions": [
				{"location": "denmarkeast", "max_vcpus": 4, "vcpus_per_vm": 4},
				{"location": "northcentralus", "max_vcpus": 4, "vcpus_per_vm": 4},
				{"location": "swedencentral", "max_vcpus": 4, "vcpus_per_vm": 4}
			]
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	ledgerJSON := `{
		"version": 1,
		"period_spend_usd": 90.0,
		"daily_date": "2026-12-29",
		"daily_spend_usd": 5.0,
		"azure_reported_usd": 90.0,
		"last_updated": "2026-12-29T11:58:00Z"
	}`
	if err := os.WriteFile(ledgerPath, []byte(ledgerJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	h, err := NewHandler(&stubSpotStore{}, Config{
		ConfigDir: dir,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/overview status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ov Overview
	if err := json.NewDecoder(rec.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if len(ov.Providers) != 1 || ov.Providers[0].Budget == nil {
		t.Fatalf("expected 1 azure provider with budget, got %+v", ov.Providers)
	}
	b := ov.Providers[0].Budget
	if b.BudgetName != "ra8ci-students-100" || !b.LimitReached || b.PercentUsed != 90.0 {
		t.Fatalf("expected LimitReached=true at 90%% of $100 Students budget, got %+v", b)
	}
	sawLimitAlert := false
	for _, a := range ov.Alerts {
		if a.Category == "budget_limit" && a.Provider == "azure" {
			sawLimitAlert = true
		}
	}
	if !sawLimitAlert {
		t.Fatalf("expected budget_limit alert at 90%% Students cap, got %+v", ov.Alerts)
	}
}

func TestBuildSSHDrainProbeArgsHardening(t *testing.T) {
	args, ok := buildSSHDrainProbeArgs(hostProbeTarget{
		Transport:        "ssh",
		SSHHost:          "192.0.2.25",
		SSHUser:          "ra8ci",
		DrainCheckScript: `C:\Program Files\ra8 ci\check-drain.ps1`,
	})
	if !ok {
		t.Fatal("expected valid ssh drain probe args")
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-o StrictHostKeyChecking=yes") {
		t.Fatalf("expected StrictHostKeyChecking=yes even without known_hosts file: %v", args)
	}
	sepIdx := -1
	for i, a := range args {
		if a == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx < 0 || sepIdx+1 >= len(args) || args[sepIdx+1] != "ra8ci@192.0.2.25" {
		t.Fatalf("expected '--' immediately before destination: %v", args)
	}
	if args[len(args)-1] != `'C:\Program Files\ra8 ci\check-drain.ps1'` {
		t.Fatalf("expected single-quoted PowerShell -File script path, got %q", args[len(args)-1])
	}

	// Reject option-injection hostnames/users and control-char script paths.
	for _, bad := range []hostProbeTarget{
		{Transport: "ssh", SSHHost: "-oProxyCommand=evil", DrainCheckScript: "C:\\drain.ps1"},
		{Transport: "ssh", SSHHost: "192.0.2.25", SSHUser: "-evil", DrainCheckScript: "C:\\drain.ps1"},
		{Transport: "ssh", SSHHost: "192.0.2.25", DrainCheckScript: "C:\\drain.ps1\nwhoami"},
	} {
		if _, ok := buildSSHDrainProbeArgs(bad); ok {
			t.Errorf("expected rejection of unsafe probe target %+v", bad)
		}
	}
}
