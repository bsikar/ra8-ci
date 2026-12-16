// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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
