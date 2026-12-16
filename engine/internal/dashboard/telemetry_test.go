// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

type fakeTelemetryDashboardStore struct {
	fakeStoreReader
	trends store.TelemetryTrendsResult
	costs  store.TelemetryCostsResult
}

func (f *fakeTelemetryDashboardStore) QueryTelemetryTrends(context.Context, store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error) {
	return f.trends, nil
}

func (f *fakeTelemetryDashboardStore) QueryTelemetryCosts(context.Context, store.TelemetryCostQuery) (store.TelemetryCostsResult, error) {
	return f.costs, nil
}

func TestDashboardTelemetryEndpointsAndAlerts(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	st := &fakeTelemetryDashboardStore{
		trends: store.TelemetryTrendsResult{
			Points: []telemetry.Point{{
				Repository: "bsikar/ra8-firmware",
				Source:     telemetry.SourceFirmware,
				Target:     "ek_ra8d2::blink",
				CommitSHA:  strings.Repeat("a", 40),
				ELFSections: telemetry.ELFSections{
					TextBytes: 40000, RodataBytes: 4000, DataBytes: 512, BSSBytes: 2048, FlashBytes: 44512, RAMBytes: 2560,
				},
				TestDurationMS:  1200,
				EmulatorMIPS:    52.4,
				MCDCCoveragePct: 89.5,
			}},
			Alerts: []telemetry.RegressionAlert{{
				Repository:   "bsikar/ra8-firmware",
				Source:       telemetry.SourceFirmware,
				Target:       "ek_ra8d2::blink",
				Metric:       "flash_bytes",
				Severity:     "warning",
				ChangePct:    6.5,
				ThresholdPct: 5.0,
				Message:      "ek_ra8d2::blink flash grew +6.50% (>5% threshold)",
			}},
		},
		costs: store.TelemetryCostsResult{
			PRCosts: []store.PRCostSummary{{
				Repository:      "bsikar/ra8-firmware",
				PRNumber:        42,
				VMRuns:          3,
				DurationSeconds: 300,
				TotalCostUSD:    0.12,
				ProviderCosts:   map[string]float64{"azure": 0.10, "gcp": 0.02},
			}},
			TierUtilization: []store.TierUtilizationStat{
				{Tier: 1, Provider: "azure", VMRuns: 10, UtilizationPct: 62.5, TotalCostUSD: 1.50},
				{Tier: 2, Provider: "gcp", VMRuns: 4, UtilizationPct: 25.0, TotalCostUSD: 0.40},
				{Tier: 3, Provider: "proxmox", VMRuns: 2, UtilizationPct: 12.5},
				{Tier: 4, Provider: "hyperv", VMRuns: 0, UtilizationPct: 0},
			},
			TotalCostUSD:    1.90,
			AvgCostPerPRUSD: 0.12,
		},
	}

	h, err := NewHandler(st, Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}

	// Overview includes telemetry regression alert.
	recOv := httptest.NewRecorder()
	h.ServeHTTP(recOv, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if recOv.Code != http.StatusOK {
		t.Fatalf("GET /api/overview = %d", recOv.Code)
	}
	var ov Overview
	if err := json.Unmarshal(recOv.Body.Bytes(), &ov); err != nil {
		t.Fatal(err)
	}
	if len(ov.Alerts) == 0 || ov.Alerts[0].Category != "telemetry_regression_flash_bytes" {
		t.Fatalf("expected telemetry regression alert in overview, got %+v", ov.Alerts)
	}

	// Trends API.
	recTrends := httptest.NewRecorder()
	h.ServeHTTP(recTrends, httptest.NewRequest(http.MethodGet, "/api/telemetry/trends?days=30", nil))
	if recTrends.Code != http.StatusOK || !strings.Contains(recTrends.Body.String(), "ek_ra8d2::blink") {
		t.Fatalf("GET /api/telemetry/trends = (%d, %s)", recTrends.Code, recTrends.Body.String())
	}

	// Costs API.
	recCosts := httptest.NewRecorder()
	h.ServeHTTP(recCosts, httptest.NewRequest(http.MethodGet, "/api/telemetry/costs?days=30", nil))
	if recCosts.Code != http.StatusOK || !strings.Contains(recCosts.Body.String(), "tier_utilization") {
		t.Fatalf("GET /api/telemetry/costs = (%d, %s)", recCosts.Code, recCosts.Body.String())
	}
}

func TestDashboardStaticTelemetryAssetsAndReadOnly(t *testing.T) {
	h, err := NewHandler(&fakeTelemetryDashboardStore{}, Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/", "Commit Telemetry"},
		{"/telemetry.css", ".telemetry-chart-svg"},
		{"/telemetry.js", "renderLineChart"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("GET %s = (%d, missing %q)", tc.path, rec.Code, tc.want)
		}
	}
	recPost := httptest.NewRecorder()
	h.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, "/api/telemetry/trends", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/telemetry/trends = %d, want 405", recPost.Code)
	}
}
