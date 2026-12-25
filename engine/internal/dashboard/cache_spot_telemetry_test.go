// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

type stubSpotStore struct {
	active []store.DashboardVM
	recent []store.DashboardVM
}

func (s *stubSpotStore) ListDashboardActiveVMs(_ context.Context) ([]store.DashboardVM, error) {
	return s.active, nil
}

func (s *stubSpotStore) ListDashboardRecentCompletedVMs(_ context.Context, _ int) ([]store.DashboardVM, error) {
	return s.recent, nil
}

func (s *stubSpotStore) ListDashboardProviderStats(_ context.Context) ([]store.DashboardProviderStat, error) {
	return nil, nil
}

func TestCacheSavingsRollupAndEndpoint(t *testing.T) {
	now := time.Date(2026, 12, 25, 4, 40, 0, 0, time.UTC)
	dir := t.TempDir()
	metricsPath := filepath.Join(dir, "cache-metrics.json")
	snap := cache.MetricsSnapshot{
		Enabled:         true,
		Backend:         "azure-blob",
		Status:          "ok",
		Hits:            400,
		Misses:          100,
		HitRatePercent:  80.0,
		BytesDownloaded: 128 * 1024 * 1024, // 128 MiB compressed served
		StoredBytes:     2 * 1024 * 1024 * 1024,
		UpdatedAt:       now,
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal metrics: %v", err)
	}
	if err := os.WriteFile(metricsPath, raw, 0o600); err != nil {
		t.Fatalf("write metrics file: %v", err)
	}

	h, err := NewHandler(&stubSpotStore{}, Config{
		Now:              func() time.Time { return now },
		CacheMetricsFile: metricsPath,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/cache-savings", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/cache-savings status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got CacheSavingsOverview
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("decode cache-savings: %v", err)
	}
	if !got.Enabled || got.HitRatePercent != 80.0 || got.TotalHits != 400 {
		t.Fatalf("unexpected cache savings summary: %+v", got)
	}
	if got.EstimatedRawBytesSaved <= got.CompressedBytesServed {
		t.Fatalf("expected raw bytes saved > compressed bytes served, got %+v", got)
	}
	if got.EstimatedBuildMinutesSaved <= 0 {
		t.Fatalf("expected positive build minutes saved, got %+v", got)
	}
	if len(got.Layers) != 4 {
		t.Fatalf("expected 4 cache layers (L0..L3), got %d", len(got.Layers))
	}
}

func TestSpotRecoveryTelemetryAndEvictionSpikeAlert(t *testing.T) {
	now := time.Date(2026, 12, 25, 4, 45, 0, 0, time.UTC)
	end1 := now.Add(-10 * time.Minute)
	end2 := now.Add(-5 * time.Minute)
	end3 := now.Add(-3 * time.Minute)
	end4 := now.Add(-1 * time.Minute)

	st := &stubSpotStore{
		recent: []store.DashboardVM{
			{
				ID:            "az-evict-1",
				Provider:      "azure",
				Repository:    "bsikar/ra8-firmware",
				State:         "evicted",
				WorkflowRunID: 1001,
				JobID:         "eil-d2",
				CreatedAt:     now.Add(-14 * time.Minute),
				EndedAt:       &end1,
			},
			{
				ID:            "pve-rec-1",
				Provider:      "proxmox",
				Repository:    "bsikar/ra8-firmware",
				State:         "released",
				WorkflowRunID: 1001,
				JobID:         "eil-d2",
				CreatedAt:     end1.Add(45 * time.Second),
				EndedAt:       &end3,
			},
			{
				ID:            "az-evict-2",
				Provider:      "azure",
				Repository:    "bsikar/ra8-emulator",
				State:         "preempted",
				WorkflowRunID: 1002,
				JobID:         "host-tests",
				CreatedAt:     now.Add(-8 * time.Minute),
				EndedAt:       &end2,
			},
			{
				ID:            "az-rec-2",
				Provider:      "azure",
				Repository:    "bsikar/ra8-emulator",
				State:         "released",
				WorkflowRunID: 1002,
				JobID:         "host-tests",
				CreatedAt:     end2.Add(75 * time.Second),
				EndedAt:       &end4,
			},
			{
				ID:            "az-ok-3",
				Provider:      "azure",
				Repository:    "bsikar/ra8-firmware",
				State:         "released",
				WorkflowRunID: 1003,
				JobID:         "arm-build",
				CreatedAt:     now.Add(-12 * time.Minute),
				EndedAt:       &end3,
			},
		},
	}

	h, err := NewHandler(st, Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	// Verify /api/spot-recovery endpoint.
	req := httptest.NewRequest(http.MethodGet, "/api/spot-recovery", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/spot-recovery status=%d", rec.Code)
	}
	var sr SpotRecoveryOverview
	if err := json.NewDecoder(rec.Body).Decode(&sr); err != nil {
		t.Fatalf("decode spot-recovery: %v", err)
	}
	if sr.AzureObservedVMs != 4 || sr.InterruptedCount != 2 || sr.RecoveredCount != 2 || sr.OverflowFallbackCount != 1 {
		t.Fatalf("unexpected spot recovery metrics: %+v", sr)
	}
	if sr.AvgRecoverySeconds != 60.0 || sr.MaxRecoverySeconds != 75.0 || sr.Status != "elevated" {
		t.Fatalf("unexpected recovery timing/status: %+v", sr)
	}

	// Verify /api/overview includes SpotRecovery and emits azure_spot_eviction_spike alert.
	ovReq := httptest.NewRequest(http.MethodGet, "/api/overview", nil)
	ovRec := httptest.NewRecorder()
	h.ServeHTTP(ovRec, ovReq)
	var ov Overview
	if err := json.NewDecoder(ovRec.Body).Decode(&ov); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if ov.SpotRecovery == nil || ov.SpotRecovery.RecoveredCount != 2 {
		t.Fatalf("expected SpotRecovery on overview, got %+v", ov.SpotRecovery)
	}
	sawSpike := false
	for _, a := range ov.Alerts {
		if a.Category == "azure_spot_eviction_spike" && a.Severity == "warning" {
			sawSpike = true
		}
	}
	if !sawSpike {
		t.Fatalf("expected azure_spot_eviction_spike alert, got %+v", ov.Alerts)
	}
}
