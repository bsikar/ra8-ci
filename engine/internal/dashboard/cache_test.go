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
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
)

func TestDashboardOverviewIncludesCacheMetricsAndFailOpenAlerts(t *testing.T) {
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)
	metricsPath := filepath.Join(t.TempDir(), "cache-metrics.json")
	snap := cache.MetricsSnapshot{
		Enabled:            true,
		Backend:            "s3",
		Status:             "ok",
		Hits:               18,
		Misses:             2,
		HitRatePercent:     90.0,
		Puts:               3,
		Evictions:          1,
		CorruptObjects:     0,
		BytesDownloaded:    512 << 20,
		BytesUploaded:      128 << 20,
		StoredBytes:        2 << 30,
		MaxBytes:           20 << 30,
		UtilizationPercent: 10.0,
		ObjectCount:        42,
		UpdatedAt:          now.Add(-1 * time.Minute),
		Repositories: []cache.RepoMetrics{
			{
				Repository:      "bsikar/ra8-firmware",
				Hits:            12,
				Misses:          1,
				HitRatePercent:  92.31,
				StoredBytes:     1 << 30,
				ObjectCount:     24,
				BytesDownloaded: 300 << 20,
			},
		},
	}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(metricsPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	h, err := NewHandler(&fakeStoreReader{}, Config{
		CacheMetricsFile: metricsPath,
		Now:              func() time.Time { return now },
	})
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
	if ov.Cache == nil || !ov.Cache.Enabled || ov.Cache.HitRatePercent != 90.0 || len(ov.Cache.Repositories) != 1 {
		t.Fatalf("unexpected cache overview: %+v", ov.Cache)
	}

	// Corrupt object count > 0 raises a warning alert while keeping overview 200 OK.
	snap.CorruptObjects = 2
	rawCorrupt, _ := json.Marshal(snap)
	_ = os.WriteFile(metricsPath, rawCorrupt, 0o644)
	ov2, err := h.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundIntegrity := false
	for _, a := range ov2.Alerts {
		if a.Category == "cache_integrity" {
			foundIntegrity = true
		}
	}
	if !foundIntegrity {
		t.Fatalf("expected cache_integrity alert, got %+v", ov2.Alerts)
	}

	// Unreachable metrics URL without fallback file raises cache_offline alert and keeps overview 200 OK.
	closedSrv := httptest.NewServer(http.NotFoundHandler())
	closedURL := closedSrv.URL
	closedSrv.Close()
	hOff, err := NewHandler(&fakeStoreReader{}, Config{
		CacheMetricsURL: closedURL + "/v1/cache/metrics",
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ov3, err := hOff.BuildOverview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if ov3.Cache == nil || ov3.Cache.Status != "offline" {
		t.Fatalf("expected offline cache overview, got %+v", ov3.Cache)
	}
	foundOffline := false
	for _, a := range ov3.Alerts {
		if a.Category == "cache_offline" {
			foundOffline = true
		}
	}
	if !foundOffline {
		t.Fatalf("expected cache_offline alert, got %+v", ov3.Alerts)
	}
}

func TestDashboardOverviewReusesCacheClientUnderConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	tokenPath := filepath.Join(t.TempDir(), "cache.token")
	if err := os.WriteFile(tokenPath, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cache/metrics" || r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cache.MetricsSnapshot{
			Enabled: true,
			Backend: "local",
			Status:  "ok",
			Hits:    7,
			Misses:  3,
		})
	}))
	defer srv.Close()

	h, err := NewHandler(&fakeStoreReader{}, Config{
		CacheMetricsURL:   srv.URL + "/v1/cache/metrics",
		CacheMetricsToken: tokenPath,
		Now:               func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ov, bErr := h.BuildOverview(context.Background())
			if bErr != nil {
				t.Errorf("BuildOverview error = %v", bErr)
				return
			}
			if ov.Cache == nil || ov.Cache.Status != "ok" || ov.Cache.Hits != 7 {
				t.Errorf("unexpected cache overview: %+v", ov.Cache)
			}
		}()
	}
	wg.Wait()
	if h.cacheClient == nil {
		t.Fatal("expected cached cache.Client to be initialized and reused")
	}
}
