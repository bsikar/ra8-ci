// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/cache"
)

type cacheProbeConfig struct {
	metricsFile string
	metricsURL  string
	tokenFile   string
	caFile      string
}

func (c cacheProbeConfig) enabled() bool {
	return c.metricsFile != "" || c.metricsURL != ""
}

func (h *Handler) collectCacheOverview(ctx context.Context, now time.Time) (*CacheOverview, []AlertItem) {
	if !h.cacheCfg.enabled() {
		return nil, nil
	}
	var snap cache.MetricsSnapshot
	var err error
	if h.cacheCfg.metricsURL != "" {
		snap, err = h.fetchCacheMetricsURL(ctx)
	}
	if (err != nil || h.cacheCfg.metricsURL == "") && h.cacheCfg.metricsFile != "" {
		var fileSnap cache.MetricsSnapshot
		var fileErr error
		fileSnap, fileErr = readCacheMetricsFile(h.cacheCfg.metricsFile)
		if fileErr == nil {
			snap = fileSnap
			err = nil
		} else if err == nil {
			err = fileErr
		}
	}
	if err != nil {
		ov := &CacheOverview{
			Enabled: true,
			Status:  "offline",
		}
		alerts := []AlertItem{{
			Severity: "warning",
			Category: "cache_offline",
			Message:  fmt.Sprintf("Zig build cache metrics unavailable (builds continue fail-open): %v", err),
		}}
		return ov, alerts
	}

	ov := &CacheOverview{
		Enabled:            true,
		Backend:            snap.Backend,
		Status:             snap.Status,
		Hits:               snap.Hits,
		Misses:             snap.Misses,
		HitRatePercent:     snap.HitRatePercent,
		Puts:               snap.Puts,
		Evictions:          snap.Evictions,
		CorruptObjects:     snap.CorruptObjects,
		BytesDownloaded:    snap.BytesDownloaded,
		BytesUploaded:      snap.BytesUploaded,
		StoredBytes:        snap.StoredBytes,
		MaxBytes:           snap.MaxBytes,
		UtilizationPercent: snap.UtilizationPercent,
		ObjectCount:        snap.ObjectCount,
		UpdatedAt:          snap.UpdatedAt,
	}
	if ov.Status == "" {
		ov.Status = "ok"
	}
	for _, r := range snap.Repositories {
		ov.Repositories = append(ov.Repositories, CacheRepoOverview{
			Repository:      r.Repository,
			Hits:            r.Hits,
			Misses:          r.Misses,
			HitRatePercent:  r.HitRatePercent,
			Puts:            r.Puts,
			Evictions:       r.Evictions,
			CorruptObjects:  r.CorruptObjects,
			BytesDownloaded: r.BytesDownloaded,
			BytesUploaded:   r.BytesUploaded,
			StoredBytes:     r.StoredBytes,
			ObjectCount:     r.ObjectCount,
		})
	}
	var alerts []AlertItem
	if snap.CorruptObjects > 0 {
		alerts = append(alerts, AlertItem{
			Severity: "warning",
			Category: "cache_integrity",
			Message:  fmt.Sprintf("Zig build cache quarantined %d corrupt object(s) and failed open cleanly", snap.CorruptObjects),
		})
	}
	if !snap.UpdatedAt.IsZero() && now.Sub(snap.UpdatedAt) > 10*time.Minute && h.cacheCfg.metricsURL == "" {
		ov.Status = "stale"
		alerts = append(alerts, AlertItem{
			Severity: "warning",
			Category: "cache_stale",
			Message:  "Zig build cache metrics snapshot has not updated in over 10 minutes",
		})
	}
	return ov, alerts
}

func readCacheMetricsFile(path string) (cache.MetricsSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return cache.MetricsSnapshot{}, err
	}
	var snap cache.MetricsSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return cache.MetricsSnapshot{}, err
	}
	return snap, nil
}

func (h *Handler) getOrInitCacheClient() (*cache.Client, error) {
	h.cacheClientMu.Lock()
	defer h.cacheClientMu.Unlock()
	if h.cacheClient != nil {
		return h.cacheClient, nil
	}
	base := strings.TrimSuffix(strings.TrimRight(h.cacheCfg.metricsURL, "/"), "/v1/cache/metrics")
	client, err := cache.NewClient(cache.ClientConfig{
		BaseURL:        base,
		TokenFile:      h.cacheCfg.tokenFile,
		CAFile:         h.cacheCfg.caFile,
		RequestTimeout: 2 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	h.cacheClient = client
	return client, nil
}

func (h *Handler) fetchCacheMetricsURL(ctx context.Context) (cache.MetricsSnapshot, error) {
	if h.cacheCfg.tokenFile != "" || h.cacheCfg.caFile != "" {
		client, err := h.getOrInitCacheClient()
		if err != nil {
			return cache.MetricsSnapshot{}, err
		}
		return client.GetMetrics(ctx)
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, h.cacheCfg.metricsURL, nil)
	if err != nil {
		return cache.MetricsSnapshot{}, err
	}
	httpClient := h.cacheHTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return cache.MetricsSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return cache.MetricsSnapshot{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var snap cache.MetricsSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&snap); err != nil {
		return cache.MetricsSnapshot{}, err
	}
	return snap, nil
}
