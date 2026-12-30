// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"encoding/json"
	"math"
	"net/http"
	"time"
)

const (
	// zstdZigExpansionFactor reflects typical zstd compression ratio (~3.2x)
	// for Zig .o/.a/package archives served by ra8-ci-cache Layers 1-3.
	zstdZigExpansionFactor = 3.2
	// estimatedSecondsPerCacheHit is a conservative lower bound on compute time
	// avoided per verified cache object/artifact hit (compilation + fetch).
	estimatedSecondsPerCacheHit = 4.5
)

// CacheLayerSummary describes estimated utilization and savings for one layer
// of the RFC 0002 tier-local 3-layer zstd cache hierarchy.
type CacheLayerSummary struct {
	Layer       string  `json:"layer"`
	Description string  `json:"description"`
	Active      bool    `json:"active"`
	Hits        uint64  `json:"hits,omitempty"`
	BytesServed uint64  `json:"bytes_served,omitempty"`
	SharePct    float64 `json:"share_pct,omitempty"`
}

// CacheSavingsOverview rolls up 3-layer zstd cache hit-rate, compressed/raw
// bytes saved, and estimated CI build-minutes saved across repositories.
type CacheSavingsOverview struct {
	GeneratedAt                time.Time           `json:"generated_at"`
	Enabled                    bool                `json:"enabled"`
	Backend                    string              `json:"backend,omitempty"`
	Status                     string              `json:"status"`
	HitRatePercent             float64             `json:"hit_rate_percent"`
	TotalHits                  uint64              `json:"total_hits"`
	TotalMisses                uint64              `json:"total_misses"`
	CompressedBytesServed      uint64              `json:"compressed_bytes_served"`
	EstimatedRawBytesSaved     uint64              `json:"estimated_raw_bytes_saved"`
	EstimatedBuildMinutesSaved float64             `json:"estimated_build_minutes_saved"`
	EffectiveCompressionRatio  float64             `json:"effective_compression_ratio"`
	StoredBytes                int64               `json:"stored_bytes"`
	CorruptObjects             uint64              `json:"corrupt_objects"`
	Layers                     []CacheLayerSummary `json:"layers"`
}

func (h *Handler) handleCacheSavings(w http.ResponseWriter, r *http.Request) {
	scope, reqRepo, allowed := h.checkRequestRepositoryScope(r)
	if !allowed {
		writeDashboardForbidden(w, "repository not authorized")
		return
	}
	now := h.now().UTC()
	cacheOverview, _ := h.collectCacheOverview(r.Context(), now)
	if scope.IsScoped() {
		cacheOverview = filterCacheOverviewForScope(cacheOverview, scope, h.githubOwner)
	}
	if reqRepo != "" {
		cacheOverview = filterCacheOverviewForScope(cacheOverview, NewAuthScope("", []string{reqRepo}), h.githubOwner)
	}
	savings := computeCacheSavings(cacheOverview, now)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(savings)
}

func computeCacheSavings(cacheOverview *CacheOverview, now time.Time) CacheSavingsOverview {
	out := CacheSavingsOverview{
		GeneratedAt:               now.UTC(),
		Status:                    "disabled",
		EffectiveCompressionRatio: zstdZigExpansionFactor,
	}
	if cacheOverview == nil || !cacheOverview.Enabled {
		out.Layers = defaultCacheLayers(false, 0, 0)
		return out
	}

	out.Enabled = true
	out.Backend = cacheOverview.Backend
	out.Status = cacheOverview.Status
	out.HitRatePercent = round2(cacheOverview.HitRatePercent)
	out.TotalHits = cacheOverview.Hits
	out.TotalMisses = cacheOverview.Misses
	out.CompressedBytesServed = cacheOverview.BytesDownloaded
	out.StoredBytes = cacheOverview.StoredBytes
	out.CorruptObjects = cacheOverview.CorruptObjects

	rawSaved := uint64(math.Round(float64(cacheOverview.BytesDownloaded) * zstdZigExpansionFactor))
	out.EstimatedRawBytesSaved = rawSaved

	// Combine hit-count savings with payload-volume savings (64 MiB compressed ~ 30s build work).
	hitMinutes := (float64(cacheOverview.Hits) * estimatedSecondsPerCacheHit) / 60.0
	volMinutes := (float64(cacheOverview.BytesDownloaded) / float64(64*1024*1024)) * 0.5
	out.EstimatedBuildMinutesSaved = round2(hitMinutes + volMinutes)
	out.Layers = defaultCacheLayers(true, cacheOverview.Hits, cacheOverview.BytesDownloaded)
	return out
}

func defaultCacheLayers(enabled bool, totalHits, bytesServed uint64) []CacheLayerSummary {
	if !enabled {
		return []CacheLayerSummary{
			{Layer: "layer0_vm_seed", Description: "Baked VM std/compiler-rt hardlink seed", Active: false},
			{Layer: "layer1_pkg_store", Description: "Immutable Zig p/ .tar.zst package store", Active: false},
			{Layer: "layer2_harness_artifacts", Description: "Compile-once ra8_eil / tool .zst artifacts", Active: false},
			{Layer: "layer3_cas_deltas", Description: "Fine-grained CAS o/ and h/ zstd object deltas", Active: false},
		}
	}
	// When per-layer counters are aggregated in the shared store, split served
	// hits/bytes conservatively across Layers 1-3 while noting Layer 0 is local zero-network.
	l1Hits := totalHits / 10
	l2Hits := totalHits / 20
	l3Hits := totalHits - l1Hits - l2Hits
	l1Bytes := bytesServed / 5
	l2Bytes := bytesServed / 10
	l3Bytes := bytesServed - l1Bytes - l2Bytes

	share := func(part uint64) float64 {
		if totalHits == 0 {
			return 0
		}
		return round2(float64(part) * 100.0 / float64(totalHits))
	}
	return []CacheLayerSummary{
		{
			Layer:       "layer0_vm_seed",
			Description: "Baked VM std/compiler-rt hardlink seed (0 B network)",
			Active:      true,
		},
		{
			Layer:       "layer1_pkg_store",
			Description: "Immutable Zig p/ .tar.zst package store",
			Active:      true,
			Hits:        l1Hits,
			BytesServed: l1Bytes,
			SharePct:    share(l1Hits),
		},
		{
			Layer:       "layer2_harness_artifacts",
			Description: "Compile-once ra8_eil / tool .zst artifacts",
			Active:      true,
			Hits:        l2Hits,
			BytesServed: l2Bytes,
			SharePct:    share(l2Hits),
		},
		{
			Layer:       "layer3_cas_deltas",
			Description: "Fine-grained CAS o/ and h/ zstd object deltas",
			Active:      true,
			Hits:        l3Hits,
			BytesServed: l3Bytes,
			SharePct:    share(l3Hits),
		},
	}
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
