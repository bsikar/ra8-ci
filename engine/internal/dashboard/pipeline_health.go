// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

const (
	targetEILHarnessBuild = "eil-harness-build"
	targetEmuCLICanary    = "emu-cli-canary"
)

// PipelineTargetHealth summarizes 14-day telemetry health for a tracked RFC 0002
// CI verification stage (compile-once eil-harness-build or emu-cli-canary).
type PipelineTargetHealth struct {
	Target           string     `json:"target"`
	Status           string     `json:"status"` // healthy | regression | no_data
	LatestCommit     string     `json:"latest_commit,omitempty"`
	LatestBranch     string     `json:"latest_branch,omitempty"`
	LatestProvider   string     `json:"latest_provider,omitempty"`
	LatestDurationMS int64      `json:"latest_duration_ms,omitempty"`
	AvgDurationMS    int64      `json:"avg_duration_ms,omitempty"`
	SampleCount14d   int        `json:"sample_count_14d"`
	RegressionCount  int        `json:"regression_count"`
	CacheHitRatePct  *float64   `json:"cache_hit_rate_pct,omitempty"`
	LatestRecordedAt *time.Time `json:"latest_recorded_at,omitempty"`
}

// PipelineHealthOverview combines RFC 0002 EIL harness / CLI canary status with
// optional hosted MCP endpoint health for read-only monitoring.
type PipelineHealthOverview struct {
	GeneratedAt  time.Time            `json:"generated_at"`
	EILHarness   PipelineTargetHealth `json:"eil_harness_build"`
	EmuCLICanary PipelineTargetHealth `json:"emu_cli_canary"`
	MCP          *MCPHealthOverview   `json:"mcp,omitempty"`
}

func (h *Handler) handlePipelineHealth(w http.ResponseWriter, r *http.Request) {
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
	var mcpOverview *MCPHealthOverview
	if !scope.IsScoped() {
		mcpOverview, _ = h.collectMCPHealth(r.Context(), now)
	}
	ph, _ := h.collectPipelineHealth(r.Context(), now, cacheOverview, mcpOverview, reqRepo)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(ph)
}

func (h *Handler) collectPipelineHealth(
	ctx context.Context,
	now time.Time,
	cacheOverview *CacheOverview,
	mcpOverview *MCPHealthOverview,
	repoFilter string,
) (PipelineHealthOverview, []AlertItem) {
	out := PipelineHealthOverview{
		GeneratedAt:  now,
		EILHarness:   PipelineTargetHealth{Target: targetEILHarnessBuild, Status: "no_data"},
		EmuCLICanary: PipelineTargetHealth{Target: targetEmuCLICanary, Status: "no_data"},
		MCP:          mcpOverview,
	}
	if cacheOverview != nil && cacheOverview.Enabled && (cacheOverview.Hits+cacheOverview.Misses) > 0 {
		pct := cacheOverview.HitRatePercent
		out.EILHarness.CacheHitRatePct = &pct
	}

	reader, ok := h.store.(telemetryStoreReader)
	if !ok {
		return out, nil
	}

	scope, _ := AuthScopeFromContext(ctx)
	since := now.Add(-14 * 24 * time.Hour)
	var alerts []AlertItem

	if res, err := h.queryScopedTelemetryTrends(ctx, reader, store.TelemetryTrendQuery{
		Repository: strings.TrimSpace(repoFilter),
		Target:     targetEILHarnessBuild,
		Since:      since,
		Limit:      200,
	}, scope); err == nil {
		out.EILHarness = summarizePipelineTarget(targetEILHarnessBuild, res, out.EILHarness.CacheHitRatePct)
		if out.EILHarness.Status == "regression" {
			alerts = append(alerts, AlertItem{
				Severity: "warning",
				Category: "eil_harness_build_regression",
				Provider: out.EILHarness.LatestProvider,
				Message: fmt.Sprintf(
					"compile-once %s detected %d telemetry regression(s) over 14d (latest duration %dms)",
					targetEILHarnessBuild, out.EILHarness.RegressionCount, out.EILHarness.LatestDurationMS,
				),
			})
		}
	}

	if res, err := h.queryScopedTelemetryTrends(ctx, reader, store.TelemetryTrendQuery{
		Repository: strings.TrimSpace(repoFilter),
		Target:     targetEmuCLICanary,
		Since:      since,
		Limit:      200,
	}, scope); err == nil {
		out.EmuCLICanary = summarizePipelineTarget(targetEmuCLICanary, res, nil)
		if out.EmuCLICanary.Status == "regression" {
			alerts = append(alerts, AlertItem{
				Severity: "critical",
				Category: "emu_cli_canary_regression",
				Provider: out.EmuCLICanary.LatestProvider,
				Message: fmt.Sprintf(
					"%s compatibility canary flagged %d regression(s) over 14d (latest duration %dms)",
					targetEmuCLICanary, out.EmuCLICanary.RegressionCount, out.EmuCLICanary.LatestDurationMS,
				),
			})
		}
	}

	return out, alerts
}

func summarizePipelineTarget(target string, res store.TelemetryTrendsResult, cacheHitPct *float64) PipelineTargetHealth {
	th := PipelineTargetHealth{
		Target:          target,
		Status:          "no_data",
		CacheHitRatePct: cacheHitPct,
	}
	var matching []telemetry.Point
	for _, pt := range res.Points {
		if strings.EqualFold(strings.TrimSpace(pt.Target), target) {
			matching = append(matching, pt)
		}
	}
	if len(matching) == 0 {
		return th
	}

	var totalDur int64
	latest := matching[0]
	for _, pt := range matching {
		totalDur += pt.TestDurationMS
		if pt.RecordedAt.After(latest.RecordedAt) || (pt.RecordedAt.Equal(latest.RecordedAt) && pt.CommitTimestamp.After(latest.CommitTimestamp)) {
			latest = pt
		}
	}

	var regCount int
	for _, a := range res.Alerts {
		if strings.EqualFold(strings.TrimSpace(a.Target), target) {
			regCount++
		}
	}

	rec := latest.RecordedAt
	if rec.IsZero() {
		rec = latest.CommitTimestamp
	}
	th.SampleCount14d = len(matching)
	th.LatestCommit = latest.CommitSHA
	th.LatestBranch = latest.Branch
	th.LatestProvider = latest.Provider
	th.LatestDurationMS = latest.TestDurationMS
	th.AvgDurationMS = totalDur / int64(len(matching))
	th.RegressionCount = regCount
	if !rec.IsZero() {
		th.LatestRecordedAt = &rec
	}
	if regCount > 0 {
		th.Status = "regression"
	} else {
		th.Status = "healthy"
	}
	return th
}
