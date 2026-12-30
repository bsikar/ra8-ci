// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
)

// telemetryStoreReader is optionally implemented by stores that persist
// commit-by-commit telemetry and per-PR cloud cost analytics.
type telemetryStoreReader interface {
	QueryTelemetryTrends(ctx context.Context, q store.TelemetryTrendQuery) (store.TelemetryTrendsResult, error)
	QueryTelemetryCosts(ctx context.Context, q store.TelemetryCostQuery) (store.TelemetryCostsResult, error)
}

func (h *Handler) handleTelemetryTrends(w http.ResponseWriter, r *http.Request) {
	scope, reqRepo, allowed := h.checkRequestRepositoryScope(r)
	if !allowed {
		writeDashboardForbidden(w, "repository not authorized")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	q := r.URL.Query()
	days := parseQueryIntBounded(q.Get("days"), 30, 1, 365)
	limit := parseQueryIntBounded(q.Get("limit"), 200, 1, 500)

	reader, ok := h.store.(telemetryStoreReader)
	if !ok {
		_ = json.NewEncoder(w).Encode(store.TelemetryTrendsResult{
			Points:  []telemetry.Point{},
			Rollups: []store.TelemetryDailyRollup{},
			Targets: []store.TelemetryTargetRef{},
			Alerts:  []telemetry.RegressionAlert{},
		})
		return
	}
	res, err := h.queryScopedTelemetryTrends(r.Context(), reader, store.TelemetryTrendQuery{
		Repository: reqRepo,
		Branch:     strings.TrimSpace(q.Get("branch")),
		Source:     strings.TrimSpace(q.Get("source")),
		Target:     strings.TrimSpace(q.Get("target")),
		Since:      h.now().Add(-time.Duration(days) * 24 * time.Hour),
		Limit:      limit,
	}, scope)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "telemetry trends unavailable"})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (h *Handler) handleTelemetryCosts(w http.ResponseWriter, r *http.Request) {
	scope, reqRepo, allowed := h.checkRequestRepositoryScope(r)
	if !allowed {
		writeDashboardForbidden(w, "repository not authorized")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	q := r.URL.Query()
	days := parseQueryIntBounded(q.Get("days"), 30, 1, 365)
	limit := parseQueryIntBounded(q.Get("limit"), 50, 1, 200)

	reader, ok := h.store.(telemetryStoreReader)
	if !ok {
		_ = json.NewEncoder(w).Encode(store.TelemetryCostsResult{
			PRCosts:         []store.PRCostSummary{},
			TierUtilization: []store.TierUtilizationStat{},
		})
		return
	}
	res, err := h.queryScopedTelemetryCosts(r.Context(), reader, store.TelemetryCostQuery{
		Repository: reqRepo,
		Since:      h.now().Add(-time.Duration(days) * 24 * time.Hour),
		Limit:      limit,
	}, scope)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "telemetry costs unavailable"})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (h *Handler) queryScopedTelemetryTrends(
	ctx context.Context,
	reader telemetryStoreReader,
	q store.TelemetryTrendQuery,
	scope AuthScope,
) (store.TelemetryTrendsResult, error) {
	if !scope.IsScoped() {
		return reader.QueryTelemetryTrends(ctx, q)
	}
	var reposToQuery []string
	if strings.TrimSpace(q.Repository) != "" {
		reposToQuery = []string{strings.TrimSpace(q.Repository)}
	} else {
		reposToQuery = scope.Repositories
	}

	merged := store.TelemetryTrendsResult{
		Points:  []telemetry.Point{},
		Rollups: []store.TelemetryDailyRollup{},
		Targets: []store.TelemetryTargetRef{},
		Alerts:  []telemetry.RegressionAlert{},
	}
	seenPts := make(map[string]struct{})
	seenRollups := make(map[string]struct{})
	seenTargets := make(map[string]struct{})
	seenAlerts := make(map[string]struct{})

	allowedForItem := func(repo string) bool {
		if !scope.AllowsRepo(repo, h.githubOwner) {
			return false
		}
		if reqRepo := strings.TrimSpace(q.Repository); reqRepo != "" {
			return NewAuthScope("", []string{reqRepo}).AllowsRepo(repo, h.githubOwner)
		}
		return true
	}

	for _, repo := range reposToQuery {
		subQ := q
		subQ.Repository = repo
		res, err := reader.QueryTelemetryTrends(ctx, subQ)
		if err != nil {
			return store.TelemetryTrendsResult{}, err
		}
		for _, pt := range res.Points {
			if !allowedForItem(pt.Repository) {
				continue
			}
			key := pt.ID
			if key == "" {
				key = fmt.Sprintf("%s|%s|%s|%s|%d|%d", pt.Repository, pt.CommitSHA, pt.Source, pt.Target, pt.CommitTimestamp.UnixNano(), pt.RecordedAt.UnixNano())
			}
			if _, dup := seenPts[key]; dup {
				continue
			}
			seenPts[key] = struct{}{}
			merged.Points = append(merged.Points, pt)
		}
		for _, r := range res.Rollups {
			if !allowedForItem(r.Repository) {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s|%s|%s", r.BucketDate, r.Repository, r.Branch, r.Source, r.Target)
			if _, dup := seenRollups[key]; dup {
				continue
			}
			seenRollups[key] = struct{}{}
			merged.Rollups = append(merged.Rollups, r)
		}
		for _, t := range res.Targets {
			if !allowedForItem(t.Repository) {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s", t.Repository, t.Source, t.Target)
			if _, dup := seenTargets[key]; dup {
				continue
			}
			seenTargets[key] = struct{}{}
			merged.Targets = append(merged.Targets, t)
		}
		for _, a := range res.Alerts {
			if !allowedForItem(a.Repository) {
				continue
			}
			key := fmt.Sprintf("%s|%s|%s|%s|%s", a.Repository, a.Target, a.Metric, a.CommitSHA, a.Message)
			if _, dup := seenAlerts[key]; dup {
				continue
			}
			seenAlerts[key] = struct{}{}
			merged.Alerts = append(merged.Alerts, a)
		}
	}

	sort.Slice(merged.Points, func(i, j int) bool {
		if !merged.Points[i].CommitTimestamp.Equal(merged.Points[j].CommitTimestamp) {
			return merged.Points[i].CommitTimestamp.Before(merged.Points[j].CommitTimestamp)
		}
		return merged.Points[i].RecordedAt.Before(merged.Points[j].RecordedAt)
	})
	if q.Limit > 0 && len(merged.Points) > q.Limit {
		merged.Points = merged.Points[len(merged.Points)-q.Limit:]
	}
	sort.Slice(merged.Targets, func(i, j int) bool {
		if merged.Targets[i].Repository != merged.Targets[j].Repository {
			return merged.Targets[i].Repository < merged.Targets[j].Repository
		}
		if merged.Targets[i].Source != merged.Targets[j].Source {
			return merged.Targets[i].Source < merged.Targets[j].Source
		}
		return merged.Targets[i].Target < merged.Targets[j].Target
	})
	return merged, nil
}

func (h *Handler) queryScopedTelemetryCosts(
	ctx context.Context,
	reader telemetryStoreReader,
	q store.TelemetryCostQuery,
	scope AuthScope,
) (store.TelemetryCostsResult, error) {
	if !scope.IsScoped() {
		return reader.QueryTelemetryCosts(ctx, q)
	}
	var reposToQuery []string
	if strings.TrimSpace(q.Repository) != "" {
		reposToQuery = []string{strings.TrimSpace(q.Repository)}
	} else {
		reposToQuery = scope.Repositories
	}

	allowedForItem := func(repo string) bool {
		if !scope.AllowsRepo(repo, h.githubOwner) {
			return false
		}
		if reqRepo := strings.TrimSpace(q.Repository); reqRepo != "" {
			return NewAuthScope("", []string{reqRepo}).AllowsRepo(repo, h.githubOwner)
		}
		return true
	}

	seenPR := make(map[string]struct{})
	prCosts := make([]store.PRCostSummary, 0)
	tierByKey := make(map[string]*store.TierUtilizationStat)
	filteredOutAny := false

	for _, repo := range reposToQuery {
		subQ := q
		subQ.Repository = repo
		res, err := reader.QueryTelemetryCosts(ctx, subQ)
		if err != nil {
			return store.TelemetryCostsResult{}, err
		}
		repoFilteredOut := false
		for _, pr := range res.PRCosts {
			if !allowedForItem(pr.Repository) {
				repoFilteredOut = true
				filteredOutAny = true
				continue
			}
			key := fmt.Sprintf("%s#%d", pr.Repository, pr.PRNumber)
			if _, dup := seenPR[key]; dup {
				continue
			}
			seenPR[key] = struct{}{}
			prCosts = append(prCosts, pr)
		}
		if !repoFilteredOut {
			for _, t := range res.TierUtilization {
				tKey := fmt.Sprintf("%d|%s", t.Tier, t.Provider)
				agg, ok := tierByKey[tKey]
				if !ok {
					cp := t
					tierByKey[tKey] = &cp
				} else {
					agg.VMRuns += t.VMRuns
					agg.DurationSeconds += t.DurationSeconds
					agg.TotalCostUSD += t.TotalCostUSD
				}
			}
		}
	}

	sort.Slice(prCosts, func(i, j int) bool {
		if prCosts[i].TotalCostUSD != prCosts[j].TotalCostUSD {
			return prCosts[i].TotalCostUSD > prCosts[j].TotalCostUSD
		}
		if prCosts[i].Repository != prCosts[j].Repository {
			return prCosts[i].Repository < prCosts[j].Repository
		}
		return prCosts[i].PRNumber > prCosts[j].PRNumber
	})
	if q.Limit > 0 && len(prCosts) > q.Limit {
		prCosts = prCosts[:q.Limit]
	}

	var totalCost float64
	for _, pr := range prCosts {
		totalCost += pr.TotalCostUSD
	}
	var avgCost float64
	if len(prCosts) > 0 {
		avgCost = math.Round((totalCost/float64(len(prCosts)))*1e6) / 1e6
	}
	totalCost = math.Round(totalCost*1e6) / 1e6

	tierUtil := make([]store.TierUtilizationStat, 0, len(tierByKey))
	if !filteredOutAny {
		var totalRuns int
		for _, t := range tierByKey {
			totalRuns += t.VMRuns
		}
		for _, t := range tierByKey {
			if totalRuns > 0 {
				t.UtilizationPct = math.Round((float64(t.VMRuns)*100.0/float64(totalRuns))*100) / 100
			} else {
				t.UtilizationPct = 0
			}
			t.TotalCostUSD = math.Round(t.TotalCostUSD*1e6) / 1e6
			tierUtil = append(tierUtil, *t)
		}
		sort.Slice(tierUtil, func(i, j int) bool {
			if tierUtil[i].Tier != tierUtil[j].Tier {
				return tierUtil[i].Tier < tierUtil[j].Tier
			}
			return tierUtil[i].Provider < tierUtil[j].Provider
		})
	} else {
		// Fallback when underlying store ignored Repository filter: derive provider
		// spend solely from authorized PRCostSummary rows so no unauthorized tier
		// utilization can leak.
		byProv := make(map[string]float64)
		for _, pr := range prCosts {
			for prov, cost := range pr.ProviderCosts {
				byProv[prov] += cost
			}
		}
		provNames := make([]string, 0, len(byProv))
		for p := range byProv {
			provNames = append(provNames, p)
		}
		sort.Strings(provNames)
		for i, p := range provNames {
			tierUtil = append(tierUtil, store.TierUtilizationStat{
				Tier:         i + 1,
				Provider:     p,
				TotalCostUSD: math.Round(byProv[p]*1e6) / 1e6,
			})
		}
	}

	return store.TelemetryCostsResult{
		PRCosts:         prCosts,
		TierUtilization: tierUtil,
		TotalCostUSD:    totalCost,
		AvgCostPerPRUSD: avgCost,
	}, nil
}

func (h *Handler) appendTelemetryAlerts(ctx context.Context, alerts *[]AlertItem) {
	reader, ok := h.store.(telemetryStoreReader)
	if !ok {
		return
	}
	scope, _ := AuthScopeFromContext(ctx)
	res, err := h.queryScopedTelemetryTrends(ctx, reader, store.TelemetryTrendQuery{
		Since: h.now().Add(-14 * 24 * time.Hour),
		Limit: 200,
	}, scope)
	if err != nil {
		return
	}
	for _, a := range res.Alerts {
		sev := "warning"
		if strings.EqualFold(strings.TrimSpace(a.Severity), "danger") ||
			strings.EqualFold(strings.TrimSpace(a.Severity), "critical") {
			sev = "critical"
		}
		*alerts = append(*alerts, AlertItem{
			Severity:   sev,
			Category:   "telemetry_regression_" + a.Metric,
			Repository: a.Repository,
			Message:    a.Message,
		})
	}
}

func parseQueryIntBounded(raw string, def, minVal, maxVal int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < minVal || v > maxVal {
		return def
	}
	return v
}
