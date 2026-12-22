// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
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
	res, err := reader.QueryTelemetryTrends(r.Context(), store.TelemetryTrendQuery{
		Repository: strings.TrimSpace(q.Get("repository")),
		Branch:     strings.TrimSpace(q.Get("branch")),
		Source:     strings.TrimSpace(q.Get("source")),
		Target:     strings.TrimSpace(q.Get("target")),
		Since:      h.now().Add(-time.Duration(days) * 24 * time.Hour),
		Limit:      limit,
	})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "telemetry trends unavailable"})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (h *Handler) handleTelemetryCosts(w http.ResponseWriter, r *http.Request) {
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
	res, err := reader.QueryTelemetryCosts(r.Context(), store.TelemetryCostQuery{
		Repository: strings.TrimSpace(q.Get("repository")),
		Since:      h.now().Add(-time.Duration(days) * 24 * time.Hour),
		Limit:      limit,
	})
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "telemetry costs unavailable"})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (h *Handler) appendTelemetryAlerts(ctx context.Context, alerts *[]AlertItem) {
	reader, ok := h.store.(telemetryStoreReader)
	if !ok {
		return
	}
	res, err := reader.QueryTelemetryTrends(ctx, store.TelemetryTrendQuery{
		Since: h.now().Add(-14 * 24 * time.Hour),
		Limit: 200,
	})
	if err != nil {
		return
	}
	for _, a := range res.Alerts {
		sev := "warn"
		if a.Severity == "danger" {
			sev = "danger"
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
