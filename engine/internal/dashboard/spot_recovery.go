// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package dashboard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

const (
	spotEvictionSpikeMinCount = 2
	spotEvictionSpikeRatePct  = 20.0
)

// SpotRecoveryOverview tracks Azure Spot VM interruptions/evictions and how
// quickly interrupted runs recovered via retry or overflow fallback tiers.
type SpotRecoveryOverview struct {
	GeneratedAt           time.Time `json:"generated_at"`
	Status                string    `json:"status"` // healthy | elevated | no_data
	AzureObservedVMs      int       `json:"azure_observed_vms"`
	InterruptedCount      int       `json:"interrupted_count"`
	RecoveredCount        int       `json:"recovered_count"`
	UnrecoveredCount      int       `json:"unrecovered_count"`
	OverflowFallbackCount int       `json:"overflow_fallback_count"`
	InterruptionRatePct   float64   `json:"interruption_rate_pct"`
	RecoveryRatePct       float64   `json:"recovery_rate_pct"`
	AvgRecoverySeconds    float64   `json:"avg_recovery_seconds"`
	MaxRecoverySeconds    float64   `json:"max_recovery_seconds"`
}

func (h *Handler) handleSpotRecovery(w http.ResponseWriter, r *http.Request) {
	now := h.now().UTC()
	activeRows, err := h.store.ListDashboardActiveVMs(r.Context())
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "spot recovery telemetry unavailable"})
		return
	}
	recentRows, err := h.store.ListDashboardRecentCompletedVMs(r.Context(), h.recentLimit)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "spot recovery telemetry unavailable"})
		return
	}
	rec, _ := computeSpotRecovery(activeRows, recentRows, now)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(rec)
}

func isAzureProvider(provider string) bool {
	p := strings.ToLower(strings.TrimSpace(provider))
	return p == "azure" || strings.HasPrefix(p, "azure-")
}

func isInterruptedAzureVM(row store.DashboardVM) bool {
	if !isAzureProvider(row.Provider) {
		return false
	}
	state := strings.ToLower(strings.TrimSpace(row.State))
	switch state {
	case "evicted", "preempted", "failed", "interrupted", "abandoned":
		return true
	}
	if row.UnknownOutcome && row.EndedAt != nil {
		return true
	}
	return row.CleanupRequested && !row.Claimed && row.EndedAt != nil
}

func jobRecoveryKey(row store.DashboardVM) string {
	repo := strings.TrimSpace(row.Repository)
	if row.WorkflowRunID > 0 && strings.TrimSpace(row.JobID) != "" {
		return fmt.Sprintf("%s|run:%d|job:%s", repo, row.WorkflowRunID, strings.TrimSpace(row.JobID))
	}
	if row.WorkflowRunID > 0 {
		return fmt.Sprintf("%s|run:%d", repo, row.WorkflowRunID)
	}
	if strings.TrimSpace(row.JobID) != "" {
		return fmt.Sprintf("%s|job:%s", repo, strings.TrimSpace(row.JobID))
	}
	return ""
}

func vmEndTime(row store.DashboardVM) time.Time {
	if row.EndedAt != nil && !row.EndedAt.IsZero() {
		return row.EndedAt.UTC()
	}
	if !row.UpdatedAt.IsZero() {
		return row.UpdatedAt.UTC()
	}
	return row.CreatedAt.UTC()
}

func computeSpotRecovery(activeRows, recentRows []store.DashboardVM, now time.Time) (SpotRecoveryOverview, []AlertItem) {
	out := SpotRecoveryOverview{
		GeneratedAt: now.UTC(),
		Status:      "no_data",
	}

	all := make([]store.DashboardVM, 0, len(activeRows)+len(recentRows))
	seenIDs := make(map[string]int, len(activeRows)+len(recentRows))
	// Deduplicate VMs that transition from active to completed between the two
	// queries, preferring the completed (recentRows) snapshot.
	for _, row := range recentRows {
		if id := strings.TrimSpace(row.ID); id != "" {
			if _, exists := seenIDs[id]; exists {
				continue
			}
			seenIDs[id] = len(all)
		}
		all = append(all, row)
	}
	for _, row := range activeRows {
		if id := strings.TrimSpace(row.ID); id != "" {
			if _, exists := seenIDs[id]; exists {
				continue
			}
			seenIDs[id] = len(all)
		}
		all = append(all, row)
	}

	byKey := make(map[string][]store.DashboardVM)
	var interrupted []store.DashboardVM

	for _, row := range all {
		if isAzureProvider(row.Provider) {
			out.AzureObservedVMs++
		}
		if key := jobRecoveryKey(row); key != "" {
			byKey[key] = append(byKey[key], row)
		}
		if isInterruptedAzureVM(row) {
			interrupted = append(interrupted, row)
		}
	}

	if out.AzureObservedVMs == 0 {
		return out, nil
	}

	out.InterruptedCount = len(interrupted)
	var totalRecSec, maxRecSec float64

	for _, victim := range interrupted {
		key := jobRecoveryKey(victim)
		if key == "" {
			continue
		}
		victimEnd := vmEndTime(victim)
		var bestReplacement *store.DashboardVM
		for i := range byKey[key] {
			cand := &byKey[key][i]
			if cand.ID == victim.ID || isInterruptedAzureVM(*cand) {
				continue
			}
			// Replacement must start at or after victim creation and either be active or cleanly released.
			if cand.CreatedAt.Before(victim.CreatedAt) {
				continue
			}
			candState := strings.ToLower(strings.TrimSpace(cand.State))
			if candState == "failed" || candState == "evicted" || candState == "preempted" ||
				candState == "interrupted" || candState == "abandoned" {
				continue
			}
			if (cand.UnknownOutcome && cand.EndedAt != nil) ||
				(cand.CleanupRequested && !cand.Claimed && cand.EndedAt != nil) {
				continue
			}
			if bestReplacement == nil || cand.CreatedAt.Before(bestReplacement.CreatedAt) {
				bestReplacement = cand
			}
		}
		if bestReplacement != nil {
			out.RecoveredCount++
			if !isAzureProvider(bestReplacement.Provider) {
				out.OverflowFallbackCount++
			}
			recSec := bestReplacement.CreatedAt.Sub(victimEnd).Seconds()
			if recSec < 0 {
				recSec = 0
			}
			totalRecSec += recSec
			if recSec > maxRecSec {
				maxRecSec = recSec
			}
		}
	}

	out.UnrecoveredCount = out.InterruptedCount - out.RecoveredCount
	out.InterruptionRatePct = round2(float64(out.InterruptedCount) * 100.0 / float64(out.AzureObservedVMs))
	if out.InterruptedCount > 0 {
		out.RecoveryRatePct = round2(float64(out.RecoveredCount) * 100.0 / float64(out.InterruptedCount))
	}
	if out.RecoveredCount > 0 {
		out.AvgRecoverySeconds = round2(totalRecSec / float64(out.RecoveredCount))
		out.MaxRecoverySeconds = round2(maxRecSec)
	}

	var alerts []AlertItem
	if (out.InterruptedCount >= spotEvictionSpikeMinCount && out.InterruptionRatePct >= spotEvictionSpikeRatePct) || out.UnrecoveredCount > 0 {
		out.Status = "elevated"
		alerts = append(alerts, AlertItem{
			Severity: "warning",
			Category: "azure_spot_eviction_spike",
			Provider: "azure",
			Message: fmt.Sprintf(
				"Azure Spot interruptions elevated: %d/%d VMs (%.1f%%), recovered=%d (overflow=%d), unrecovered=%d",
				out.InterruptedCount, out.AzureObservedVMs, out.InterruptionRatePct,
				out.RecoveredCount, out.OverflowFallbackCount, out.UnrecoveredCount,
			),
		})
	} else {
		out.Status = "healthy"
	}

	return out, alerts
}
