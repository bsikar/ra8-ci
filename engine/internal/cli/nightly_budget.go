// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/labsupply"
)

// defaultNightlyCloudBudgetThresholdPercent is the daily cloud budget ceiling
// (80%) above which nightly scheduled jobs automatically bypass cloud tiers and
// route to local Proxmox/Hyper-V capacity (RA8CI-340).
const defaultNightlyCloudBudgetThresholdPercent = 80.0

// nightlyRoutingInput captures the spend, cap, and slot state evaluated when
// deciding whether a nightly job may use a cloud provider or must route to
// local Proxmox/Hyper-V capacity.
type nightlyRoutingInput struct {
	PrimaryProvider        string
	OverflowProviders      []string
	ThresholdPercent       float64
	SpendSummary           store.CloudSpendSummary
	DailySpendCapUSD       float64
	MonthlySpendCapUSD     float64
	BudgetSnapshot         *labsupply.BudgetSnapshot
	PrimaryAvailableSlots  int
	OverflowAvailableSlots map[string]int
}

// nightlyRouteDecision describes the selected provider and the budget ratio
// that produced the decision.
type nightlyRouteDecision struct {
	SelectedProvider       string  `json:"selected_provider"`
	ReroutedToLocal        bool    `json:"rerouted_to_local"`
	Reason                 string  `json:"reason"`
	DailyBudgetPercentUsed float64 `json:"daily_budget_percent_used"`
	ThresholdPercent       float64 `json:"threshold_percent"`
}

// isNightlyJob reports whether job belongs to a scheduled or nightly workflow
// subject to the nightly cloud budget guardrail.
func isNightlyJob(job github.Job) bool {
	if strings.EqualFold(strings.TrimSpace(job.EventName), "schedule") {
		return true
	}
	if strings.Contains(strings.ToLower(job.WorkflowRef), "nightly") ||
		strings.Contains(strings.ToLower(job.DisplayName), "nightly") {
		return true
	}
	for _, label := range job.Labels {
		lower := strings.ToLower(strings.TrimSpace(label))
		if lower == "nightly" || lower == "ra8-ci-nightly" {
			return true
		}
	}
	return false
}

// evaluateNightlyBudgetRouting determines whether a nightly job can run on
// PrimaryProvider or must reroute to local overflow providers (Proxmox/Hyper-V)
// because daily cloud spend exceeds ThresholdPercent (default 80%).
func evaluateNightlyBudgetRouting(in nightlyRoutingInput) nightlyRouteDecision {
	threshold := in.ThresholdPercent
	if threshold <= 0 || threshold > 100 {
		threshold = defaultNightlyCloudBudgetThresholdPercent
	}
	pctUsed := effectiveDailyCloudPercent(in.SpendSummary, in.DailySpendCapUSD, in.BudgetSnapshot)
	decision := nightlyRouteDecision{
		DailyBudgetPercentUsed: pctUsed,
		ThresholdPercent:       threshold,
	}

	overflow := in.OverflowProviders
	if len(overflow) == 0 {
		overflow = []string{"proxmox", "hyperv"}
	}

	isCloud := store.IsCloudProvider(strings.ToLower(strings.TrimSpace(in.PrimaryProvider)))
	if isCloud {
		var blockReason string
		switch {
		case in.BudgetSnapshot != nil && in.BudgetSnapshot.LimitReached:
			blockReason = "provider_budget_limit_reached"
		case in.MonthlySpendCapUSD > 0 && in.SpendSummary.Spend30dUSD >= in.MonthlySpendCapUSD:
			blockReason = "monthly_spend_cap_reached"
		case in.DailySpendCapUSD > 0 && in.SpendSummary.Spend24hUSD >= in.DailySpendCapUSD:
			blockReason = "daily_spend_cap_reached"
		case pctUsed > threshold:
			blockReason = "nightly_cloud_budget_exceeded"
		}
		if blockReason != "" {
			decision.ReroutedToLocal = true
			decision.Reason = blockReason
			decision.SelectedProvider = selectOverflowProvider(overflow, in.OverflowAvailableSlots)
			return decision
		}
	}

	if in.PrimaryAvailableSlots > 0 || !isCloud {
		decision.SelectedProvider = in.PrimaryProvider
		decision.Reason = "within_budget"
		return decision
	}

	selected := selectAnyOverflowProvider(overflow, in.OverflowAvailableSlots)
	decision.SelectedProvider = selected
	decision.ReroutedToLocal = selected == "" || !store.IsCloudProvider(selected) || selected == "hyperv" || selected == "container"
	decision.Reason = "primary_slots_exhausted"
	return decision
}

func effectiveDailyCloudPercent(summary store.CloudSpendSummary, dailyCapUSD float64, snap *labsupply.BudgetSnapshot) float64 {
	var maxPct float64
	if dailyCapUSD > 0 && summary.Spend24hUSD > 0 {
		maxPct = (summary.Spend24hUSD / dailyCapUSD) * 100.0
	}
	if snap != nil {
		if snap.DailyLimitUSD > 0 && snap.DailySpendUSD > 0 {
			snapDailyPct := (snap.DailySpendUSD / snap.DailyLimitUSD) * 100.0
			if snapDailyPct > maxPct {
				maxPct = snapDailyPct
			}
		} else if snap.PercentUsed > maxPct {
			maxPct = snap.PercentUsed
		}
	}
	return maxPct
}

func selectAnyOverflowProvider(providers []string, avail map[string]int) string {
	for _, p := range providers {
		if avail == nil {
			return p
		}
		if avail[p] > 0 {
			return p
		}
	}
	return ""
}

func selectOverflowProvider(providers []string, avail map[string]int) string {
	for _, p := range providers {
		if !store.IsCloudProvider(p) || p == "hyperv" || p == "container" {
			if avail == nil {
				return p
			}
			if avail[p] > 0 {
				return p
			}
		}
	}
	return ""
}

func nightlyPrimaryEligibilityProbe(
	cfg controllerConfig,
	thresholdPct float64,
	summaryFn func(context.Context) (store.CloudSpendSummary, error),
	budgetFn func(context.Context) (labsupply.BudgetSnapshot, error),
	encodeEvent func(any),
) func(context.Context, github.Job) (bool, string) {
	if !store.IsCloudProvider(strings.ToLower(strings.TrimSpace(cfg.Provider))) {
		return nil
	}
	if thresholdPct <= 0 || thresholdPct > 100 {
		thresholdPct = defaultNightlyCloudBudgetThresholdPercent
	}
	return func(ctx context.Context, job github.Job) (bool, string) {
		if !isNightlyJob(job) {
			return true, ""
		}
		var summary store.CloudSpendSummary
		if summaryFn != nil {
			s, err := summaryFn(ctx)
			if err != nil {
				reason := fmt.Sprintf("cloud spend summary unavailable (fail-closed): %v", err)
				dec := nightlyRouteDecision{
					SelectedProvider: "local",
					ReroutedToLocal:  true,
					Reason:           reason,
					ThresholdPercent: thresholdPct,
				}
				emitNightlyBudgetRerouteEvent(encodeEvent, cfg, job, dec, summary)
				return false, reason
			}
			summary = s
		}
		var snapPtr *labsupply.BudgetSnapshot
		if budgetFn != nil {
			snap, err := budgetFn(ctx)
			if err != nil {
				reason := fmt.Sprintf("cloud budget probe unavailable (fail-closed): %v", err)
				dec := nightlyRouteDecision{
					SelectedProvider: "local",
					ReroutedToLocal:  true,
					Reason:           reason,
					ThresholdPercent: thresholdPct,
				}
				emitNightlyBudgetRerouteEvent(encodeEvent, cfg, job, dec, summary)
				return false, reason
			}
			snapPtr = &snap
		}
		dec := evaluateNightlyBudgetRouting(nightlyRoutingInput{
			PrimaryProvider:       cfg.Provider,
			ThresholdPercent:      thresholdPct,
			SpendSummary:          summary,
			DailySpendCapUSD:      cfg.DailySpendCapUSD,
			MonthlySpendCapUSD:    cfg.MonthlySpendCapUSD,
			BudgetSnapshot:        snapPtr,
			PrimaryAvailableSlots: 1,
		})
		if dec.ReroutedToLocal {
			emitNightlyBudgetRerouteEvent(encodeEvent, cfg, job, dec, summary)
			return false, dec.Reason
		}
		return true, ""
	}
}

func emitNightlyBudgetRerouteEvent(
	encodeEvent func(any),
	cfg controllerConfig,
	job github.Job,
	dec nightlyRouteDecision,
	summary store.CloudSpendSummary,
) {
	if encodeEvent == nil {
		return
	}
	payload := map[string]any{
		"event":                     "nightly_budget_reroute",
		"provider":                  cfg.Provider,
		"repository":                cfg.Policy.Repository,
		"job_id":                    job.JobID,
		"workflow_ref":              job.WorkflowRef,
		"reason":                    dec.Reason,
		"daily_budget_percent_used": dec.DailyBudgetPercentUsed,
		"threshold_percent":         dec.ThresholdPercent,
		"spend_24h_usd":             summary.Spend24hUSD,
		"spend_30d_usd":             summary.Spend30dUSD,
	}
	if !summary.MeasuredAt.IsZero() {
		payload["measured_at"] = summary.MeasuredAt.UTC().Format(time.RFC3339Nano)
	}
	if cfg.DailySpendCapUSD > 0 {
		payload["daily_spend_cap_usd"] = cfg.DailySpendCapUSD
	}
	encodeEvent(payload)
}
