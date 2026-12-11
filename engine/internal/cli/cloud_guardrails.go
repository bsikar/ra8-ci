// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
)

func hasCloudGuardrailCaps(cfg controllerConfig) bool {
	return cfg.MaxCloudVMs > 0 || cfg.DailySpendCapUSD > 0 || cfg.MonthlySpendCapUSD > 0
}

// wrapCloudAvailableSlots applies cross-region cloud VM concurrency and
// rolling 24h/30d Postgres spend caps on top of a provider's base slot probe.
// When any cap is reached, it emits a structured guardrail event and reports
// zero available primary slots so hybrid controllers route demand to overflow.
func wrapCloudAvailableSlots(
	cfg controllerConfig,
	summaryFn func(context.Context) (store.CloudSpendSummary, error),
	base func(context.Context) (int, error),
	encodeEvent func(any),
) func(context.Context) (int, error) {
	if !hasCloudGuardrailCaps(cfg) || summaryFn == nil {
		return base
	}
	return func(ctx context.Context) (int, error) {
		avail := len(cfg.topology.InstanceIDs)
		if base != nil {
			var err error
			avail, err = base(ctx)
			if err != nil {
				return 0, err
			}
		}
		if avail <= 0 {
			return 0, nil
		}
		summary, err := summaryFn(ctx)
		if err != nil {
			return 0, err
		}
		if cfg.DailySpendCapUSD > 0 && summary.Spend24hUSD >= cfg.DailySpendCapUSD {
			emitCloudSlotGuardrailEvent(encodeEvent, cfg, summary, "daily_spend_cap_reached")
			return 0, nil
		}
		if cfg.MonthlySpendCapUSD > 0 && summary.Spend30dUSD >= cfg.MonthlySpendCapUSD {
			emitCloudSlotGuardrailEvent(encodeEvent, cfg, summary, "monthly_spend_cap_reached")
			return 0, nil
		}
		if cfg.MaxCloudVMs > 0 {
			headroom := cfg.MaxCloudVMs - summary.ActiveCloudVMs
			if headroom <= 0 {
				emitCloudSlotGuardrailEvent(encodeEvent, cfg, summary, "max_cloud_vms_reached")
				return 0, nil
			}
			if headroom < avail {
				avail = headroom
			}
		}
		return avail, nil
	}
}

func emitCloudSlotGuardrailEvent(encodeEvent func(any), cfg controllerConfig, summary store.CloudSpendSummary, reason string) {
	if encodeEvent == nil {
		return
	}
	payload := map[string]any{
		"event":            "cloud_guardrail_blocked",
		"provider":         cfg.Provider,
		"repository":       cfg.Policy.Repository,
		"reason":           reason,
		"active_cloud_vms": summary.ActiveCloudVMs,
		"spend_24h_usd":    summary.Spend24hUSD,
		"spend_30d_usd":    summary.Spend30dUSD,
	}
	if !summary.MeasuredAt.IsZero() {
		payload["measured_at"] = summary.MeasuredAt.UTC().Format(time.RFC3339Nano)
	}
	if cfg.MaxCloudVMs > 0 {
		payload["max_cloud_vms"] = cfg.MaxCloudVMs
	}
	if cfg.DailySpendCapUSD > 0 {
		payload["daily_spend_cap_usd"] = cfg.DailySpendCapUSD
	}
	if cfg.MonthlySpendCapUSD > 0 {
		payload["monthly_spend_cap_usd"] = cfg.MonthlySpendCapUSD
	}
	encodeEvent(payload)
}
