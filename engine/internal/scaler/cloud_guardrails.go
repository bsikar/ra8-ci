// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// cloudGuardrailLedger is an optional extension of Ledger that atomically
// enforces cross-region cloud VM concurrency and rolling 24h/30d spend caps
// and records per-VM hourly cost in PostgreSQL.
type cloudGuardrailLedger interface {
	ReserveRunnerVMWithGuardrails(context.Context, string, store.RunnerVMInput, time.Duration, store.CloudGuardrailOptions) (store.RunnerVM, bool, error)
	CloudSpendSummary(context.Context, time.Time) (store.CloudSpendSummary, error)
}

var _ cloudGuardrailLedger = (*store.Store)(nil)

func (o Options) cloudGuardrailOptions() store.CloudGuardrailOptions {
	return store.CloudGuardrailOptions{
		MaxCloudVMs:          o.MaxCloudVMs,
		HourlyCostUSD:        o.HourlyCostUSD,
		DailySpendCapUSD:     o.DailySpendCapUSD,
		MonthlySpendCapUSD:   o.MonthlySpendCapUSD,
		MaxConcurrentVMs:     o.MaxConcurrentVMs,
		MaxRepoConcurrentVMs: o.MaxRepoConcurrentVMs,
	}
}

func (h *Handler) reserveWithGuardrails(
	ctx context.Context,
	job github.Job,
	input store.RunnerVMInput,
) (store.RunnerVM, bool, error) {
	guard := h.config.cloudGuardrailOptions()
	if !guard.Enabled() {
		return h.ledger.ReserveRunnerVM(ctx, h.config.Actor, input, h.config.unclaimedLease())
	}
	cgLedger, ok := h.ledger.(cloudGuardrailLedger)
	if !ok {
		if guard.HasCaps() {
			return store.RunnerVM{}, false, errors.New("reservation guardrails require a ledger implementing CloudGuardrailLedger")
		}
		return h.ledger.ReserveRunnerVM(ctx, h.config.Actor, input, h.config.unclaimedLease())
	}
	vm, created, err := cgLedger.ReserveRunnerVMWithGuardrails(ctx, h.config.Actor, input, h.config.unclaimedLease(), guard)
	if err != nil {
		if errors.Is(err, store.ErrCloudSpendCapReached) {
			h.emitCloudGuardrailBlocked(job, "spend_cap_reached", err)
		} else if errors.Is(err, store.ErrCapacityReached) {
			switch {
			case guard.MaxRepoConcurrentVMs > 0 && strings.Contains(err.Error(), "max_per_repo_vms"):
				h.emitConcurrencyGuardrailBlocked(job, "max_per_repo_vms_reached", guard.MaxRepoConcurrentVMs, err)
			case guard.MaxConcurrentVMs > 0 && strings.Contains(err.Error(), "max_concurrent_vms"):
				h.emitConcurrencyGuardrailBlocked(job, "max_concurrent_vms_reached", guard.MaxConcurrentVMs, err)
			case guard.MaxCloudVMs > 0:
				h.emitCloudGuardrailBlocked(job, "max_cloud_vms_reached", err)
			}
		}
	}
	return vm, created, err
}

func (h *Handler) emitCloudGuardrailBlocked(job github.Job, reason string, err error) {
	payload := map[string]any{
		"event":        "cloud_guardrail_blocked",
		"provider":     h.config.Provider,
		"scale_set_id": h.config.ScaleSetID,
		"job_id":       job.JobID,
		"workflow_ref": job.WorkflowRef,
		"reason":       reason,
		"error":        err.Error(),
	}
	if h.config.MaxCloudVMs > 0 {
		payload["max_cloud_vms"] = h.config.MaxCloudVMs
	}
	if h.config.DailySpendCapUSD > 0 {
		payload["daily_spend_cap_usd"] = h.config.DailySpendCapUSD
	}
	if h.config.MonthlySpendCapUSD > 0 {
		payload["monthly_spend_cap_usd"] = h.config.MonthlySpendCapUSD
	}
	if h.config.OnCloudGuardrailBlocked != nil {
		h.config.OnCloudGuardrailBlocked(payload)
		return
	}
	if line, mErr := json.Marshal(payload); mErr == nil {
		_, _ = os.Stderr.Write(append(line, '\n'))
	}
}
