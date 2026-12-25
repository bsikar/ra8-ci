// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// providerConcurrencyLedger is an optional extension of Ledger used to enforce
// node/provider-wide and per-repository concurrency caps before reserving a
// new disposable runner VM (for example capping Proxmox node concurrency).
type providerConcurrencyLedger interface {
	CountActiveRunnerVMs(ctx context.Context, provider, location string) (int, error)
	CountActiveRunnerVMsForRepoScaleSetProvider(ctx context.Context, repository string, scaleSetID int64, provider string) (int, error)
}

var _ providerConcurrencyLedger = (*store.Store)(nil)

func (h *Handler) hasConcurrencyCaps() bool {
	return h != nil && (h.config.MaxConcurrentVMs > 0 || h.config.MaxRepoConcurrentVMs > 0)
}

func (h *Handler) checkConcurrencyGuardrails(ctx context.Context, repo string, job github.Job) error {
	if !h.hasConcurrencyCaps() {
		return nil
	}
	counter, ok := h.ledger.(providerConcurrencyLedger)
	if !ok {
		return fmt.Errorf("%w: concurrency guardrails require a ledger implementing provider concurrency counts", store.ErrUnavailable)
	}
	if h.config.MaxConcurrentVMs > 0 {
		active, err := counter.CountActiveRunnerVMs(ctx, h.config.Provider, h.config.Location)
		if err != nil {
			return err
		}
		if active >= h.config.MaxConcurrentVMs {
			capErr := fmt.Errorf("%w: provider %s/%s active VMs (%d) reached max_concurrent_vms (%d)",
				store.ErrCapacityReached, h.config.Provider, h.config.Location, active, h.config.MaxConcurrentVMs)
			h.emitConcurrencyGuardrailBlocked(job, "max_concurrent_vms_reached", active, h.config.MaxConcurrentVMs, capErr)
			return capErr
		}
	}
	if h.config.MaxRepoConcurrentVMs > 0 && repo != "" {
		active, err := counter.CountActiveRunnerVMsForRepoScaleSetProvider(ctx, repo, h.config.ScaleSetID, h.config.Provider)
		if err != nil {
			return err
		}
		if active >= h.config.MaxRepoConcurrentVMs {
			capErr := fmt.Errorf("%w: repository %s provider %s active VMs (%d) reached max_per_repo_vms (%d)",
				store.ErrCapacityReached, repo, h.config.Provider, active, h.config.MaxRepoConcurrentVMs)
			h.emitConcurrencyGuardrailBlocked(job, "max_per_repo_vms_reached", active, h.config.MaxRepoConcurrentVMs, capErr)
			return capErr
		}
	}
	return nil
}

func (h *Handler) emitConcurrencyGuardrailBlocked(job github.Job, reason string, active, limit int, err error) {
	payload := map[string]any{
		"event":        "provider_concurrency_cap_reached",
		"provider":     h.config.Provider,
		"location":     h.config.Location,
		"scale_set_id": h.config.ScaleSetID,
		"job_id":       job.JobID,
		"workflow_ref": job.WorkflowRef,
		"reason":       reason,
		"active_vms":   active,
		"limit":        limit,
		"error":        err.Error(),
	}
	if h.config.Repository != "" {
		payload["repository"] = h.config.Repository
	}
	if h.config.OnConcurrencyGuardrailBlocked != nil {
		h.config.OnConcurrencyGuardrailBlocked(payload)
		return
	}
	if line, mErr := json.Marshal(payload); mErr == nil {
		_, _ = os.Stderr.Write(append(line, '\n'))
	}
}
