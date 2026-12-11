// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package cli

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/bsikar/ra8-ci/engine/internal/github"
	"github.com/bsikar/ra8-ci/engine/internal/scaler"
	"github.com/bsikar/ra8-ci/engine/internal/store"
)

// hybridControllerHandler routes assigned jobs to the primary provider (Azure)
// until all primary slots are occupied, then bursts overflow jobs onto the
// secondary provider (Proxmox) concurrently without tearing down primary.
type hybridControllerHandler struct {
	mu                     *sync.RWMutex
	overflowMu             sync.Mutex
	routeMu                sync.Mutex
	inflightPrimary        int
	inflightOverflow       int
	primaryProvider        string
	overflowProvider       string
	primary                github.Handler
	overflow               github.Handler
	lookupExistingProvider func(ctx context.Context, job github.Job) (string, bool, error)
	primaryAvailableSlots  func(ctx context.Context) (int, error)
	overflowAvailableSlots func(ctx context.Context) (int, error)
	encodeEvent            func(any)
}

func (h *hybridControllerHandler) Process(ctx context.Context, message github.Message) error {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if len(message.Assigned) > 0 {
		for _, job := range message.Assigned {
			single := message
			single.Assigned = []github.Job{job}
			single.Started = nil
			single.Completed = nil
			if err := h.processAssigned(ctx, single, job); err != nil {
				return err
			}
		}
	}

	if len(message.Started) > 0 || len(message.Completed) > 0 {
		lifecycle := message
		lifecycle.Assigned = nil
		if err := h.primary.Process(ctx, lifecycle); err != nil {
			return err
		}
		h.overflowMu.Lock()
		err := h.overflow.Process(ctx, lifecycle)
		h.overflowMu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (h *hybridControllerHandler) processAssigned(ctx context.Context, msg github.Message, job github.Job) error {
	if h.lookupExistingProvider != nil {
		prov, found, err := h.lookupExistingProvider(ctx, job)
		if err != nil {
			return err
		}
		if found {
			if prov == h.overflowProvider {
				return h.runOverflow(ctx, msg)
			}
			return h.primary.Process(ctx, msg)
		}
	}

	useOverflow, err := h.chooseTarget(ctx)
	if err != nil {
		return err
	}
	if !useOverflow {
		err := h.primary.Process(ctx, msg)
		h.releasePrimaryInflight()
		if err == nil || (!errors.Is(err, store.ErrCloudSpendCapReached) && !errors.Is(err, store.ErrCapacityReached)) {
			return err
		}
		acquired, ovErr := h.tryAcquireOverflow(ctx)
		if ovErr != nil {
			return ovErr
		}
		if !acquired {
			return store.ErrCapacityReached
		}
		defer h.releaseOverflowInflight()
		if h.encodeEvent != nil {
			h.encodeEvent(map[string]any{
				"event":  "overflow_dispatch",
				"from":   h.primaryProvider,
				"to":     h.overflowProvider,
				"job_id": job.JobID,
				"reason": err.Error(),
			})
		}
		return h.runOverflow(ctx, msg)
	}
	defer h.releaseOverflowInflight()
	if h.encodeEvent != nil {
		h.encodeEvent(map[string]any{
			"event":  "overflow_dispatch",
			"from":   h.primaryProvider,
			"to":     h.overflowProvider,
			"job_id": job.JobID,
		})
	}
	return h.runOverflow(ctx, msg)
}

func (h *hybridControllerHandler) tryAcquireOverflow(ctx context.Context) (bool, error) {
	h.routeMu.Lock()
	defer h.routeMu.Unlock()

	overflowAvail := 0
	if h.overflowAvailableSlots != nil {
		avail, err := h.overflowAvailableSlots(ctx)
		if err != nil {
			return false, err
		}
		overflowAvail = avail
	}
	if overflowAvail-h.inflightOverflow > 0 {
		h.inflightOverflow++
		return true, nil
	}
	return false, nil
}

func (h *hybridControllerHandler) chooseTarget(ctx context.Context) (bool, error) {
	h.routeMu.Lock()
	defer h.routeMu.Unlock()

	primaryAvail := 0
	if h.primaryAvailableSlots != nil {
		avail, err := h.primaryAvailableSlots(ctx)
		if err == nil {
			primaryAvail = avail
		} else if h.encodeEvent != nil {
			h.encodeEvent(map[string]any{
				"event":    "primary_slots_probe_error",
				"provider": h.primaryProvider,
				"error":    err.Error(),
			})
		}
	}
	if primaryAvail-h.inflightPrimary > 0 {
		h.inflightPrimary++
		return false, nil
	}

	overflowAvail := 0
	if h.overflowAvailableSlots != nil {
		avail, err := h.overflowAvailableSlots(ctx)
		if err != nil {
			return false, err
		}
		overflowAvail = avail
	}
	if overflowAvail-h.inflightOverflow > 0 {
		h.inflightOverflow++
		return true, nil
	}
	return false, store.ErrCapacityReached
}

func (h *hybridControllerHandler) releasePrimaryInflight() {
	h.routeMu.Lock()
	if h.inflightPrimary > 0 {
		h.inflightPrimary--
	}
	h.routeMu.Unlock()
}

func (h *hybridControllerHandler) releaseOverflowInflight() {
	h.routeMu.Lock()
	if h.inflightOverflow > 0 {
		h.inflightOverflow--
	}
	h.routeMu.Unlock()
}

func (h *hybridControllerHandler) runOverflow(ctx context.Context, msg github.Message) error {
	h.overflowMu.Lock()
	err := h.overflow.Process(ctx, msg)
	h.overflowMu.Unlock()
	if err != nil && strings.Contains(err.Error(), "no approved disposable instance is free") {
		return store.ErrCapacityReached
	}
	return err
}

func (h *hybridControllerHandler) Reconcile(ctx context.Context, stats github.Statistics) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.primary.Reconcile(ctx, stats); err != nil {
		return err
	}
	if err := h.overflow.Reconcile(ctx, stats); err != nil && h.encodeEvent != nil {
		h.encodeEvent(map[string]any{
			"event":    "overflow_reconcile_error",
			"provider": h.overflowProvider,
			"error":    err.Error(),
		})
	}
	return nil
}

func mergeUnclaimedReports(a, b scaler.UnclaimedReport) scaler.UnclaimedReport {
	out := scaler.UnclaimedReport{
		Scanned: a.Scanned + b.Scanned,
		Claimed: a.Claimed + b.Claimed,
		Reaped:  a.Reaped + b.Reaped,
		Partial: a.Partial + b.Partial,
	}
	if len(a.Steps) > 0 || len(b.Steps) > 0 {
		out.Steps = make(map[string]int, len(a.Steps)+len(b.Steps))
		for k, v := range a.Steps {
			out.Steps[k] += v
		}
		for k, v := range b.Steps {
			out.Steps[k] += v
		}
	}
	return out
}
