// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package scaler

import (
	"context"
	"errors"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/store"
	"github.com/bsikar/ra8-ci/engine/scaleset"
)

const defaultOrphanRegisteredGracePeriod = 5 * time.Minute

// runnerExistenceChecker checks whether a GitHub runner ID is still registered
// in the scale set.
type runnerExistenceChecker interface {
	RunnerExists(ctx context.Context, runnerID int64) (bool, error)
}

// orphanedRegisteredLedger is the optional ledger extension used to find and
// close claimed registered reservations whose GitHub runner and provider VM
// are both absent.
type orphanedRegisteredLedger interface {
	ListActiveRegisteredRunnerVMs(ctx context.Context, scaleSetID int64, olderThan time.Time, limit int) ([]store.RunnerVM, error)
	ReleaseOrphanedRegisteredRunnerVM(ctx context.Context, actor, reservationID string, generation int64) (store.RunnerVM, error)
}

// repoOrphanedRegisteredLedger scopes active registered reservation queries by
// repository and scale_set_id.
type repoOrphanedRegisteredLedger interface {
	ListActiveRegisteredRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, olderThan time.Time, limit int) ([]store.RunnerVM, error)
}

var _ orphanedRegisteredLedger = (*store.Store)(nil)
var _ repoOrphanedRegisteredLedger = (*store.Store)(nil)

func (h *Handler) orphanRegisteredGracePeriod() time.Duration {
	if h.config.OrphanRegisteredGracePeriod > 0 {
		return h.config.OrphanRegisteredGracePeriod
	}
	return defaultOrphanRegisteredGracePeriod
}

func (h *Handler) reconcileOrphanedRegistered(ctx context.Context) error {
	ledger, ok := h.ledger.(orphanedRegisteredLedger)
	if !ok {
		return nil
	}
	checker, ok := h.runners.(runnerExistenceChecker)
	if !ok {
		return nil
	}
	olderThan := time.Now().UTC().Add(-h.orphanRegisteredGracePeriod())
	var (
		candidates []store.RunnerVM
		err        error
	)
	if h.config.Repository != "" {
		if scoped, ok := h.ledger.(repoOrphanedRegisteredLedger); ok {
			candidates, err = scoped.ListActiveRegisteredRunnerVMsForRepo(ctx, h.config.Repository, h.config.ScaleSetID, olderThan, h.config.MaxReconcileBatch)
		} else {
			candidates, err = ledger.ListActiveRegisteredRunnerVMs(ctx, h.config.ScaleSetID, olderThan, h.config.MaxReconcileBatch)
		}
	} else {
		candidates, err = ledger.ListActiveRegisteredRunnerVMs(ctx, h.config.ScaleSetID, olderThan, h.config.MaxReconcileBatch)
	}
	if err != nil {
		return err
	}
	for _, reservation := range candidates {
		if reservation.Provider != "" && reservation.Provider != h.config.Provider {
			continue
		}
		if reservation.ExternalRunnerID <= 0 {
			continue
		}
		identity, err := h.identity(reservation)
		if err != nil {
			continue
		}
		exists, err := checker.RunnerExists(ctx, reservation.ExternalRunnerID)
		if err != nil || exists {
			continue
		}
		_, err = h.vms.Get(ctx, identity)
		if !errors.Is(err, scaleset.ErrNotFound) && !errors.Is(err, scaleset.ErrBillingDisabled) {
			continue
		}
		if _, err := ledger.ReleaseOrphanedRegisteredRunnerVM(ctx, h.config.Actor, reservation.ID, reservation.Generation); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return nil
}
