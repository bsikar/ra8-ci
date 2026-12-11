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

// RunnerExistenceChecker checks whether a GitHub runner ID is still registered
// in the scale set.
type RunnerExistenceChecker interface {
	RunnerExists(ctx context.Context, runnerID int64) (bool, error)
}

// OrphanedRegisteredLedger is the optional ledger extension used to find and
// close claimed registered reservations whose GitHub runner and provider VM
// are both absent.
type OrphanedRegisteredLedger interface {
	ListActiveRegisteredRunnerVMs(ctx context.Context, scaleSetID int64, olderThan time.Time, limit int) ([]store.RunnerVM, error)
	ReleaseOrphanedRegisteredRunnerVM(ctx context.Context, actor, reservationID string, generation int64) (store.RunnerVM, error)
}

// RepoOrphanedRegisteredLedger scopes active registered reservation queries by
// repository and scale_set_id.
type RepoOrphanedRegisteredLedger interface {
	ListActiveRegisteredRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, olderThan time.Time, limit int) ([]store.RunnerVM, error)
}

var _ OrphanedRegisteredLedger = (*store.Store)(nil)
var _ RepoOrphanedRegisteredLedger = (*store.Store)(nil)

func (h *Handler) orphanRegisteredGracePeriod() time.Duration {
	if h.config.OrphanRegisteredGracePeriod > 0 {
		return h.config.OrphanRegisteredGracePeriod
	}
	return defaultOrphanRegisteredGracePeriod
}

func (h *Handler) reconcileOrphanedRegistered(ctx context.Context) error {
	ledger, ok := h.ledger.(OrphanedRegisteredLedger)
	if !ok {
		return nil
	}
	checker, ok := h.runners.(RunnerExistenceChecker)
	if !ok {
		return nil
	}
	olderThan := time.Now().UTC().Add(-h.orphanRegisteredGracePeriod())
	var (
		candidates []store.RunnerVM
		err        error
	)
	if h.config.Repository != "" {
		if scoped, ok := h.ledger.(RepoOrphanedRegisteredLedger); ok {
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
		if !errors.Is(err, scaleset.ErrNotFound) {
			continue
		}
		if _, err := ledger.ReleaseOrphanedRegisteredRunnerVM(ctx, h.config.Actor, reservation.ID, reservation.Generation); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
	return nil
}
