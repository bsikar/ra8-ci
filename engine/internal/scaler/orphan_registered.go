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
	var errs []error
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
		observed, err := h.vms.Get(ctx, identity)
		if errors.Is(err, scaleset.ErrNotFound) || errors.Is(err, scaleset.ErrBillingDisabled) {
			if _, relErr := ledger.ReleaseOrphanedRegisteredRunnerVM(ctx, h.config.Actor, reservation.ID, reservation.Generation); relErr != nil && !errors.Is(relErr, store.ErrConflict) {
				errs = append(errs, relErr)
			}
			continue
		}
		if err != nil {
			continue
		}
		// Runner no longer exists in GitHub past the grace period, yet the VM is
		// still alive on the provider: drive fenced draining -> stop -> destroy.
		if err := h.reapAliveOrphanedRegistered(ctx, reservation, identity, observed); err != nil && !errors.Is(err, store.ErrConflict) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (h *Handler) reapAliveOrphanedRegistered(ctx context.Context, reservation store.RunnerVM, identity scaleset.Identity, observed scaleset.VM) error {
	if observed.Protected || observed.Locked || !store.ValidID(h.config.CleanupApprovalID) {
		return nil
	}
	vm, err := h.ledger.MarkRunnerVMDraining(ctx, h.config.Actor, reservation.ID, reservation.Generation)
	if err != nil {
		return err
	}
	if vm.State == "draining" {
		evidenceID, idErr := store.NewID()
		if idErr != nil {
			return idErr
		}
		stopProof := store.RunnerVMSafetyEvidence{
			EvidenceID:         evidenceID,
			ObservedAt:         time.Now().UTC(),
			Drained:            true,
			NoActiveJob:        true,
			RunnerDeregistered: true,
			ExternalRunnerID:   vm.ExternalRunnerID,
		}
		vm, err = h.execute(ctx, vm, "stop", stopProof)
		if err != nil {
			return err
		}
	}
	if vm.State != "stopped" || !vm.CleanupRequested {
		return nil
	}
	var expectedDigest string
	afterStop, getErr := h.vms.Get(ctx, identity)
	if getErr != nil {
		if !errors.Is(getErr, scaleset.ErrNotFound) && !errors.Is(getErr, scaleset.ErrBillingDisabled) {
			return getErr
		}
		expectedDigest = "0000000000000000000000000000000000000000"
	} else {
		if afterStop.Status != "stopped" || afterStop.Protected || afterStop.Locked || !digestPattern.MatchString(afterStop.ConfigDigest) {
			return nil
		}
		expectedDigest = afterStop.ConfigDigest
	}
	evidenceID, idErr := store.NewID()
	if idErr != nil {
		return idErr
	}
	destroyProof := store.RunnerVMSafetyEvidence{
		EvidenceID:           evidenceID,
		ObservedAt:           time.Now().UTC(),
		Drained:              true,
		NoActiveJob:          true,
		RunnerDeregistered:   true,
		ExternalRunnerID:     vm.ExternalRunnerID,
		ApprovalID:           h.config.CleanupApprovalID,
		ExpectedConfigDigest: expectedDigest,
	}
	_, err = h.execute(ctx, vm, "destroy", destroyProof)
	return err
}
