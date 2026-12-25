// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	listActiveRegisteredSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE scale_set_id=$1 AND state='registered' AND unknown_outcome=false
			AND cleanup_requested=false AND claimed_at IS NOT NULL AND updated_at <= $2
		ORDER BY updated_at ASC LIMIT $3`

	listActiveRegisteredForRepoSQL = `SELECT ` + runnerVMColumns + `
		FROM runner_vms
		WHERE repository=$1 AND scale_set_id=$2 AND state='registered' AND unknown_outcome=false
			AND cleanup_requested=false AND claimed_at IS NOT NULL AND updated_at <= $3
		ORDER BY updated_at ASC LIMIT $4`

	releaseOrphanedRegisteredSQL = `UPDATE runner_vms SET state='released',generation=generation+1,
		updated_at=clock_timestamp(),ended_at=clock_timestamp(),
		estimated_cost_usd=GREATEST(0::double precision, EXTRACT(EPOCH FROM (clock_timestamp() - created_at))) * hourly_cost_usd / 3600.0
		WHERE id=$1 AND generation=$2 AND state='registered'
			AND unknown_outcome=false AND cleanup_requested=false AND claimed_at IS NOT NULL`
)

func orphanRegisteredRelease(vm RunnerVM, expectedGeneration int64) (done bool, err error) {
	switch {
	case vm.State == "released":
		return true, nil
	case vm.State != "registered":
		return false, fmt.Errorf("%w: reservation state %q is not registered", ErrConflict, vm.State)
	case vm.ClaimedAt == nil:
		return false, fmt.Errorf("%w: reservation is unclaimed", ErrConflict)
	case vm.UnknownOutcome:
		return false, fmt.Errorf("%w: reservation has operation %s outstanding", ErrConflict, vm.CurrentOperationID)
	case vm.CleanupRequested:
		return false, fmt.Errorf("%w: reservation already requested cleanup", ErrConflict)
	case vm.Generation != expectedGeneration:
		return false, fmt.Errorf("%w: reservation generation %d differs from expected %d", ErrConflict, vm.Generation, expectedGeneration)
	default:
		return false, nil
	}
}

// ListActiveRegisteredRunnerVMs returns claimed registered reservations whose
// last update is at or before olderThan, ordered oldest first.
func (s *Store) ListActiveRegisteredRunnerVMs(ctx context.Context, scaleSetID int64, olderThan time.Time, limit int) ([]RunnerVM, error) {
	return s.listActiveRegisteredRunnerVMs(ctx, "", scaleSetID, olderThan, limit)
}

// ListActiveRegisteredRunnerVMsForRepo scopes active registered reservation
// queries by repository and scale_set_id.
func (s *Store) ListActiveRegisteredRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, olderThan time.Time, limit int) ([]RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return nil, ErrInvalid
	}
	return s.listActiveRegisteredRunnerVMs(ctx, repository, scaleSetID, olderThan, limit)
}

func (s *Store) listActiveRegisteredRunnerVMs(ctx context.Context, repository string, scaleSetID int64, olderThan time.Time, limit int) ([]RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || olderThan.IsZero() || limit < 1 || limit > 1000 {
		return nil, ErrInvalid
	}
	var (
		rows pgx.Rows
		err  error
	)
	if repository == "" {
		rows, err = s.pool.Query(ctx, listActiveRegisteredSQL, scaleSetID, olderThan.UTC(), limit)
	} else {
		rows, err = s.pool.Query(ctx, listActiveRegisteredForRepoSQL, repository, scaleSetID, olderThan.UTC(), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: list active registered runner VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	var out []RunnerVM
	for rows.Next() {
		vm, scanErr := scanRunnerVM(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("%w: scan active registered runner VM: %v", ErrUnavailable, scanErr)
		}
		out = append(out, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate active registered runner VMs: %v", ErrUnavailable, err)
	}
	return out, nil
}

// ReleaseOrphanedRegisteredRunnerVM closes a claimed registered reservation
// after the caller has independently verified that both the GitHub runner and
// the provider VM are absent.
func (s *Store) ReleaseOrphanedRegisteredRunnerVM(ctx context.Context, actor, reservationID string, generation int64) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) || generation <= 0 {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin orphaned registered release: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+`
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock orphaned registered release: %v", ErrUnavailable, err)
	}
	done, err := orphanRegisteredRelease(vm, generation)
	if err != nil {
		return RunnerVM{}, err
	}
	if done {
		return vm, nil
	}
	tag, err := tx.Exec(ctx, releaseOrphanedRegisteredSQL, vm.ID, vm.Generation)
	if err != nil {
		return RunnerVM{}, classifyMutationError(err, "orphaned registered release CAS")
	}
	if tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: orphaned registered release CAS: concurrent modification", ErrConflict)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.orphan_registered_released", "runner_vm", vm.ID,
		"ok", vm.State, "released", "", map[string]any{
			"generation":         vm.Generation + 1,
			"external_runner_id": vm.ExternalRunnerID,
			"provider":           vm.Provider,
			"instance_id":        vm.InstanceID,
		}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit orphaned registered release: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit orphaned registered release: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, vm.ID)
}
