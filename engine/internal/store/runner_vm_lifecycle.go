// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/scaleset"
	"github.com/jackc/pgx/v5"
)

func (s *Store) transitionRunnerVM(ctx context.Context, actor, id string, expectedGeneration int64, from []string, to, action string, runnerID int64, runnerName string) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(id) || expectedGeneration < 1 {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin VM transition: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock VM transition: %v", ErrUnavailable, err)
	}
	allowed := false
	for _, state := range from {
		allowed = allowed || vm.State == state
	}
	if !allowed || vm.UnknownOutcome || vm.Generation != expectedGeneration {
		return RunnerVM{}, ErrConflict
	}
	var runnerIDValue any
	var runnerNameValue any
	if runnerID > 0 {
		if (vm.ExternalRunnerName != "" && vm.ExternalRunnerName != runnerName) ||
			(vm.ExternalRunnerID > 0 && vm.ExternalRunnerID != runnerID) {
			return RunnerVM{}, ErrConflict
		}
		runnerIDValue, runnerNameValue = runnerID, runnerName
	} else {
		runnerIDValue = nullablePositive(vm.ExternalRunnerID)
		runnerNameValue = nullable(vm.ExternalRunnerName)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET state=$3,generation=generation+1,
		external_runner_id=$4,external_runner_name=$5,
		cleanup_requested=cleanup_requested OR $6,updated_at=clock_timestamp()
		WHERE id=$1 AND generation=$2 AND unknown_outcome=false`,
		id, vm.Generation, to, runnerIDValue, runnerNameValue, to == "draining")
	if err != nil {
		return RunnerVM{}, classifyMutationError(err, "VM transition CAS")
	}
	if tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: VM transition CAS: concurrent modification", ErrConflict)
	}
	if err := appendAudit(ctx, tx, actor, action, "runner_vm", id, "ok",
		vm.State, to, "", map[string]any{"generation": vm.Generation + 1,
			"external_runner_id": runnerID}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit VM transition: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit VM transition: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, id)
}

// RecordRunnerVMRegistrationIntent records the exact runner name before JIT
// minting without claiming the guest. The reaper can look up this name when
// GitHub has not sent a job-started event with the external ID.
func (s *Store) RecordRunnerVMRegistrationIntent(ctx context.Context, actor, reservationID string,
	expectedGeneration int64, runnerName string) error {
	return s.recordRunnerVMRegistration(ctx, actor, reservationID, expectedGeneration, runnerName, 0)
}

// RecordRunnerVMMintedRegistration binds the ID confirmed by GitHub without
// claiming the guest. The actual job-started event still owns the claim.
func (s *Store) RecordRunnerVMMintedRegistration(ctx context.Context, actor, reservationID string,
	expectedGeneration int64, runnerName string, runnerID int64) error {
	if runnerID <= 0 {
		return ErrInvalid
	}
	return s.recordRunnerVMRegistration(ctx, actor, reservationID, expectedGeneration, runnerName, runnerID)
}

func (s *Store) recordRunnerVMRegistration(ctx context.Context, actor, reservationID string,
	expectedGeneration int64, runnerName string, runnerID int64) error {
	if s == nil || s.pool == nil || ctx == nil || actor == "" || len(actor) > 256 ||
		!ValidID(reservationID) || expectedGeneration < 1 || !scaleset.ValidVMName(runnerName) {
		return ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin runner registration intent: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var existing string
	var existingID int64
	err = tx.QueryRow(ctx, `SELECT COALESCE(external_runner_name,''),COALESCE(external_runner_id,0) FROM runner_vms
		WHERE id=$1 AND generation=$2 AND state='running'
		AND NOT unknown_outcome AND NOT cleanup_requested AND claimed_at IS NULL
		AND ($3::bigint > 0 OR unclaimed_deadline > clock_timestamp())
		FOR UPDATE`, reservationID, expectedGeneration, runnerID).Scan(&existing, &existingID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return fmt.Errorf("%w: lock runner registration intent: %v", ErrUnavailable, err)
	}
	if (existing != "" && existing != runnerName) ||
		(runnerID > 0 && (existing != runnerName || (existingID > 0 && existingID != runnerID))) {
		return ErrConflict
	}
	if existing == runnerName && (runnerID == 0 || existingID == runnerID) {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE runner_vms SET external_runner_name=$2,
		external_runner_id=COALESCE($3,external_runner_id),updated_at=clock_timestamp()
		WHERE id=$1`, reservationID, runnerName, nullablePositive(runnerID))
	if err != nil {
		return fmt.Errorf("%w: record runner registration: %v", ErrUnavailable, err)
	}
	action := "runner_vm.registration_intended"
	if runnerID > 0 {
		action = "runner_vm.registration_minted"
	}
	if err := appendAudit(ctx, tx, actor, action, "runner_vm", reservationID,
		"ok", "running", "running", "", map[string]any{"runner_name": runnerName, "runner_id": runnerID}); err != nil {
		return fmt.Errorf("%w: audit runner registration: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit runner registration intent: %v", ErrUnavailable, err)
	}
	return nil
}

// MarkRunnerVMRegistered binds the external runner ID after the exact VM is
// running. The runner identity is not accepted during initial reservation.
func (s *Store) MarkRunnerVMRegistered(ctx context.Context, actor, reservationID string, expectedGeneration, externalRunnerID int64, externalRunnerName string) (RunnerVM, error) {
	if externalRunnerID <= 0 || len(externalRunnerName) == 0 || len(externalRunnerName) > 256 {
		return RunnerVM{}, ErrInvalid
	}
	return s.transitionRunnerVM(ctx, actor, reservationID, expectedGeneration,
		[]string{"running"}, "registered", "runner_vm.registered", externalRunnerID, externalRunnerName)
}

// MarkRunnerVMDraining forbids another start/registration while the scaler
// obtains fresh drained/no-active-job evidence for stop.
func (s *Store) MarkRunnerVMDraining(ctx context.Context, actor, reservationID string, expectedGeneration int64) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) || expectedGeneration < 1 {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin VM drain: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock VM drain: %v", ErrUnavailable, err)
	}
	if vm.CleanupRequested {
		return vm, nil
	}
	if vm.Generation != expectedGeneration {
		return RunnerVM{}, ErrConflict
	}
	nextState := vm.State
	if !vm.UnknownOutcome {
		switch vm.State {
		case "reserved", "stopped":
			// Job ended before clone/start. Keep the safe state for abandon/destroy.
		case "running", "registered":
			nextState = "draining"
		default:
			return RunnerVM{}, ErrConflict
		}
	}
	nextGeneration := vm.Generation
	if !vm.UnknownOutcome {
		nextGeneration++
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET state=$3,cleanup_requested=true,
		generation=generation+CASE WHEN unknown_outcome THEN 0 ELSE 1 END,
		updated_at=clock_timestamp()
		WHERE id=$1 AND generation=$2 AND cleanup_requested=false`,
		vm.ID, vm.Generation, nextState)
	if err != nil {
		return RunnerVM{}, classifyMutationError(err, "drain fence CAS")
	}
	if tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: drain fence CAS: concurrent modification", ErrConflict)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.draining", "runner_vm", vm.ID,
		"ok", vm.State, nextState, "", map[string]any{"generation": nextGeneration,
			"pending_operation": vm.UnknownOutcome}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit VM drain: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit VM drain: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, vm.ID)
}

// MarkRunnerVMClaimed records that a job actually took this runner, which
// ends the reaper's interest in it for good. It is deliberately not a
// generation-fenced transition: claiming is not a provider mutation, and
// bumping the generation here would invalidate an in-flight operation CAS
// that has nothing to do with the job starting.
//
// Idempotent by design. The forge redelivers, and the second delivery must
// not move the claim timestamp, so the write is fenced on claimed_at IS NULL
// and a row already claimed is returned unchanged.
// ExpireUnclaimedRunnerVM shortens an unclaimed reservation's deadline so
// the unclaimed reaper revokes its registration and destroys the guest on its
// next pass instead of waiting out the full lease after cancellation.
func (s *Store) ExpireUnclaimedRunnerVM(ctx context.Context, actor, reservationID string) (RunnerVM, bool, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) {
		return RunnerVM{}, false, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: begin unclaimed expire: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+`
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, false, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: lock unclaimed expire: %v", ErrUnavailable, err)
	}
	if !UnclaimedReservation(vm) {
		return vm, false, nil
	}
	var newDeadline time.Time
	err = tx.QueryRow(ctx, `UPDATE runner_vms
		SET unclaimed_deadline = LEAST(unclaimed_deadline, created_at + interval '1 microsecond'),
			updated_at = clock_timestamp()
		WHERE id=$1 AND claimed_at IS NULL AND state <> 'released'
		RETURNING unclaimed_deadline`, vm.ID).Scan(&newDeadline)
	if err != nil {
		return RunnerVM{}, false, classifyMutationError(err, "expire unclaimed deadline")
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.unclaimed_expired", "runner_vm", vm.ID,
		"ok", vm.State, vm.State, "", map[string]any{
			"previous_unclaimed_deadline": vm.UnclaimedDeadline.UTC().Format(time.RFC3339Nano),
			"unclaimed_deadline":          newDeadline.UTC().Format(time.RFC3339Nano),
		}); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: audit unclaimed expire: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, false, fmt.Errorf("%w: commit unclaimed expire: %v", ErrUnavailable, err)
	}
	updated, err := s.GetRunnerVM(ctx, vm.ID)
	if err != nil {
		return RunnerVM{}, false, err
	}
	return updated, true, nil
}

func (s *Store) MarkRunnerVMClaimed(ctx context.Context, actor, reservationID string) (RunnerVM, error) {
	if s == nil || s.pool == nil || actor == "" || len(actor) > 256 || !ValidID(reservationID) {
		return RunnerVM{}, ErrInvalid
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: begin claim: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	vm, err := scanRunnerVM(tx.QueryRow(ctx, `SELECT `+runnerVMColumns+`
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return RunnerVM{}, ErrNotFound
	}
	if err != nil {
		return RunnerVM{}, fmt.Errorf("%w: lock claim: %v", ErrUnavailable, err)
	}
	if vm.ClaimedAt != nil {
		return vm, nil
	}
	if vm.State == "released" {
		return RunnerVM{}, fmt.Errorf("%w: reservation already released", ErrConflict)
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET claimed_at=clock_timestamp(),
		updated_at=clock_timestamp() WHERE id=$1 AND claimed_at IS NULL`, vm.ID)
	if err != nil {
		return RunnerVM{}, classifyMutationError(err, "claim CAS")
	}
	if tag.RowsAffected() != 1 {
		return RunnerVM{}, fmt.Errorf("%w: claim CAS: concurrent modification", ErrConflict)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.claimed", "runner_vm", vm.ID,
		"ok", vm.State, vm.State, "", map[string]any{
			"unclaimed_deadline": vm.UnclaimedDeadline.UTC().Format(time.RFC3339Nano)}); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: audit claim: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return RunnerVM{}, fmt.Errorf("%w: commit claim: %v", ErrUnavailable, err)
	}
	return s.GetRunnerVM(ctx, vm.ID)
}

// ListExpiredUnclaimedRunnerVMs is the unclaimed-runner reaper's work queue:
// reservations whose deadline has passed with no job ever taking them,
// soonest deadline first. The WHERE clause is built from unclaimedCandidate,
// the same predicate UnclaimedExpired states in Go, so the queue and the
// guard a caller re-runs under its own lock cannot drift apart.
func (s *Store) ListExpiredUnclaimedRunnerVMs(ctx context.Context, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	return s.listExpiredUnclaimedRunnerVMs(ctx, "", "", scaleSetID, now, limit)
}

// ListExpiredUnclaimedRunnerVMsForRepo scopes the unclaimed-runner reaper's
// work queue by repository + scale_set_id.
func (s *Store) ListExpiredUnclaimedRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return nil, ErrInvalid
	}
	return s.listExpiredUnclaimedRunnerVMs(ctx, repository, "", scaleSetID, now, limit)
}

// ListExpiredUnclaimedRunnerVMsForProvider scopes the unclaimed-runner reaper's
// work queue by optional repository, provider, and scale_set_id so stuck rows on
// one provider never starve other providers' reapers.
func (s *Store) ListExpiredUnclaimedRunnerVMsForProvider(ctx context.Context, repository, provider string, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	if len(repository) > 512 || provider == "" || len(provider) > 64 {
		return nil, ErrInvalid
	}
	return s.listExpiredUnclaimedRunnerVMs(ctx, repository, provider, scaleSetID, now, limit)
}

func (s *Store) listExpiredUnclaimedRunnerVMs(ctx context.Context, repository, provider string, scaleSetID int64, now time.Time, limit int) ([]RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || now.IsZero() || limit < 1 || limit > 1000 {
		return nil, ErrInvalid
	}
	args := make([]any, 0, 5)
	clauses := make([]string, 0, 4)
	if repository != "" {
		args = append(args, repository)
		clauses = append(clauses, fmt.Sprintf("repository=$%d", len(args)))
	}
	if provider != "" {
		args = append(args, provider)
		clauses = append(clauses, fmt.Sprintf("provider=$%d", len(args)))
	}
	args = append(args, scaleSetID)
	clauses = append(clauses, fmt.Sprintf("scale_set_id=$%d", len(args)))
	args = append(args, now.UTC())
	clauses = append(clauses, fmt.Sprintf(unclaimedCandidate, len(args)))
	args = append(args, limit)
	query := `SELECT ` + runnerVMColumns + ` FROM runner_vms
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY unclaimed_deadline,id LIMIT ` + fmt.Sprintf("$%d", len(args))
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%w: list expired unclaimed VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return scanRunnerVMs(rows, "expired unclaimed VM")
}

// ListUnresolvedRunnerVMs is the restart queue. Every row needs explicit
// provider reconciliation before a new mutation can be issued.
func (s *Store) ListUnresolvedRunnerVMs(ctx context.Context, scaleSetID int64, limit int) ([]RunnerVM, error) {
	return s.listUnresolvedRunnerVMs(ctx, "", scaleSetID, limit)
}

// ListUnresolvedRunnerVMsForRepo scopes the unresolved restart queue by
// repository + scale_set_id.
func (s *Store) ListUnresolvedRunnerVMsForRepo(ctx context.Context, repository string, scaleSetID int64, limit int) ([]RunnerVM, error) {
	if repository == "" || len(repository) > 512 {
		return nil, ErrInvalid
	}
	return s.listUnresolvedRunnerVMs(ctx, repository, scaleSetID, limit)
}

func (s *Store) listUnresolvedRunnerVMs(ctx context.Context, repository string, scaleSetID int64, limit int) ([]RunnerVM, error) {
	if s == nil || s.pool == nil || scaleSetID <= 0 || limit < 1 || limit > 1000 {
		return nil, ErrInvalid
	}
	var (
		rows pgx.Rows
		err  error
	)
	if repository == "" {
		rows, err = s.pool.Query(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms
			WHERE scale_set_id=$1 AND unknown_outcome=true ORDER BY updated_at,id LIMIT $2`, scaleSetID, limit)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT `+runnerVMColumns+` FROM runner_vms
			WHERE repository=$1 AND scale_set_id=$2 AND unknown_outcome=true ORDER BY updated_at,id LIMIT $3`, repository, scaleSetID, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: list unresolved VMs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	return scanRunnerVMs(rows, "unresolved VM")
}

func scanRunnerVMs(rows pgx.Rows, label string) ([]RunnerVM, error) {
	var result []RunnerVM
	for rows.Next() {
		vm, err := scanRunnerVM(rows)
		if err != nil {
			return nil, fmt.Errorf("%w: %s scan: %v", ErrUnavailable, label, err)
		}
		result = append(result, vm)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: %s rows: %v", ErrUnavailable, label, err)
	}
	return result, nil
}
