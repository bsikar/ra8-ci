// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/source"
	"github.com/jackc/pgx/v5"
)

type claimableReservation struct {
	ID                string
	Repository        string
	CommitSHA         string
	State             string
	Claimed           bool
	UnclaimedDeadline time.Time
}

type boundTaskCandidate struct {
	RunID           string
	RunState        string
	Repository      string
	CommitSHA       string
	SnapshotSHA     string
	CatalogSHA      string
	TaskID          string
	TaskName        string
	TaskState       string
	TaskVersion     int64
	DeadlineSeconds int
	Definition      catalog.Task
}

// ClaimAgentReservationTask issues or replays only the fenced assignment bound
// to reservationID. Unbound tasks and other reservations' tasks are never
// offered, and an enrolled agent bound to a different reservation is denied.
func (s *Store) ClaimAgentReservationTask(ctx context.Context, certDER []byte, reservationID string, facts protocol.HostFacts, tasks *catalog.Catalog, sources WorkerSourcePolicy, isolated bool) (*protocol.Assignment, error) {
	if s == nil || s.pool == nil {
		return nil, ErrUnavailable
	}
	if ctx == nil || !protocol.ValidID(reservationID) || facts.Validate() != nil || tasks == nil ||
		tasks.Digest() == "" || !sources.Enabled() {
		return nil, fmt.Errorf("%w: reservation claim facts or catalog", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: begin reservation claim: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	agent, err := agentForCertificate(ctx, tx, certDER)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,2))`, agent.ID); err != nil {
		return nil, fmt.Errorf("%w: lock agent reservation claim: %v", ErrUnavailable, err)
	}
	if agent.OS != facts.OS || agent.State != "healthy" || agent.Capacity < 1 {
		return nil, ErrDenied
	}
	if agent.EnrollmentReservationID != "" && agent.EnrollmentReservationID != reservationID {
		return nil, ErrDenied
	}
	vm, err := lockClaimableReservation(ctx, tx, agent, reservationID, sources)
	if err != nil {
		return nil, err
	}
	writable := isolated && agent.canWriteReservation(reservationID) &&
		(vm.State == "running" || vm.State == "registered")
	replayed, handled, err := replayReservationAttempt(ctx, tx, agent, tasks, vm, writable)
	if err != nil || handled {
		return replayed, err
	}
	candidate, ready, err := loadBoundTask(ctx, tx, agent, facts, tasks, vm, writable)
	if err != nil || !ready {
		return nil, err
	}
	return issueReservationTask(ctx, tx, agent, reservationID, facts, candidate, vm)
}

func (agent agentIdentity) canWriteReservation(reservationID string) bool {
	return reservationID != "" && agent.EnrollmentReservationID == reservationID &&
		agent.HostClass == "linux-vm" && agent.OS == "linux" && agent.IsolatedWorktree
}

func lockClaimableReservation(ctx context.Context, tx pgx.Tx, agent agentIdentity, reservationID string, sources WorkerSourcePolicy) (claimableReservation, error) {
	var vm claimableReservation
	var cleanupRequested bool
	var claimed sql.NullTime
	err := tx.QueryRow(ctx, `SELECT id::text, repository, commit_sha, state,
		cleanup_requested, claimed_at, unclaimed_deadline
		FROM runner_vms WHERE id=$1 FOR UPDATE`, reservationID).Scan(
		&vm.ID, &vm.Repository, &vm.CommitSHA, &vm.State,
		&cleanupRequested, &claimed, &vm.UnclaimedDeadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return claimableReservation{}, ErrDenied
	}
	if err != nil {
		return claimableReservation{}, fmt.Errorf("%w: lock reservation: %v", ErrUnavailable, err)
	}
	if err := agentMayExecute(ctx, tx, agent, vm.Repository); err != nil {
		return claimableReservation{}, err
	}
	if vm.State == "released" || cleanupRequested || !sources.allows(vm.Repository, vm.CommitSHA) {
		return claimableReservation{}, fmt.Errorf("%w: reservation %s is not claimable", ErrConflict, reservationID)
	}
	vm.Claimed = claimed.Valid
	return vm, nil
}

func markReservationClaimedTx(ctx context.Context, tx pgx.Tx, actor string, vm claimableReservation) error {
	if vm.Claimed {
		return nil
	}
	tag, err := tx.Exec(ctx, `UPDATE runner_vms SET claimed_at=clock_timestamp(),
		updated_at=clock_timestamp() WHERE id=$1 AND claimed_at IS NULL`, vm.ID)
	if err != nil {
		return classifyMutationError(err, "reservation claim CAS")
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: reservation claim CAS: concurrent modification", ErrConflict)
	}
	if err := appendAudit(ctx, tx, actor, "runner_vm.claimed", "runner_vm", vm.ID,
		"ok", vm.State, vm.State, "", map[string]any{
			"unclaimed_deadline": vm.UnclaimedDeadline.UTC().Format(time.RFC3339Nano)}); err != nil {
		return fmt.Errorf("%w: audit reservation claim: %v", ErrUnavailable, err)
	}
	return nil
}

func replayReservationAttempt(ctx context.Context, tx pgx.Tx, agent agentIdentity, tasks *catalog.Catalog, vm claimableReservation, writable bool) (*protocol.Assignment, bool, error) {
	var prior protocol.Assignment
	var priorState, priorReservationID, priorRepository string
	var priorArguments []byte
	err := tx.QueryRow(ctx, `SELECT a.id::text, a.assignment_id::text,
		a.assignment_version, a.fencing_token, a.state, t.name,
		r.catalog_sha256, r.commit_sha, r.snapshot_sha256, a.deadline_at,
		t.arguments, COALESCE(t.reservation_id::text,''), r.repository
		FROM task_attempts a JOIN tasks t ON t.id=a.task_id
		JOIN runs r ON r.id=t.run_id
		WHERE a.agent_id=$1 AND a.state IN ('issued','acknowledged','running')
		ORDER BY a.issued_at LIMIT 1 FOR UPDATE OF a`, agent.ID).Scan(
		&prior.AttemptID, &prior.AssignmentID, &prior.AssignmentVersion,
		&prior.FencingToken, &priorState, &prior.Task.Name,
		&prior.CatalogSHA256, &prior.Source.Commit,
		&prior.Source.SnapshotSHA256, &prior.DeadlineAt,
		&priorArguments, &priorReservationID, &priorRepository)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("%w: check agent reservation capacity: %v", ErrUnavailable, err)
	}
	if priorReservationID != vm.ID || priorRepository != vm.Repository || prior.Source.Commit != vm.CommitSHA {
		return nil, false, ErrConflict
	}
	if err := agentMayExecute(ctx, tx, agent, priorRepository); err != nil {
		return nil, false, err
	}
	if priorState != "issued" || prior.CatalogSHA256 != tasks.Digest() {
		return nil, false, ErrConflict
	}
	definition, found := tasks.Task(prior.Task.Name)
	if !found || !definition.WorkerScopeAllowed(writable) || len(definition.Steps) == 0 ||
		!definition.SupportsOS(agent.OS) {
		return nil, false, ErrConflict
	}
	if _, err := checkedAssignableArguments(priorArguments, definition); err != nil {
		return nil, false, fmt.Errorf("%w: issued assignment no longer matches its catalog contract: %v", ErrConflict, err)
	}
	return finishReservationReplay(ctx, tx, agent.Principal, vm.ID, prior, definition.Version, vm)
}

func finishReservationReplay(ctx context.Context, tx pgx.Tx, actor, reservationID string, prior protocol.Assignment, version int, vm claimableReservation) (*protocol.Assignment, bool, error) {
	if err := markReservationClaimedTx(ctx, tx, actor, vm); err != nil {
		return nil, false, err
	}
	var databaseNow time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&databaseNow); err != nil {
		return nil, false, fmt.Errorf("%w: replay reservation clock: %v", ErrUnavailable, err)
	}
	prior.ReservationID = reservationID
	prior.Task.Version = version
	prior.SchemaVersion = protocol.Version
	prior.Source.Algorithm = source.Algorithm
	prior.RemainingMS = prior.DeadlineAt.Sub(databaseNow).Milliseconds()
	if prior.RemainingMS < 1 {
		return nil, false, ErrConflict
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, false, fmt.Errorf("%w: replay reservation assignment: %v", ErrUnavailable, err)
	}
	return &prior, true, nil
}

func loadBoundTask(ctx context.Context, tx pgx.Tx, agent agentIdentity, facts protocol.HostFacts, tasks *catalog.Catalog, vm claimableReservation, writable bool) (boundTaskCandidate, bool, error) {
	var c boundTaskCandidate
	var cancelRequested bool
	var taskArguments []byte
	err := tx.QueryRow(ctx, `SELECT r.id::text, r.state, r.repository, r.commit_sha,
		r.snapshot_sha256, r.catalog_sha256, r.cancel_requested_at IS NOT NULL,
		t.id::text, t.name, t.state, t.version, t.deadline_seconds, t.arguments
		FROM tasks t JOIN runs r ON r.id=t.run_id
		WHERE t.reservation_id=$1 FOR UPDATE OF r, t`, vm.ID).Scan(
		&c.RunID, &c.RunState, &c.Repository, &c.CommitSHA,
		&c.SnapshotSHA, &c.CatalogSHA, &cancelRequested,
		&c.TaskID, &c.TaskName, &c.TaskState, &c.TaskVersion, &c.DeadlineSeconds, &taskArguments)
	if errors.Is(err, pgx.ErrNoRows) {
		return boundTaskCandidate{}, false, nil
	}
	if err != nil {
		return boundTaskCandidate{}, false, fmt.Errorf("%w: select bound task: %v", ErrUnavailable, err)
	}
	if err := agentMayExecute(ctx, tx, agent, c.Repository); err != nil {
		return boundTaskCandidate{}, false, err
	}
	if cancelRequested || (c.RunState != "queued" && c.RunState != "running") ||
		c.CatalogSHA != tasks.Digest() || c.Repository != vm.Repository || c.CommitSHA != vm.CommitSHA || c.TaskState != "scheduled" {
		return boundTaskCandidate{}, false, ErrConflict
	}
	var blocked bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM task_edges e JOIN tasks d
		ON d.id=e.depends_on_task_id WHERE e.task_id=$1 AND d.state<>'succeeded')`, c.TaskID).Scan(&blocked); err != nil {
		return boundTaskCandidate{}, false, fmt.Errorf("%w: check bound task dependencies: %v", ErrUnavailable, err)
	}
	if blocked {
		return boundTaskCandidate{}, false, nil
	}
	definition, found := tasks.Task(c.TaskName)
	if !found || !definition.WorkerScopeAllowed(writable) ||
		len(definition.Steps) == 0 || !definition.SupportsOS(facts.OS) || c.DeadlineSeconds != definition.DeadlineSeconds {
		return boundTaskCandidate{}, false, fmt.Errorf("%w: unreviewed bound task definition", ErrConflict)
	}
	if _, err := checkedAssignableArguments(taskArguments, definition); err != nil {
		return boundTaskCandidate{}, false, fmt.Errorf("%w: scheduled task arguments differ from the reviewed catalog: %v", ErrConflict, err)
	}
	c.Definition = definition
	return c, true, nil
}

func issueReservationTask(ctx context.Context, tx pgx.Tx, agent agentIdentity, reservationID string, facts protocol.HostFacts, c boundTaskCandidate, vm claimableReservation) (*protocol.Assignment, error) {
	if err := markReservationClaimedTx(ctx, tx, agent.Principal, vm); err != nil {
		return nil, err
	}
	attemptID, err := NewID()
	if err != nil {
		return nil, fmt.Errorf("%w: attempt ID: %v", ErrUnavailable, err)
	}
	assignmentID, err := NewID()
	if err != nil {
		return nil, fmt.Errorf("%w: assignment ID: %v", ErrUnavailable, err)
	}
	var attemptNo int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(attempt_no),0)+1
		FROM task_attempts WHERE task_id=$1`, c.TaskID).Scan(&attemptNo); err != nil {
		return nil, fmt.Errorf("%w: attempt number: %v", ErrUnavailable, err)
	}
	factsJSON, _ := json.Marshal(facts)
	var deadline, databaseNow time.Time
	err = tx.QueryRow(ctx, `INSERT INTO task_attempts
		(id, task_id, attempt_no, agent_id, assignment_id, assignment_version,
		 fencing_token, state, engine, host, host_cores, host_ram_bytes, host_load,
		 host_facts, started_at, deadline_at)
		VALUES ($1,$2,$3,$4,$5,1,$6,'issued','ra8ci-agent',$7,$8,$9,$10,$11,
		 clock_timestamp(),clock_timestamp()+($12 * interval '1 second'))
		RETURNING deadline_at, clock_timestamp()`, attemptID, c.TaskID, attemptNo, agent.ID, assignmentID,
		c.TaskVersion+1, agent.HostClass, facts.Cores, facts.RAMBytes, facts.Load1,
		factsJSON, c.DeadlineSeconds).Scan(&deadline, &databaseNow)
	if err != nil {
		return nil, fmt.Errorf("%w: insert issued reservation attempt: %v", ErrUnavailable, err)
	}
	return commitIssuedReservationTask(ctx, tx, agent.Principal, reservationID, attemptID, assignmentID, deadline, databaseNow, c)
}

func commitIssuedReservationTask(ctx context.Context, tx pgx.Tx, actor, reservationID, attemptID, assignmentID string, deadline, databaseNow time.Time, c boundTaskCandidate) (*protocol.Assignment, error) {
	if err := checkTaskTransition(c.TaskState, "running"); err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE tasks SET state='running', started_at=clock_timestamp(),
		version=version+1 WHERE id=$1 AND version=$2 AND state=$3`, c.TaskID, c.TaskVersion, c.TaskState)
	if err != nil || tag.RowsAffected() != 1 {
		return nil, fmt.Errorf("%w: claim bound task: %v", ErrConflict, err)
	}
	if runStartable(c.RunState) {
		if _, err := tx.Exec(ctx, `UPDATE runs SET state='running',
			started_at=COALESCE(started_at,clock_timestamp()), version=version+1
			WHERE id=$1 AND state=$2`, c.RunID, c.RunState); err != nil {
			return nil, fmt.Errorf("%w: start bound run: %v", ErrUnavailable, err)
		}
	}
	if err := appendAudit(ctx, tx, actor, "task.assigned", "task", c.TaskID,
		"ok", "scheduled", "running", c.RunID,
		map[string]any{"attempt_id": attemptID, "assignment_id": assignmentID,
			"fence": c.TaskVersion + 1, "reservation_id": reservationID}); err != nil {
		return nil, fmt.Errorf("%w: audit bound assignment: %v", ErrUnavailable, err)
	}
	if err := appendEvent(ctx, tx, c.RunID, "task.assigned", map[string]any{
		"task_id": c.TaskID, "attempt_id": attemptID, "assignment_id": assignmentID,
		"reservation_id": reservationID}); err != nil {
		return nil, fmt.Errorf("%w: event bound assignment: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("%w: commit bound assignment: %v", ErrUnavailable, err)
	}
	remaining := max(deadline.Sub(databaseNow).Milliseconds(), int64(1))
	return &protocol.Assignment{SchemaVersion: protocol.Version,
		AssignmentID: assignmentID, AttemptID: attemptID, AssignmentVersion: 1,
		FencingToken: c.TaskVersion + 1, ReservationID: reservationID,
		Task:          protocol.TaskRef{Name: c.TaskName, Version: c.Definition.Version},
		CatalogSHA256: c.CatalogSHA, Source: protocol.SourceRef{Algorithm: source.Algorithm,
			Commit: c.CommitSHA, SnapshotSHA256: c.SnapshotSHA},
		DeadlineAt: deadline, RemainingMS: remaining}, nil
}
