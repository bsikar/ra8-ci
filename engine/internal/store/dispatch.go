// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/bsikar/ra8-ci/engine/internal/source"
	"github.com/jackc/pgx/v5"
)

type agentIdentity struct {
	ID                      string
	Principal               string
	HostClass               string
	OS                      string
	State                   string
	Capacity                int
	EnrollmentReservationID string
	IsolatedWorktree        bool
}

// agentForCertificate authenticates a live, enrolled mTLS identity inside the
// same transaction that changes task state. A revoked principal cannot submit
// fresh evidence, even when it knows a previously issued assignment token.
func agentForCertificate(ctx context.Context, tx pgx.Tx, certDER []byte) (agentIdentity, error) {
	if len(certDER) == 0 {
		return agentIdentity{}, ErrDenied
	}
	sum := sha256.Sum256(certDER)
	var agent agentIdentity
	err := tx.QueryRow(ctx, `SELECT a.id::text, a.principal_id, a.host_class,
		COALESCE(a.capabilities->>'os',''), a.state, a.capacity,
		COALESCE(a.enrollment_reservation_id::text,''), a.capabilities @> '{"isolated_worktree":true}'::jsonb
		FROM api_principals p
		JOIN agents a ON a.principal_id=p.principal_id
		WHERE p.cert_sha256=$1 AND p.kind='agent' AND p.revoked_at IS NULL
		AND p.expires_at>clock_timestamp() AND a.revoked_at IS NULL
		AND a.state IN ('enrolled','healthy','draining')`, hex.EncodeToString(sum[:])).Scan(
		&agent.ID, &agent.Principal, &agent.HostClass, &agent.OS, &agent.State,
		&agent.Capacity, &agent.EnrollmentReservationID, &agent.IsolatedWorktree)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentIdentity{}, ErrDenied
	}
	if err != nil {
		return agentIdentity{}, fmt.Errorf("%w: agent authentication: %v", ErrUnavailable, err)
	}
	if agent.OS != "linux" && agent.OS != "windows" {
		return agentIdentity{}, ErrDenied
	}
	if (agent.HostClass == "linux-vm" || agent.HostClass == "runner") && agent.OS != "linux" {
		return agentIdentity{}, ErrDenied
	}
	if agent.HostClass == "windows-vm" && agent.OS != "windows" {
		return agentIdentity{}, ErrDenied
	}
	return agent, nil
}

func agentMayExecute(ctx context.Context, tx pgx.Tx, agent agentIdentity, repository string) error {
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM api_grants
		WHERE principal_id=$1 AND repository=$2 AND role='agent_executor')`, agent.Principal, repository).Scan(&allowed)
	if err != nil {
		return fmt.Errorf("%w: agent grant: %v", ErrUnavailable, err)
	}
	if !allowed {
		return ErrDenied
	}
	return nil
}

// ClaimAgentTask issues at most one fenced assignment to an idle agent. The
// checkout, task definition and OS are rechecked by the agent before ACK.
// claimableRunQuery selects the oldest run holding work this agent is granted
// and equipped to take. The caller appends the row-locking clause: the same
// predicate is asked twice, once skipping held rows and once willing to wait.
const claimableRunQuery = `SELECT r.id::text, r.state, r.repository, r.commit_sha,
	r.snapshot_sha256, r.catalog_sha256 FROM runs r
	WHERE r.state IN ('queued','running') AND r.cancel_requested_at IS NULL
	AND r.catalog_sha256=$1
	AND (r.commit_sha=$4 OR ($5::jsonb -> r.repository) ? r.commit_sha)
	AND EXISTS (SELECT 1 FROM api_grants g WHERE g.principal_id=$2
		AND g.repository=r.repository AND g.role='agent_executor')
	AND EXISTS (SELECT 1 FROM tasks t WHERE t.run_id=r.id AND t.state='scheduled'
		AND t.reservation_id IS NULL
		AND t.scope='safe-local-read-only' AND t.name=ANY($3)
		AND NOT EXISTS (SELECT 1 FROM task_edges e JOIN tasks d
			ON d.id=e.depends_on_task_id WHERE e.task_id=t.id AND d.state<>'succeeded'))
	ORDER BY r.created_at, r.id LIMIT 1 FOR UPDATE OF r`

func (s *Store) ClaimAgentTask(ctx context.Context, certDER []byte, facts protocol.HostFacts, tasks *catalog.Catalog, sources WorkerSourcePolicy) (*protocol.Assignment, error) {
	if s == nil || s.pool == nil {
		return nil, ErrUnavailable
	}
	if ctx == nil || facts.Validate() != nil || tasks == nil || tasks.Digest() == "" || !sources.Enabled() {
		return nil, fmt.Errorf("%w: claim facts or catalog", ErrInvalid)
	}
	var names []string
	for _, name := range tasks.Names() {
		definition, _ := tasks.Task(name)
		if definition.Scope == "safe-local-read-only" && definition.BoardPolicy == "none" &&
			len(definition.Steps) > 0 && definition.SupportsOS(facts.OS) {
			names = append(names, name)
		}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: begin claim: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	agent, err := agentForCertificate(ctx, tx, certDER)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,2))`, agent.ID); err != nil {
		return nil, fmt.Errorf("%w: lock agent claim: %v", ErrUnavailable, err)
	}
	if agent.OS != facts.OS || agent.EnrollmentReservationID != "" {
		return nil, ErrDenied
	}
	if agent.State != "healthy" || agent.Capacity < 1 {
		return nil, ErrDenied
	}
	if len(names) == 0 {
		return nil, nil
	}
	var prior protocol.Assignment
	var priorState, priorReservationID string
	var priorArguments []byte
	err = tx.QueryRow(ctx, `SELECT a.id::text, a.assignment_id::text,
		a.assignment_version, a.fencing_token, a.state, t.name,
		r.catalog_sha256, r.commit_sha, r.snapshot_sha256, a.deadline_at, t.arguments,
		COALESCE(t.reservation_id::text,'')
		FROM task_attempts a JOIN tasks t ON t.id=a.task_id
		JOIN runs r ON r.id=t.run_id
		WHERE a.agent_id=$1 AND a.state IN ('issued','acknowledged','running')
		ORDER BY a.issued_at LIMIT 1 FOR UPDATE OF a`, agent.ID).Scan(
		&prior.AttemptID, &prior.AssignmentID, &prior.AssignmentVersion,
		&prior.FencingToken, &priorState, &prior.Task.Name,
		&prior.CatalogSHA256, &prior.Source.Commit,
		&prior.Source.SnapshotSHA256, &prior.DeadlineAt, &priorArguments, &priorReservationID)
	if err == nil {
		if priorReservationID != "" {
			return nil, ErrConflict
		}
		var priorRepository string
		lookupErr := tx.QueryRow(ctx, `SELECT r.repository FROM task_attempts a
			JOIN tasks t ON t.id=a.task_id JOIN runs r ON r.id=t.run_id
			WHERE a.id=$1`, prior.AttemptID).Scan(&priorRepository)
		if lookupErr != nil {
			return nil, fmt.Errorf("%w: replay repository: %v", ErrUnavailable, lookupErr)
		}
		if err := agentMayExecute(ctx, tx, agent, priorRepository); err != nil {
			return nil, err
		}
		if priorState != "issued" || prior.CatalogSHA256 != tasks.Digest() ||
			!sources.allows(priorRepository, prior.Source.Commit) {
			return nil, nil
		}
		definition, found := tasks.Task(prior.Task.Name)
		if !found || definition.Scope != "safe-local-read-only" || len(definition.Steps) == 0 ||
			definition.BoardPolicy != "none" || !definition.SupportsOS(agent.OS) {
			return nil, ErrConflict
		}
		if _, err := checkedAssignableArguments(priorArguments, definition); err != nil {
			return nil, fmt.Errorf("%w: issued assignment no longer matches its catalog contract: %v",
				ErrConflict, err)
		}
		prior.Task.Version = definition.Version
		prior.SchemaVersion = protocol.Version
		prior.Source.Algorithm = source.Algorithm
		var databaseNow time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&databaseNow); err != nil {
			return nil, fmt.Errorf("%w: replay clock: %v", ErrUnavailable, err)
		}
		prior.RemainingMS = prior.DeadlineAt.Sub(databaseNow).Milliseconds()
		if prior.RemainingMS < 1 {
			return nil, nil
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("%w: replay assignment: %v", ErrUnavailable, err)
		}
		return &prior, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: check agent capacity: %v", ErrUnavailable, err)
	}
	var runID, runState, repository, commitSHA, snapshotSHA, catalogSHA string
	scanRun := func(locking string) error {
		return tx.QueryRow(ctx, claimableRunQuery+locking,
			tasks.Digest(), agent.Principal, names, sources.legacyCommit, sources.commits).Scan(&runID, &runState,
			&repository, &commitSHA, &snapshotSHA, &catalogSHA)
	}
	// Prefer a run no other agent is claiming from, so a fleet spreads across
	// runs instead of queueing on the oldest one. When every candidate run is
	// held, wait for one rather than walking away: skipping there told an
	// agent there was no work when there was, and a run carrying more tasks
	// than its claimers could only ever issue one assignment per poll however
	// many agents asked.
	err = scanRun(" SKIP LOCKED")
	if errors.Is(err, pgx.ErrNoRows) {
		err = scanRun("")
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: select run: %v", ErrUnavailable, err)
	}
	if err := agentMayExecute(ctx, tx, agent, repository); err != nil {
		return nil, err
	}
	var taskID, taskName, taskState string
	var taskVersion int64
	var deadlineSeconds int
	var taskArguments []byte
	err = tx.QueryRow(ctx, `SELECT t.id::text, t.name, t.state, t.version, t.deadline_seconds, t.arguments
		FROM tasks t WHERE t.run_id=$1 AND t.state='scheduled'
		AND t.reservation_id IS NULL
		AND t.scope='safe-local-read-only' AND t.name=ANY($2)
		AND NOT EXISTS (SELECT 1 FROM task_edges e JOIN tasks d
			ON d.id=e.depends_on_task_id WHERE e.task_id=t.id AND d.state<>'succeeded')
		ORDER BY t.enqueued_at, t.id LIMIT 1 FOR UPDATE OF t SKIP LOCKED`, runID, names).Scan(
		&taskID, &taskName, &taskState, &taskVersion, &deadlineSeconds, &taskArguments)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: select task: %v", ErrUnavailable, err)
	}
	definition, found := tasks.Task(taskName)
	if !found || definition.Scope != "safe-local-read-only" || definition.BoardPolicy != "none" ||
		len(definition.Steps) == 0 ||
		!definition.SupportsOS(facts.OS) || deadlineSeconds != definition.DeadlineSeconds {
		return nil, fmt.Errorf("%w: unreviewed task definition", ErrConflict)
	}
	if _, err := checkedAssignableArguments(taskArguments, definition); err != nil {
		return nil, fmt.Errorf("%w: scheduled task arguments differ from the reviewed catalog: %v",
			ErrConflict, err)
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
	err = tx.QueryRow(ctx, `SELECT COALESCE(MAX(attempt_no),0)+1
		FROM task_attempts WHERE task_id=$1`, taskID).Scan(&attemptNo)
	if err != nil {
		return nil, fmt.Errorf("%w: attempt number: %v", ErrUnavailable, err)
	}
	factsJSON, _ := json.Marshal(facts)
	var deadline time.Time
	err = tx.QueryRow(ctx, `INSERT INTO task_attempts
		(id, task_id, attempt_no, agent_id, assignment_id, assignment_version,
		 fencing_token, state, engine, host, host_cores, host_ram_bytes, host_load,
		 host_facts, started_at, deadline_at)
		VALUES ($1,$2,$3,$4,$5,1,$6,'issued','ra8ci-agent',$7,$8,$9,$10,$11,
		 clock_timestamp(),clock_timestamp()+($12 * interval '1 second'))
		RETURNING deadline_at`, attemptID, taskID, attemptNo, agent.ID, assignmentID,
		taskVersion+1, agent.HostClass, facts.Cores, facts.RAMBytes, facts.Load1,
		factsJSON, deadlineSeconds).Scan(&deadline)
	if err != nil {
		return nil, fmt.Errorf("%w: insert issued attempt: %v", ErrUnavailable, err)
	}
	if err := checkTaskTransition(taskState, "running"); err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE tasks SET state='running', started_at=clock_timestamp(),
		version=version+1 WHERE id=$1 AND version=$2 AND state=$3`, taskID, taskVersion, taskState)
	if err != nil || tag.RowsAffected() != 1 {
		return nil, fmt.Errorf("%w: claim task: %v", ErrConflict, err)
	}
	// The candidate query takes queued and running runs alike, so the run is
	// started only from the state the machine has that edge out of. This was
	// an UPDATE fenced on state='queued' whose tag was discarded: the same
	// rule stated a second time in SQL, and never checked.
	if runStartable(runState) {
		_, err = tx.Exec(ctx, `UPDATE runs SET state='running',
			started_at=COALESCE(started_at,clock_timestamp()), version=version+1
			WHERE id=$1 AND state=$2`, runID, runState)
		if err != nil {
			return nil, fmt.Errorf("%w: start run: %v", ErrUnavailable, err)
		}
	}
	if err := appendAudit(ctx, tx, agent.Principal, "task.assigned", "task", taskID,
		"ok", "scheduled", "running", runID,
		map[string]any{"attempt_id": attemptID, "assignment_id": assignmentID, "fence": taskVersion + 1}); err != nil {
		return nil, fmt.Errorf("%w: audit assignment: %v", ErrUnavailable, err)
	}
	if err := appendEvent(ctx, tx, runID, "task.assigned", map[string]any{
		"task_id": taskID, "attempt_id": attemptID, "assignment_id": assignmentID}); err != nil {
		return nil, fmt.Errorf("%w: event assignment: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("%w: commit assignment: %v", ErrUnavailable, err)
	}
	var databaseNow time.Time
	if err := s.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&databaseNow); err != nil {
		return nil, fmt.Errorf("%w: assignment clock: %v", ErrUnavailable, err)
	}
	remaining := deadline.Sub(databaseNow).Milliseconds()
	if remaining < 1 {
		remaining = 1
	}
	assignment := &protocol.Assignment{SchemaVersion: protocol.Version,
		AssignmentID: assignmentID, AttemptID: attemptID, AssignmentVersion: 1,
		FencingToken: taskVersion + 1, Task: protocol.TaskRef{Name: taskName, Version: definition.Version},
		CatalogSHA256: catalogSHA, Source: protocol.SourceRef{Algorithm: source.Algorithm,
			Commit: commitSHA, SnapshotSHA256: snapshotSHA}, DeadlineAt: deadline,
		RemainingMS: remaining}
	return assignment, nil
}

type agentAttempt struct {
	AgentID         string
	TaskID          string
	RunID           string
	Repository      string
	ReservationID   string
	State           string
	CatalogSHA      string
	SnapshotSHA     string
	DeadlineAt      time.Time
	IssuedAt        time.Time
	DeadlineSeconds int
	Version         int64
	Fence           int64
}

func lockAgentAttempt(ctx context.Context, tx pgx.Tx, agent agentIdentity, assignmentID, attemptID string, version, fence int64) (agentAttempt, error) {
	if !protocol.ValidID(assignmentID) || !protocol.ValidID(attemptID) || version < 1 || fence < 1 {
		return agentAttempt{}, fmt.Errorf("%w: grant identity", ErrInvalid)
	}
	var runID string
	err := tx.QueryRow(ctx, `SELECT t.run_id::text FROM task_attempts a
		JOIN tasks t ON t.id=a.task_id WHERE a.id=$1 AND a.assignment_id=$2`,
		attemptID, assignmentID).Scan(&runID)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentAttempt{}, ErrNotFound
	}
	if err != nil {
		return agentAttempt{}, fmt.Errorf("%w: locate agent attempt: %v", ErrUnavailable, err)
	}
	if err := withRunLock(ctx, tx, runID); err != nil {
		return agentAttempt{}, fmt.Errorf("%w: lock run: %v", ErrUnavailable, err)
	}
	var attempt agentAttempt
	err = tx.QueryRow(ctx, `SELECT a.agent_id::text, a.task_id::text, t.run_id::text,
		r.repository, COALESCE(t.reservation_id::text,''), a.state, r.catalog_sha256, r.snapshot_sha256,
		a.deadline_at, a.issued_at, t.deadline_seconds,
		a.assignment_version, a.fencing_token
		FROM task_attempts a JOIN tasks t ON t.id=a.task_id
		JOIN runs r ON r.id=t.run_id
		WHERE a.id=$1 AND a.assignment_id=$2 FOR UPDATE OF a`,
		attemptID, assignmentID).Scan(&attempt.AgentID, &attempt.TaskID, &attempt.RunID,
		&attempt.Repository, &attempt.ReservationID, &attempt.State, &attempt.CatalogSHA, &attempt.SnapshotSHA,
		&attempt.DeadlineAt, &attempt.IssuedAt, &attempt.DeadlineSeconds,
		&attempt.Version, &attempt.Fence)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentAttempt{}, ErrNotFound
	}
	if err != nil {
		return agentAttempt{}, fmt.Errorf("%w: find agent attempt: %v", ErrUnavailable, err)
	}
	if agent.EnrollmentReservationID != "" && attempt.ReservationID != agent.EnrollmentReservationID {
		return agentAttempt{}, ErrDenied
	}
	if attempt.AgentID != agent.ID || attempt.Version != version || attempt.Fence != fence {
		return agentAttempt{}, ErrConflict
	}
	if err := agentMayExecute(ctx, tx, agent, attempt.Repository); err != nil {
		return agentAttempt{}, err
	}
	return attempt, nil
}
