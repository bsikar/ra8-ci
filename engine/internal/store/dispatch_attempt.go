// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/catalog"
	"github.com/bsikar/ra8-ci/engine/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// AcknowledgeAgentAssignment transitions issued -> running only after the
// agent proves it verified the exact source and catalog named in the grant.
func (s *Store) AcknowledgeAgentAssignment(ctx context.Context, certDER []byte, ack protocol.Ack) error {
	if s == nil || s.pool == nil {
		return ErrUnavailable
	}
	if ctx == nil || ack.Validate() != nil {
		return fmt.Errorf("%w: acknowledgment", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin acknowledgment: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	agent, err := agentForCertificate(ctx, tx, certDER)
	if err != nil {
		return err
	}
	if ack.HostFacts.OS != agent.OS {
		return ErrDenied
	}
	attempt, err := lockAgentAttempt(ctx, tx, agent, ack.AssignmentID, ack.AttemptID,
		ack.AssignmentVersion, ack.FencingToken)
	if err != nil {
		return err
	}
	if ack.CatalogSHA256 != attempt.CatalogSHA || ack.SourceSnapshotSHA256 != attempt.SnapshotSHA {
		return ErrConflict
	}
	if attempt.State != "issued" && attempt.State != "running" {
		return ErrConflict
	}
	if attempt.State == "issued" {
		var cancellationRequested bool
		if err := tx.QueryRow(ctx, `SELECT cancel_requested_at IS NOT NULL FROM runs WHERE id=$1`, attempt.RunID).Scan(&cancellationRequested); err != nil {
			return fmt.Errorf("%w: read run cancellation: %v", ErrUnavailable, err)
		}
		if cancellationRequested {
			if err := checkAttemptTransition(attempt.State, "cancelled"); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE task_attempts SET state='cancelled', ended_at=clock_timestamp(),
				evidence_complete=true, result_reason='run_cancelled_before_ack', version=version+1
				WHERE id=$1 AND state=$2`, ack.AttemptID, attempt.State); err != nil {
				return fmt.Errorf("%w: cancel unacknowledged attempt: %v", ErrUnavailable, err)
			}
			var taskState string
			if err := tx.QueryRow(ctx, `SELECT state FROM tasks WHERE id=$1 FOR UPDATE`,
				attempt.TaskID).Scan(&taskState); err != nil {
				return fmt.Errorf("%w: read task before cancelling: %v", ErrUnavailable, err)
			}
			// This attempt is cancelled either way, but the task belongs to
			// the run: a sibling attempt may already have ended it, so the
			// machine decides whether there is still an edge to take. The
			// UPDATE was fenced on state='running' with its tag discarded,
			// so a task that had moved was left alone while the audit below
			// still recorded a running -> cancelled move.
			if err := checkTaskTransition(taskState, "cancelled"); err == nil {
				if _, err := tx.Exec(ctx, `UPDATE tasks SET state='cancelled', ended_at=clock_timestamp(),
					version=version+1 WHERE id=$1 AND state=$2`, attempt.TaskID, taskState); err != nil {
					return fmt.Errorf("%w: cancel unacknowledged task: %v", ErrUnavailable, err)
				}
				if err := appendAudit(ctx, tx, agent.Principal, "task.cancelled_before_ack", "task",
					attempt.TaskID, "ok", taskState, "cancelled", attempt.RunID, map[string]any{"attempt_id": ack.AttemptID}); err != nil {
					return fmt.Errorf("%w: audit cancelled assignment: %v", ErrUnavailable, err)
				}
				if err := appendEvent(ctx, tx, attempt.RunID, "task.cancelled_before_ack", map[string]any{"task_id": attempt.TaskID, "attempt_id": ack.AttemptID}); err != nil {
					return fmt.Errorf("%w: event cancelled assignment: %v", ErrUnavailable, err)
				}
			}
			if err := closeRunIfTerminal(ctx, tx, attempt.RunID, agent.Principal); err != nil {
				return err
			}
			if err := tx.Commit(ctx); err != nil {
				return fmt.Errorf("%w: commit cancelled assignment: %v", ErrUnavailable, err)
			}
			return ErrConflict
		}
		var databaseNow time.Time
		if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&databaseNow); err != nil {
			return fmt.Errorf("%w: acknowledgment clock: %v", ErrUnavailable, err)
		}
		if !databaseNow.Before(attempt.DeadlineAt) {
			return ErrConflict
		}
		facts, _ := json.Marshal(ack.HostFacts)
		if err := checkAttemptTransition(attempt.State, "running"); err != nil {
			return err
		}
		// lockAgentAttempt holds FOR UPDATE on this row, so the state cannot
		// move under us. The fence says which edge the write is taking rather
		// than setting running over whatever it finds.
		tag, err := tx.Exec(ctx, `UPDATE task_attempts SET state='running', host_cores=$2,
			host_ram_bytes=$3, host_load=$4, host_facts=$5,
			agent_last_heartbeat_at=clock_timestamp(), version=version+1
			WHERE id=$1 AND state=$6`,
			ack.AttemptID, ack.HostFacts.Cores, ack.HostFacts.RAMBytes,
			ack.HostFacts.Load1, facts, attempt.State)
		if err != nil {
			return fmt.Errorf("%w: acknowledge attempt: %v", ErrUnavailable, err)
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: attempt moved under the acknowledgment", ErrConflict)
		}
		if err := recordResourceSample(ctx, tx, ack.AttemptID, ack.HostFacts); err != nil {
			return err
		}
		if err := appendAudit(ctx, tx, agent.Principal, "task.assignment.ack", "task",
			attempt.TaskID, "ok", attempt.State, "running", attempt.RunID,
			map[string]any{"attempt_id": ack.AttemptID}); err != nil {
			return fmt.Errorf("%w: audit acknowledgment: %v", ErrUnavailable, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit acknowledgment: %v", ErrUnavailable, err)
	}
	return nil
}

// SaveAgentLog enforces one global, gap-free sequence across both streams.
// Exact duplicate uploads are idempotent; altered replay is a conflict.
func (s *Store) SaveAgentLog(ctx context.Context, certDER []byte, chunk protocol.LogChunk) error {
	if s == nil || s.pool == nil {
		return ErrUnavailable
	}
	if ctx == nil || chunk.Validate() != nil {
		return fmt.Errorf("%w: log chunk", ErrInvalid)
	}
	data, _ := base64.StdEncoding.DecodeString(chunk.DataBase64)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin log: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	agent, err := agentForCertificate(ctx, tx, certDER)
	if err != nil {
		return err
	}
	attempt, err := lockAgentAttempt(ctx, tx, agent, chunk.AssignmentID, chunk.AttemptID,
		chunk.AssignmentVersion, chunk.FencingToken)
	if err != nil {
		return err
	}
	if attempt.State != "running" {
		return ErrConflict
	}
	var databaseNow time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&databaseNow); err != nil {
		return fmt.Errorf("%w: log clock: %v", ErrUnavailable, err)
	}
	if !databaseNow.Before(attempt.DeadlineAt.Add(agentEvidenceGrace)) {
		return ErrConflict
	}
	var maxSequence, totalBytes int64
	err = tx.QueryRow(ctx, `SELECT COALESCE(MAX(seq),0),
		COALESCE(SUM(octet_length(bytes)),0) FROM log_chunks
		WHERE attempt_id=$1`, chunk.AttemptID).Scan(&maxSequence, &totalBytes)
	if err != nil {
		return fmt.Errorf("%w: log sequence: %v", ErrUnavailable, err)
	}
	if chunk.Sequence <= maxSequence {
		var oldStream, oldSHA, oldStep string
		var oldData []byte
		err = tx.QueryRow(ctx, `SELECT stream, sha256, COALESCE(agent_step_key, ''), bytes FROM log_chunks
			WHERE attempt_id=$1 AND seq=$2`, chunk.AttemptID, chunk.Sequence).Scan(
			&oldStream, &oldSHA, &oldStep, &oldData)
		if err != nil || oldStream != chunk.Stream || oldSHA != chunk.SHA256 || oldStep != chunk.StepName || string(oldData) != string(data) {
			return ErrConflict
		}
	} else {
		if chunk.Sequence != maxSequence+1 || chunk.Sequence > maxAgentLogChunks ||
			totalBytes+int64(len(data)) > maxAgentLogBytes {
			return ErrConflict
		}
		_, err = tx.Exec(ctx, `INSERT INTO log_chunks
			(attempt_id, stream, seq, monotonic_offset_ns, sha256, bytes, agent_step_key)
			VALUES ($1,$2,$3,0,$4,$5,$6)`, chunk.AttemptID, chunk.Stream,
			chunk.Sequence, chunk.SHA256, data, chunk.StepName)
		if err != nil {
			return fmt.Errorf("%w: insert log: %v", ErrUnavailable, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit log: %v", ErrUnavailable, err)
	}
	return nil
}

// HeartbeatAgentAttempt returns only fenced, server-derived cancellation
// intent. A heartbeat never extends the task's immutable deadline.
func (s *Store) HeartbeatAgentAttempt(ctx context.Context, certDER []byte, heartbeat protocol.Heartbeat) (protocol.HeartbeatResponse, error) {
	if s == nil || s.pool == nil {
		return protocol.HeartbeatResponse{}, ErrUnavailable
	}
	if ctx == nil || heartbeat.Validate() != nil {
		return protocol.HeartbeatResponse{}, fmt.Errorf("%w: heartbeat", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return protocol.HeartbeatResponse{}, fmt.Errorf("%w: begin heartbeat: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	agent, err := agentForCertificate(ctx, tx, certDER)
	if err != nil {
		return protocol.HeartbeatResponse{}, err
	}
	if agent.OS != heartbeat.HostFacts.OS {
		return protocol.HeartbeatResponse{}, ErrDenied
	}
	attempt, err := lockAgentAttempt(ctx, tx, agent, heartbeat.AssignmentID,
		heartbeat.AttemptID, heartbeat.AssignmentVersion, heartbeat.FencingToken)
	if err != nil {
		return protocol.HeartbeatResponse{}, err
	}
	if attempt.State != "running" {
		return protocol.HeartbeatResponse{}, ErrConflict
	}
	facts, _ := json.Marshal(heartbeat.HostFacts)
	_, err = tx.Exec(ctx, `UPDATE task_attempts SET agent_last_heartbeat_at=clock_timestamp(),
		host_facts=$2 WHERE id=$1`, heartbeat.AttemptID, facts)
	if err != nil {
		return protocol.HeartbeatResponse{}, fmt.Errorf("%w: persist heartbeat: %v", ErrUnavailable, err)
	}
	if err := recordResourceSample(ctx, tx, heartbeat.AttemptID, heartbeat.HostFacts); err != nil {
		return protocol.HeartbeatResponse{}, err
	}
	var databaseNow time.Time
	var runCancelled bool
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp(), cancel_requested_at IS NOT NULL
		FROM runs WHERE id=$1`, attempt.RunID).Scan(&databaseNow, &runCancelled); err != nil {
		return protocol.HeartbeatResponse{}, fmt.Errorf("%w: heartbeat clock or run cancellation: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return protocol.HeartbeatResponse{}, fmt.Errorf("%w: commit heartbeat: %v", ErrUnavailable, err)
	}
	return protocol.HeartbeatResponse{SchemaVersion: protocol.Version,
		AssignmentVersion: heartbeat.AssignmentVersion, FencingToken: heartbeat.FencingToken,
		Cancel: runCancelled || !databaseNow.Before(attempt.DeadlineAt)}, nil
}

// CompleteAgentAttempt persists the terminal result, all step timings, task
// state and run outcome in one transaction. It refuses missing log evidence.
func (s *Store) CompleteAgentAttempt(ctx context.Context, certDER []byte, receipt protocol.TerminalReceipt, tasks *catalog.Catalog) error {
	if s == nil || s.pool == nil {
		return ErrUnavailable
	}
	if ctx == nil || receipt.Validate() != nil || tasks == nil {
		return fmt.Errorf("%w: terminal receipt", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin terminal receipt: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	agent, err := agentForCertificate(ctx, tx, certDER)
	if err != nil {
		return err
	}
	if agent.OS != receipt.HostFactsAtStart.OS || agent.OS != receipt.HostFactsAtEnd.OS {
		return ErrDenied
	}
	attempt, err := lockAgentAttempt(ctx, tx, agent, receipt.AssignmentID,
		receipt.AttemptID, receipt.AssignmentVersion, receipt.FencingToken)
	if err != nil {
		return err
	}
	if attempt.State != "running" || receipt.CatalogSHA256 != attempt.CatalogSHA ||
		receipt.SourceSnapshotSHA256 != attempt.SnapshotSHA || attempt.CatalogSHA != tasks.Digest() {
		return ErrConflict
	}
	var taskName string
	err = tx.QueryRow(ctx, `SELECT name FROM tasks WHERE id=$1`, attempt.TaskID).Scan(&taskName)
	if err != nil {
		return fmt.Errorf("%w: terminal task: %v", ErrUnavailable, err)
	}
	definition, found := tasks.Task(taskName)
	if !found || len(receipt.Steps) > len(definition.Steps) || !definition.WorkerScopeAllowed(agent.canWriteReservation(attempt.ReservationID)) {
		return ErrConflict
	}
	if receipt.Outcome == "succeeded" && len(receipt.Steps) != len(definition.Steps) {
		return ErrConflict
	}
	if len(receipt.Steps) < len(definition.Steps) && receipt.EvidenceComplete {
		return ErrConflict
	}
	for ordinal, step := range receipt.Steps {
		if step.Name != definition.Steps[ordinal].Name {
			return ErrConflict
		}
		if step.StartedAt.Before(receipt.StartedAt) || step.EndedAt.After(receipt.EndedAt) ||
			step.DurationNS > receipt.DurationNS ||
			(receipt.Outcome == "succeeded" && (step.ExitCode != 0 || step.TimedOut || step.Cancelled)) {
			return ErrConflict
		}
	}
	maxReportedDuration := time.Duration(attempt.DeadlineSeconds)*time.Second + agentEvidenceGrace
	if receipt.DurationNS > maxReportedDuration.Nanoseconds() ||
		receipt.EndedAt.Sub(receipt.StartedAt) > maxReportedDuration+5*time.Second {
		return ErrConflict
	}
	if err := verifyReceiptLogs(ctx, tx, receipt); err != nil {
		return err
	}
	if err := recordResourceSample(ctx, tx, receipt.AttemptID, receipt.HostFactsAtEnd); err != nil {
		return err
	}
	var databaseNow time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&databaseNow); err != nil {
		return fmt.Errorf("%w: terminal clock: %v", ErrUnavailable, err)
	}
	if !databaseNow.Before(attempt.DeadlineAt.Add(agentEvidenceGrace)) {
		return ErrConflict
	}
	for ordinal, step := range receipt.Steps {
		stepState := "succeeded"
		if step.TimedOut {
			stepState = "timed_out"
		} else if step.Cancelled {
			stepState = "cancelled"
		} else if step.ExitCode != 0 {
			stepState = "failed"
		}
		_, err = tx.Exec(ctx, `INSERT INTO task_steps
			(attempt_id, step_key, ordinal, phase, started_at, ended_at,
			 duration_ns, state, child_exit_code)
			VALUES ($1,$2,$3,'execute',$4,$5,$6,$7,$8)`, receipt.AttemptID,
			step.Name, ordinal, step.StartedAt, step.EndedAt, step.DurationNS,
			stepState, step.ExitCode)
		if err != nil {
			return fmt.Errorf("%w: terminal step: %v", ErrConflict, err)
		}
	}
	// The downgrade of an unverifiable green is the store's rule, not this
	// call site's: taskResultFor states it once for both write sites. Unlike
	// FinishAttempt, where validAttemptResult makes the case unreachable, an
	// agent receipt can carry succeeded with incomplete evidence, and the
	// attempt is recorded with the same downgraded result as its task.
	result := taskResultFor(receipt.Outcome, receipt.EvidenceComplete)
	if err := checkAttemptTransition(attempt.State, result); err != nil {
		return err
	}
	var taskState string
	if err := tx.QueryRow(ctx, `SELECT state FROM tasks WHERE id=$1 FOR UPDATE`,
		attempt.TaskID).Scan(&taskState); err != nil {
		return fmt.Errorf("%w: read task before finishing: %v", ErrUnavailable, err)
	}
	if err := checkTaskTransition(taskState, result); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE task_attempts SET state=$2,
		ended_at=clock_timestamp(), child_exit_code=$3, hit_deadline=$4,
		evidence_complete=$5, result_reason=$6, version=version+1
		WHERE id=$1 AND state=$7`, receipt.AttemptID, result,
		receipt.ChildExitCode, receipt.TimedOut, receipt.EvidenceComplete,
		nullable(receipt.ErrorCode), attempt.State)
	if err != nil {
		return fmt.Errorf("%w: terminal attempt: %v", ErrUnavailable, err)
	}
	// Fenced on the state the check was made against, and checked: a task
	// that moved under the receipt is a conflict, not a silent no-op with an
	// audit record claiming the move happened.
	tag, err := tx.Exec(ctx, `UPDATE tasks SET state=$2, ended_at=clock_timestamp(),
		version=version+1 WHERE id=$1 AND state=$3`, attempt.TaskID, result, taskState)
	if err != nil {
		return fmt.Errorf("%w: terminal task state: %v", ErrUnavailable, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: task moved under the terminal receipt", ErrConflict)
	}
	if err := appendAudit(ctx, tx, agent.Principal, "task.attempt.finished", "task",
		attempt.TaskID, "ok", taskState, result, attempt.RunID,
		map[string]any{"attempt_id": receipt.AttemptID, "evidence_complete": receipt.EvidenceComplete,
			"final_log_sequence": receipt.FinalLogSequence}); err != nil {
		return fmt.Errorf("%w: terminal audit: %v", ErrUnavailable, err)
	}
	if err := appendEvent(ctx, tx, attempt.RunID, "attempt.finished", map[string]any{
		"task_id": attempt.TaskID, "attempt_id": receipt.AttemptID, "result": result}); err != nil {
		return fmt.Errorf("%w: terminal event: %v", ErrUnavailable, err)
	}
	if result != "succeeded" {
		if err := skipDescendants(ctx, tx, attempt.RunID, attempt.TaskID, agent.Principal); err != nil {
			return err
		}
	}
	if err := closeRunIfTerminal(ctx, tx, attempt.RunID, agent.Principal); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("%w: commit terminal receipt: %v", ErrUnavailable, err)
	}
	return nil
}

const (
	agentEvidenceGrace = 60 * time.Second
	agentReaperGrace   = 65 * time.Second
	maxAgentLogBytes   = 64 << 20
	maxAgentLogChunks  = 4096
)

func verifyReceiptLogs(ctx context.Context, tx pgx.Tx, receipt protocol.TerminalReceipt) error {
	type stepLog struct {
		stdout, stderr           hash.Hash
		stdoutBytes, stderrBytes int64
	}
	logs := make(map[string]*stepLog, len(receipt.Steps))
	for _, step := range receipt.Steps {
		if step.Name == "" || logs[step.Name] != nil {
			return ErrConflict
		}
		logs[step.Name] = &stepLog{stdout: sha256.New(), stderr: sha256.New()}
	}
	rows, err := tx.Query(ctx, `SELECT seq, stream, agent_step_key, bytes FROM log_chunks WHERE attempt_id=$1 ORDER BY seq`, receipt.AttemptID)
	if err != nil {
		return fmt.Errorf("%w: read terminal logs: %v", ErrUnavailable, err)
	}
	defer rows.Close()
	var last int64
	for rows.Next() {
		var seq int64
		var stream, stepName string
		var data []byte
		if err := rows.Scan(&seq, &stream, &stepName, &data); err != nil {
			return fmt.Errorf("%w: scan terminal log: %v", ErrUnavailable, err)
		}
		step := logs[stepName]
		if seq != last+1 || step == nil {
			return ErrConflict
		}
		switch stream {
		case "stdout":
			_, _ = step.stdout.Write(data)
			step.stdoutBytes += int64(len(data))
		case "stderr":
			_, _ = step.stderr.Write(data)
			step.stderrBytes += int64(len(data))
		default:
			return ErrConflict
		}
		last = seq
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: terminal log rows: %v", ErrUnavailable, err)
	}
	if last != receipt.FinalLogSequence {
		return ErrConflict
	}
	if len(receipt.Steps) == 0 {
		if last != 0 {
			return ErrConflict
		}
		return nil
	}
	for _, summary := range receipt.Steps {
		step := logs[summary.Name]
		if step.stdoutBytes != summary.StdoutBytes || step.stderrBytes != summary.StderrBytes ||
			hex.EncodeToString(step.stdout.Sum(nil)) != summary.StdoutSHA256 ||
			hex.EncodeToString(step.stderr.Sum(nil)) != summary.StderrSHA256 {
			return ErrConflict
		}
	}
	return nil
}
