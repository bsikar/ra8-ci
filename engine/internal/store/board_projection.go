// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func authorizeAndBindCommand(actor BoardActor, before board.Snapshot, command board.Command, proof string) (board.Command, error) {
	if actor.boardID != before.BoardID {
		return nil, ErrDenied
	}
	switch c := command.(type) {
	case board.Enqueue:
		if c.Waiter.Holder != actor.id || !ValidID(c.Waiter.ID) || !ValidID(c.Waiter.LeaseID) || !classAllowed(actor, c.Waiter.Class) {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.CancelWaiter:
		if actor.role != "operator" && !ownsWaiter(before, c.WaiterID, actor.id) {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.RequestYield:
		if !ownsWaiter(before, c.WaiterID, actor.id) {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.BeginDrain:
		if !ownsLease(before, actor.id) {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.Release:
		if !ownsLease(before, actor.id) {
			return nil, ErrDenied
		}
		c.Actor, c.NeutralReceipt = actor.id, proof
		return c, nil
	case board.Extend:
		if !ownsLease(before, actor.id) {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.HolderHeartbeat:
		// Held to the same ownership rule as the other holder commands,
		// and the reducer fences the lease ID and generation on top of
		// it, so a superseded holder still beating is a denied action
		// rather than a board that reads as alive because something is
		// beating for it.
		if !ownsLease(before, actor.id) {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.AcknowledgeGrant:
		if actor.kind != "board_agent" || actor.role != "board_agent" {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.ObserveAgentGeneration:
		if actor.kind != "board_agent" || actor.role != "board_agent" {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.AgentUnavailable:
		if actor.kind != "system" && actor.kind != "board_agent" {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.BeginRecovery:
		if actor.role != "operator" {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.CompleteRecovery:
		if actor.role != "operator" {
			return nil, ErrDenied
		}
		// The request body cannot claim a higher agent generation. The
		// board-agent observation is a separate authenticated transition.
		c.Actor, c.NeutralReceipt, c.AgentHighWater = actor.id, proof, before.AgentHighWater
		return c, nil
	case board.Quarantine:
		if actor.role != "operator" && actor.kind != "system" {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	case board.Tick:
		if actor.kind != "system" {
			return nil, ErrDenied
		}
		c.Actor = actor.id
		return c, nil
	default:
		return nil, fmt.Errorf("%w: unsupported board command", ErrInvalid)
	}
}

func classAllowed(actor BoardActor, class board.Class) bool {
	switch class {
	case board.ClassHuman:
		return actor.kind == "human" && (actor.role == "board_human" || actor.role == "operator")
	case board.ClassCI:
		return actor.kind == "github_app" && actor.role == "submitter"
	case board.ClassAI:
		return actor.kind == "agent" && actor.role == "submitter"
	default:
		return false
	}
}

func ownsWaiter(snapshot board.Snapshot, waiterID, actorID string) bool {
	for _, waiter := range snapshot.Queue {
		if waiter.ID == waiterID && waiter.Holder == actorID {
			return true
		}
	}
	return false
}

func ownsLease(snapshot board.Snapshot, actorID string) bool {
	return snapshot.Lease != nil && snapshot.Lease.Holder == actorID
}

func validateBoardSQLBounds(snapshot board.Snapshot) error {
	if snapshot.Version > math.MaxInt64 || snapshot.Generation > math.MaxInt64 || snapshot.AgentHighWater > math.MaxInt64 || snapshot.NextSequence > math.MaxInt64 {
		return fmt.Errorf("%w: board counter exceeds PostgreSQL bigint", ErrConflict)
	}
	if snapshot.Lease != nil && snapshot.Lease.Generation > math.MaxInt64 {
		return fmt.Errorf("%w: lease generation exceeds PostgreSQL bigint", ErrConflict)
	}
	for _, waiter := range snapshot.Queue {
		if waiter.Sequence > math.MaxInt64 {
			return fmt.Errorf("%w: waiter sequence exceeds PostgreSQL bigint", ErrConflict)
		}
	}
	return nil
}

func persistBoardTransition(ctx context.Context, tx pgx.Tx, before, after board.Snapshot, command board.Command, events []board.Event) error {
	encoded, err := json.Marshal(after)
	if err != nil {
		return fmt.Errorf("%w: encode board: %v", ErrUnavailable, err)
	}
	tag, err := tx.Exec(ctx, `UPDATE board_snapshots SET version=$2, state=$3,
		updated_at=clock_timestamp() WHERE board_id=$1 AND version=$4`,
		after.BoardID, int64(after.Version), encoded, int64(before.Version))
	if err != nil || tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: board snapshot CAS: %v", ErrConflict, err)
	}
	if err := projectBoard(ctx, tx, before, after, command, events); err != nil {
		return err
	}
	// After the projection, because the sample references the lease row, and
	// inside this transaction, because a handoff that ended must not leave
	// the history describing it to a later pass that may never run.
	if err := recordYieldSample(ctx, tx, before, events); err != nil {
		return err
	}
	var seq int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(event_seq),0) FROM board_events WHERE board_id=$1", after.BoardID).Scan(&seq); err != nil {
		return fmt.Errorf("%w: board event sequence: %v", ErrUnavailable, err)
	}
	for _, event := range events {
		seq++
		id, err := NewID()
		if err != nil {
			return fmt.Errorf("%w: board event ID: %v", ErrUnavailable, err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO board_events
			(board_id,event_seq,id,snapshot_version,kind,happened_at,actor_id,waiter_id,lease_id,generation,reason)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			after.BoardID, seq, id, int64(after.Version), string(event.Kind), event.At,
			event.Actor, nullable(event.WaiterID), nullable(event.LeaseID), int64(event.Generation), event.Reason)
		if err != nil {
			return fmt.Errorf("%w: board event insert: %v", ErrUnavailable, err)
		}
		if err := appendAudit(ctx, tx, event.Actor, "board."+string(event.Kind), "board", after.BoardID,
			"recorded", string(before.Phase), string(after.Phase), "", map[string]any{
				"event_id": id, "lease_id": event.LeaseID, "generation": event.Generation,
				"reason": event.Reason,
			}); err != nil {
			return fmt.Errorf("%w: board audit insert: %v", ErrUnavailable, err)
		}
	}
	return nil
}

func projectBoard(ctx context.Context, tx pgx.Tx, before, after board.Snapshot, command board.Command, events []board.Event) error {
	state := "available"
	switch after.Phase {
	case board.GrantPending, board.Active, board.YieldRequested, board.Draining:
		state = "held"
	case board.RecoveryRequired, board.Recovering:
		state = "recovery_required"
	case board.Quarantined:
		state = "quarantined"
	}
	tag, err := tx.Exec(ctx, `UPDATE boards SET generation=$2, state=$3,
		recovery_required=$4, version=$5 WHERE id=$1`, after.BoardID,
		int64(after.Generation), state, state == "recovery_required" || state == "quarantined", int64(after.Version))
	if err != nil || tag.RowsAffected() != 1 {
		return fmt.Errorf("%w: project board state: %v", ErrConflict, err)
	}
	if enqueue, ok := command.(board.Enqueue); ok {
		for _, event := range events {
			if event.Kind == board.WaitQueued && event.WaiterID == enqueue.Waiter.ID {
				if err := insertBoardWaiter(ctx, tx, after.BoardID, enqueue.Waiter, event.At); err != nil {
					return err
				}
				break
			}
		}
	}
	for _, waiter := range after.Queue {
		if err := verifyBoardWaiter(ctx, tx, after.BoardID, waiter); err != nil {
			return err
		}
	}
	for _, waiter := range before.Queue {
		if !queueContains(after.Queue, waiter.ID) && (after.Lease == nil || after.Lease.WaiterID != waiter.ID) {
			tag, err := tx.Exec(ctx, `UPDATE board_waiters SET state='cancelled', ended_at=clock_timestamp()
				WHERE id=$1 AND board_id=$2 AND actor_id=$3 AND state='waiting'`, waiter.ID, after.BoardID, waiter.Holder)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("%w: project waiter exit: %v", ErrConflict, err)
			}
		}
	}
	if before.Lease != nil && liveBoardPhase(before.Phase) && (after.Lease == nil || before.Lease.ID != after.Lease.ID || !liveBoardPhase(after.Phase)) {
		endReason := "released"
		if after.Phase == board.RecoveryRequired || after.Phase == board.Recovering || after.Phase == board.Quarantined {
			endReason = "recovery_required"
		}
		for _, event := range events {
			if event.Kind == board.LeaseExpired {
				endReason = "expired"
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE board_leases SET state='ended', ended_at=clock_timestamp(),
			end_reason=$6, version=version+1 WHERE id=$1 AND board_id=$2 AND waiter_id=$3
			AND holder_id=$4 AND generation=$5 AND state IN ('pending','active')`,
			before.Lease.ID, after.BoardID, before.Lease.WaiterID, before.Lease.Holder, int64(before.Lease.Generation), endReason)
		if err != nil || tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: project lease end: %v", ErrConflict, err)
		}
	}
	if before.Lease != nil && (after.Lease == nil || before.Lease.ID != after.Lease.ID) {
		tag, err := tx.Exec(ctx, `UPDATE board_sessions SET ended_at=clock_timestamp(),phase=$4
			WHERE board_id=$1 AND lease_id=$2 AND owner_id=$3 AND ended_at IS NULL`,
			after.BoardID, before.Lease.ID, before.Lease.Holder, string(after.Phase))
		if err != nil || tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: project session end: %v", ErrConflict, err)
		}
	}
	if after.Lease != nil && liveBoardPhase(after.Phase) {
		lease := after.Lease
		leaseState := "active"
		if after.Phase == board.GrantPending {
			leaseState = "pending"
		}
		if before.Lease == nil || before.Lease.ID != lease.ID {
			_, err := tx.Exec(ctx, `INSERT INTO board_leases
				(id,board_id,waiter_id,generation,holder_id,priority,reason,requested_duration_seconds,
				granted_at,expires_at,yield_requested_at,state)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, lease.ID, after.BoardID, lease.WaiterID,
				int64(lease.Generation), lease.Holder, boardPriority(lease.Class), lease.Reason,
				ceilSeconds(lease.RequestedDuration), lease.GrantedAt, lease.ExpiresAt,
				nullTime(lease.YieldRequestedAt), leaseState)
			if err != nil {
				return fmt.Errorf("%w: project new lease: %v", ErrConflict, err)
			}
			tag, err = tx.Exec(ctx, `UPDATE board_waiters SET state='granted', ended_at=clock_timestamp()
				WHERE id=$1 AND board_id=$2 AND actor_id=$3 AND state='waiting'`,
				lease.WaiterID, after.BoardID, lease.Holder)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("%w: project granted waiter: %v", ErrConflict, err)
			}
			var revision, profile, policy string
			err = tx.QueryRow(ctx, `SELECT fixture_revision,profile_sha256,restore_policy
				FROM board_fixture_profiles WHERE board_id=$1`, after.BoardID).
				Scan(&revision, &profile, &policy)
			if err != nil {
				return fmt.Errorf("%w: approved fixture required for grant: %v", ErrDenied, err)
			}
			sessionID, err := NewID()
			if err != nil {
				return fmt.Errorf("%w: session ID: %v", ErrUnavailable, err)
			}
			_, err = tx.Exec(ctx, `INSERT INTO board_sessions
				(id,board_id,lease_id,owner_id,fixture_revision,profile_sha256,phase,restore_policy,metadata_version)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1)`,
				sessionID, after.BoardID, lease.ID, lease.Holder, revision, profile, string(after.Phase), policy)
			if err != nil {
				return fmt.Errorf("%w: project new session: %v", ErrConflict, err)
			}
		} else {
			tag, err := tx.Exec(ctx, `UPDATE board_leases SET expires_at=$6,yield_requested_at=$7,
				state=$8,version=version+1 WHERE id=$1 AND board_id=$2 AND waiter_id=$3
				AND holder_id=$4 AND generation=$5 AND state IN ('pending','active')`,
				lease.ID, after.BoardID, lease.WaiterID, lease.Holder, int64(lease.Generation),
				lease.ExpiresAt, nullTime(lease.YieldRequestedAt), leaseState)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("%w: project live lease: %v", ErrConflict, err)
			}
			tag, err = tx.Exec(ctx, `UPDATE board_sessions SET phase=$4 WHERE board_id=$1
				AND lease_id=$2 AND owner_id=$3 AND ended_at IS NULL`,
				after.BoardID, lease.ID, lease.Holder, string(after.Phase))
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("%w: project live session: %v", ErrConflict, err)
			}
		}
	}
	for _, event := range events {
		switch event.Kind {
		case board.RecoveryStarted:
			start, ok := command.(board.BeginRecovery)
			if !ok {
				return ErrConflict
			}
			tag, err := tx.Exec(ctx, `INSERT INTO board_recovery_context (board_id,plan_id)
				VALUES ($1,$2) ON CONFLICT (board_id) DO UPDATE SET plan_id=EXCLUDED.plan_id,
				started_at=clock_timestamp(),ended_at=NULL,version=board_recovery_context.version+1
				WHERE board_recovery_context.ended_at IS NOT NULL`, after.BoardID, start.PlanID)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("%w: recovery plan projection: %v", ErrConflict, err)
			}
		case board.RecoveryFinished:
			tag, err := tx.Exec(ctx, `UPDATE board_recovery_context SET ended_at=clock_timestamp(),version=version+1
				WHERE board_id=$1 AND ended_at IS NULL`, after.BoardID)
			if err != nil || tag.RowsAffected() != 1 {
				return fmt.Errorf("%w: recovery plan completion: %v", ErrConflict, err)
			}
		}
	}
	return nil
}

func insertBoardWaiter(ctx context.Context, tx pgx.Tx, boardID string, w board.Waiter, queuedAt time.Time) error {
	if !ValidID(w.ID) || !ValidID(w.LeaseID) || queuedAt.IsZero() {
		return fmt.Errorf("%w: board waiter cannot be projected", ErrConflict)
	}
	_, err := tx.Exec(ctx, `INSERT INTO board_waiters
		(id,board_id,actor_id,priority,reason,requested_duration_seconds,state,requested_at,request_id)
		VALUES ($1,$2,$3,$4,$5,$6,'waiting',$7,$8)`,
		w.ID, boardID, w.Holder, boardPriority(w.Class), w.Reason, ceilSeconds(w.Duration), queuedAt, w.ID)
	if err != nil {
		return fmt.Errorf("%w: project waiter: %v", ErrConflict, err)
	}
	return nil
}

func verifyBoardWaiter(ctx context.Context, tx pgx.Tx, boardID string, w board.Waiter) error {
	var actualBoard, actor, priority, reason, state string
	var duration int64
	err := tx.QueryRow(ctx, `SELECT board_id,actor_id,priority,reason,requested_duration_seconds,state
		FROM board_waiters WHERE id=$1 FOR SHARE`, w.ID).
		Scan(&actualBoard, &actor, &priority, &reason, &duration, &state)
	if err != nil || actualBoard != boardID || actor != w.Holder || priority != boardPriority(w.Class) ||
		reason != w.Reason || duration != ceilSeconds(w.Duration) || state != "waiting" {
		return fmt.Errorf("%w: queue waiter projection mismatch: %v", ErrConflict, err)
	}
	return nil
}

func queueContains(queue []board.Waiter, id string) bool {
	for _, w := range queue {
		if w.ID == id {
			return true
		}
	}
	return false
}

func boardPriority(class board.Class) string {
	switch class {
	case board.ClassHuman:
		return "human"
	case board.ClassCI:
		return "ci"
	default:
		return "agent"
	}
}

func liveBoardPhase(phase board.Phase) bool {
	return phase == board.GrantPending || phase == board.Active || phase == board.YieldRequested || phase == board.Draining
}

func ceilSeconds(d time.Duration) int64 {
	return int64((d + time.Second - 1) / time.Second)
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

func isSerializationFailure(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40001"
}
