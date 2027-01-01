// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/jackc/pgx/v5"
)

// BoardActor is issued only after a verified mTLS peer is mapped to a board
// grant. Its fields are private so an HTTP body cannot manufacture identity.
type BoardActor struct {
	id          string
	kind        string
	role        string
	boardID     string
	repository  string
	certificate string
}

func (a BoardActor) ID() string   { return a.id }
func (a BoardActor) Kind() string { return a.kind }
func (a BoardActor) Role() string { return a.role }

// CanPublishTelemetry reports whether this authenticated board actor is allowed
// to ingest read-only VCOM/telemetry frames for a board (board_agent or operator).
func (a BoardActor) CanPublishTelemetry() bool {
	return (a.kind == "board_agent" && a.role == "board_agent") ||
		(a.kind == "human" && a.role == "operator")
}

// ListBoards returns all persisted HIL board snapshots ordered by board ID.
func (s *Store) ListBoards(ctx context.Context) ([]board.Snapshot, error) {
	return s.ListDashboardBoards(ctx)
}

// AuthorizeBoardPeer binds a verified TLS leaf to an active board-scoped grant.
// Operator grants may be repository-wide; all other grants name the board.
func (s *Store) AuthorizeBoardPeer(ctx context.Context, peer *tls.ConnectionState, repository, boardID string) (BoardActor, error) {
	if s == nil || s.pool == nil {
		return BoardActor{}, ErrDenied
	}
	// The peer rules live in checkedBoardPeer, which holds the verified leaf
	// to its own validity window as well as to the verified chain: the
	// listener decides that window once, at the handshake, and requests keep
	// arriving on that connection long after.
	if err := checkedBoardPeer(peer, repository, boardID, time.Now()); err != nil {
		return BoardActor{}, err
	}
	sum := sha256.Sum256(peer.PeerCertificates[0].Raw)
	var actor BoardActor
	err := s.pool.QueryRow(ctx, `SELECT p.principal_id, p.kind, g.role FROM api_principals p
		JOIN api_grants g ON g.principal_id=p.principal_id
		WHERE p.cert_sha256=$1 AND p.revoked_at IS NULL AND p.expires_at>clock_timestamp()
		AND g.repository=$2 AND (g.board_id=$3 OR (g.board_id='' AND g.role='operator'))
		AND g.role IN ('board_human','board_agent','submitter','operator')
		AND ((p.kind='human' AND g.role IN ('board_human','operator'))
			OR (p.kind='board_agent' AND g.role='board_agent')
			OR (p.kind IN ('github_app','agent') AND g.role='submitter'))
		ORDER BY CASE g.role WHEN 'operator' THEN 0 WHEN 'board_agent' THEN 1
		WHEN 'board_human' THEN 2 ELSE 3 END LIMIT 1`,
		hex.EncodeToString(sum[:]), repository, boardID).Scan(&actor.id, &actor.kind, &actor.role)
	if errors.Is(err, pgx.ErrNoRows) {
		return BoardActor{}, ErrDenied
	}
	if err != nil {
		return BoardActor{}, fmt.Errorf("%w: board authorization: %v", ErrUnavailable, err)
	}
	actor.boardID = boardID
	actor.repository = repository
	actor.certificate = hex.EncodeToString(sum[:])
	return actor, nil
}

// NeutralChallenge freezes the state and approved fixture context that the
// board agent must attest before a release or recovery can become authoritative.
type NeutralChallenge struct {
	ID              string    `json:"id"`
	Nonce           string    `json:"nonce"`
	BoardID         string    `json:"board_id"`
	Purpose         string    `json:"purpose"`
	LeaseID         string    `json:"lease_id,omitempty"`
	Generation      uint64    `json:"generation"`
	SnapshotVersion uint64    `json:"snapshot_version"`
	AgentHighWater  uint64    `json:"agent_high_water"`
	FixtureRevision string    `json:"fixture_revision"`
	ProfileSHA256   string    `json:"profile_sha256"`
	RestorePolicy   string    `json:"restore_policy"`
	RecoveryPlanID  string    `json:"recovery_plan_id,omitempty"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
}

// NeutralSubmission contains untrusted receipt bytes and a persisted one-use
// challenge ID. The store verifies and consumes both in the transition tx.
type NeutralSubmission struct {
	ChallengeID string
	Receipt     []byte
}

// NeutralReceiptVerifier authenticates the board agent and proves neutral
// hardware state for every field of the exact database-issued challenge.
type NeutralReceiptVerifier interface {
	VerifyNeutralReceipt(context.Context, NeutralChallenge, []byte) error
}

// IssueBoardNeutralChallenge derives a one-use challenge from the locked
// snapshot and its pinned fixture/recovery context. Missing context fails shut.
func (s *Store) IssueBoardNeutralChallenge(ctx context.Context, actor BoardActor, expectedVersion uint64, purpose string) (NeutralChallenge, error) {
	if s == nil || s.pool == nil || actor.id == "" || actor.kind == "system" || !validBoardID(actor.boardID) || expectedVersion > math.MaxInt64 || (purpose != "release" && purpose != "recovery") {
		return NeutralChallenge{}, fmt.Errorf("%w: neutral challenge request", ErrInvalid)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: begin challenge: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))", actor.boardID); err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: board lock: %v", ErrUnavailable, err)
	}
	if err := revalidateBoardActor(ctx, tx, actor); err != nil {
		return NeutralChallenge{}, err
	}
	snapshot, err := loadOrCreateBoard(ctx, tx, actor.boardID)
	if err != nil {
		return NeutralChallenge{}, err
	}
	if snapshot.Version != expectedVersion {
		return NeutralChallenge{}, fmt.Errorf("%w: stale board version", ErrConflict)
	}
	if purpose == "release" {
		if !ownsLease(snapshot, actor.id) || !liveBoardPhase(snapshot.Phase) {
			return NeutralChallenge{}, ErrDenied
		}
	} else if actor.role != "operator" || snapshot.Phase != board.Recovering {
		return NeutralChallenge{}, ErrDenied
	}
	challenge, err := neutralContext(ctx, tx, snapshot, purpose)
	if err != nil {
		return NeutralChallenge{}, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: challenge entropy: %v", ErrUnavailable, err)
	}
	challenge.Nonce = hex.EncodeToString(nonce[:])
	challenge.ID, err = NewID()
	if err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: challenge ID: %v", ErrUnavailable, err)
	}
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&challenge.IssuedAt); err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: challenge clock: %v", ErrUnavailable, err)
	}
	if purpose == "release" && !challenge.IssuedAt.Before(snapshot.Lease.ExpiresAt) {
		return NeutralChallenge{}, fmt.Errorf("%w: lease expired before challenge", ErrConflict)
	}
	challenge.ExpiresAt = challenge.IssuedAt.Add(30 * time.Second)
	_, err = tx.Exec(ctx, `INSERT INTO board_neutral_challenges
		(id,nonce,board_id,purpose,lease_id,generation,snapshot_version,agent_high_water,
		fixture_revision,profile_sha256,restore_policy,recovery_plan_id,issued_at,expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		challenge.ID, challenge.Nonce, challenge.BoardID, challenge.Purpose,
		nullable(challenge.LeaseID), int64(challenge.Generation), int64(challenge.SnapshotVersion),
		int64(challenge.AgentHighWater), challenge.FixtureRevision, challenge.ProfileSHA256,
		challenge.RestorePolicy, nullable(challenge.RecoveryPlanID), challenge.IssuedAt, challenge.ExpiresAt)
	if err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: persist challenge: %v", ErrUnavailable, err)
	}
	if err := appendAudit(ctx, tx, actor.id, "board.neutral_challenge.issued", "board", actor.boardID,
		"ok", "", "", "", map[string]any{"challenge_id": challenge.ID, "purpose": purpose, "snapshot_version": snapshot.Version}); err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: challenge audit: %v", ErrUnavailable, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return NeutralChallenge{}, fmt.Errorf("%w: challenge commit: %v", ErrUnavailable, err)
	}
	return challenge, nil
}

// TickBoard is a server-clock maintenance transition. It never accepts an
// HTTP principal or a user-selected priority.
func (s *Store) TickBoard(ctx context.Context, boardID string, expectedVersion uint64, now time.Time) (board.Snapshot, []board.Event, error) {
	return s.applyBoardCommand(ctx, BoardActor{id: "ra8ci-server", kind: "system", role: "system", boardID: boardID},
		board.Tick{Actor: "ra8ci-server"}, expectedVersion, nil, nil, now)
}

// ApplyBoardCommand serializes one reducer transition with all events, audit,
// and typed board projections. If Apply rejects a command after expiring a
// lease, the expiry and denial still commit before the command error returns.
func (s *Store) ApplyBoardCommand(ctx context.Context, actor BoardActor, command board.Command, expectedVersion uint64, neutral *NeutralSubmission, verifier NeutralReceiptVerifier, now time.Time) (board.Snapshot, []board.Event, error) {
	if actor.kind == "system" {
		return board.Snapshot{}, nil, ErrDenied
	}
	return s.applyBoardCommand(ctx, actor, command, expectedVersion, neutral, verifier, now)
}

func (s *Store) applyBoardCommand(ctx context.Context, actor BoardActor, command board.Command, expectedVersion uint64, neutral *NeutralSubmission, verifier NeutralReceiptVerifier, now time.Time) (board.Snapshot, []board.Event, error) {
	if s == nil || s.pool == nil || actor.id == "" || !validBoardID(actor.boardID) || command == nil || now.IsZero() || expectedVersion > math.MaxInt64 {
		return board.Snapshot{}, nil, fmt.Errorf("%w: board transition arguments", ErrInvalid)
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		return board.Snapshot{}, nil, fmt.Errorf("%w: begin board transition: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 1))", actor.boardID); err != nil {
		return board.Snapshot{}, nil, fmt.Errorf("%w: board lock: %v", ErrUnavailable, err)
	}
	if err := revalidateBoardActor(ctx, tx, actor); err != nil {
		return board.Snapshot{}, nil, err
	}
	before, err := loadOrCreateBoard(ctx, tx, actor.boardID)
	if err != nil {
		return board.Snapshot{}, nil, err
	}
	if before.Version != expectedVersion {
		err = fmt.Errorf("%w: board version %d, expected %d", ErrConflict, before.Version, expectedVersion)
		return before, nil, auditBoardDenial(ctx, tx, actor, err)
	}
	trustedCommand, err := authorizeAndBindCommand(actor, before, command, "")
	if err != nil {
		return before, nil, auditBoardDenial(ctx, tx, actor, err)
	}
	var proofError error
	if _, release := trustedCommand.(board.Release); release {
		proof, verifyErr := consumeNeutral(ctx, tx, before, "release", neutral, verifier)
		proofError = verifyErr
		trustedCommand, _ = authorizeAndBindCommand(actor, before, command, proof)
	} else if _, recovery := trustedCommand.(board.CompleteRecovery); recovery {
		proof, verifyErr := consumeNeutral(ctx, tx, before, "recovery", neutral, verifier)
		proofError = verifyErr
		trustedCommand, _ = authorizeAndBindCommand(actor, before, command, proof)
	} else if neutral != nil {
		return before, nil, auditBoardDenial(ctx, tx, actor, ErrDenied)
	}
	var missingNeutralError error
	if release, ok := trustedCommand.(board.Release); ok && release.NeutralReceipt == "" {
		missingNeutralError = &board.Error{Code: board.RecoveryNecessary, Detail: "release requires verified neutral receipt"}
	}
	after, events, commandErr := board.Apply(before, trustedCommand, now.UTC())
	if err := board.Validate(after); err != nil {
		return before, nil, fmt.Errorf("%w: reducer returned invalid board: %v", ErrConflict, err)
	}
	if err := validateBoardSQLBounds(after); err != nil {
		return before, nil, err
	}
	write, writeErr := boardWriteFor(before, after, trustedCommand, events)
	if writeErr != nil {
		return before, nil, writeErr
	}
	switch write {
	case writeTransition:
		if err := persistBoardTransition(ctx, tx, before, after, trustedCommand, events); err != nil {
			return before, nil, err
		}
	case writeLiveness:
		if err := persistBoardLiveness(ctx, tx, before, after); err != nil {
			return before, nil, err
		}
	}
	if commandErr == nil && proofError == nil {
		reconciledBy := ""
		switch c := trustedCommand.(type) {
		case board.Release:
			if c.NeutralReceipt != "" {
				reconciledBy = "neutral_release"
			}
		case board.CompleteRecovery:
			if c.NeutralReceipt != "" {
				reconciledBy = "neutral_recovery"
			}
		}
		if reconciledBy != "" {
			tag, closeErr := tx.Exec(ctx, "UPDATE board_segments SET ended_at=clock_timestamp(), outcome='failed' WHERE board_id=$1 AND ended_at IS NULL", actor.boardID)
			if closeErr != nil {
				return before, nil, fmt.Errorf("%w: reconcile interrupted board segments: %v", ErrUnavailable, closeErr)
			}
			if tag.RowsAffected() > 0 {
				if err := appendAudit(ctx, tx, actor.id, "board.segment.reconciled", "board", actor.boardID, "ok", "", "", "", map[string]any{"count": tag.RowsAffected(), "proof": reconciledBy}); err != nil {
					return before, nil, fmt.Errorf("%w: segment reconciliation audit: %v", ErrUnavailable, err)
				}
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		if isSerializationFailure(err) {
			return before, nil, fmt.Errorf("%w: concurrent board transition: %v", ErrConflict, err)
		}
		return before, nil, fmt.Errorf("%w: commit board transition: %v", ErrUnavailable, err)
	}
	if commandErr == nil && missingNeutralError != nil {
		return after, events, missingNeutralError
	}
	if proofError != nil && (commandErr == nil || board.IsCode(commandErr, board.InvalidArgument)) {
		return after, events, proofError
	}
	return after, events, commandErr
}

// GetBoard returns a consistent snapshot. It never creates a board on read.
func (s *Store) GetBoard(ctx context.Context, boardID string) (board.Snapshot, error) {
	if s == nil || s.pool == nil {
		return board.Snapshot{}, ErrUnavailable
	}
	if ctx == nil || !validBoardID(boardID) {
		return board.Snapshot{}, fmt.Errorf("%w: board ID", ErrInvalid)
	}
	var version int64
	var raw []byte
	err := s.pool.QueryRow(ctx, "SELECT version, state FROM board_snapshots WHERE board_id=$1", boardID).Scan(&version, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return board.Snapshot{}, ErrNotFound
	}
	if err != nil {
		return board.Snapshot{}, fmt.Errorf("%w: board read: %v", ErrUnavailable, err)
	}
	var snapshot board.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil || snapshot.BoardID != boardID || snapshot.Version != uint64(version) {
		return board.Snapshot{}, fmt.Errorf("%w: board snapshot is corrupt", ErrUnavailable)
	}
	if err := board.Validate(snapshot); err != nil {
		return board.Snapshot{}, fmt.Errorf("%w: board snapshot is invalid: %v", ErrUnavailable, err)
	}
	return snapshot, nil
}

func validBoardID(id string) bool {
	return len(id) > 0 && len(id) <= 128 && strings.TrimSpace(id) == id
}

func revalidateBoardActor(ctx context.Context, tx pgx.Tx, actor BoardActor) error {
	if actor.kind == "system" && actor.id == "ra8ci-server" && actor.role == "system" {
		return nil
	}
	if actor.certificate == "" || actor.repository == "" {
		return ErrDenied
	}
	var id string
	err := tx.QueryRow(ctx, `SELECT p.principal_id FROM api_principals p
		JOIN api_grants g ON g.principal_id=p.principal_id
		WHERE p.cert_sha256=$1 AND p.principal_id=$2 AND p.kind=$3
		AND p.revoked_at IS NULL AND p.expires_at>clock_timestamp()
		AND g.repository=$4 AND g.role=$5
		AND (g.board_id=$6 OR (g.board_id='' AND g.role='operator'))
		LIMIT 1`, actor.certificate, actor.id, actor.kind,
		actor.repository, actor.role, actor.boardID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDenied
	}
	if isSerializationFailure(err) {
		return fmt.Errorf("%w: board actor grant changed concurrently: %v", ErrConflict, err)
	}
	if err != nil {
		return fmt.Errorf("%w: revalidate board actor: %v", ErrUnavailable, err)
	}
	return nil
}

func loadOrCreateBoard(ctx context.Context, tx pgx.Tx, boardID string) (board.Snapshot, error) {
	var version int64
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT version, state FROM board_snapshots WHERE board_id=$1 FOR UPDATE", boardID).Scan(&version, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		var existing int
		err = tx.QueryRow(ctx, "SELECT COUNT(*) FROM boards WHERE id=$1", boardID).Scan(&existing)
		if err != nil {
			return board.Snapshot{}, fmt.Errorf("%w: board bootstrap check: %v", ErrUnavailable, err)
		}
		if existing != 0 {
			return board.Snapshot{}, fmt.Errorf("%w: typed board exists without reducer snapshot", ErrConflict)
		}
		initial, newErr := board.New(boardID)
		if newErr != nil {
			return board.Snapshot{}, newErr
		}
		encoded, newErr := json.Marshal(initial)
		if newErr != nil {
			return board.Snapshot{}, fmt.Errorf("%w: encode initial board: %v", ErrUnavailable, newErr)
		}
		if _, newErr = tx.Exec(ctx, "INSERT INTO boards (id, generation, state, version) VALUES ($1,0,'available',0)", boardID); newErr != nil {
			return board.Snapshot{}, fmt.Errorf("%w: create board: %v", ErrUnavailable, newErr)
		}
		if _, newErr = tx.Exec(ctx, "INSERT INTO board_snapshots (board_id, version, state) VALUES ($1,0,$2)", boardID, encoded); newErr != nil {
			return board.Snapshot{}, fmt.Errorf("%w: create board snapshot: %v", ErrUnavailable, newErr)
		}
		return initial, nil
	}
	if err != nil {
		if isSerializationFailure(err) {
			return board.Snapshot{}, fmt.Errorf("%w: concurrent board snapshot update: %v", ErrConflict, err)
		}
		return board.Snapshot{}, fmt.Errorf("%w: load board snapshot: %v", ErrUnavailable, err)
	}
	var snapshot board.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil || snapshot.BoardID != boardID || snapshot.Version != uint64(version) {
		return board.Snapshot{}, fmt.Errorf("%w: board snapshot is corrupt", ErrUnavailable)
	}
	if err := board.Validate(snapshot); err != nil {
		return board.Snapshot{}, fmt.Errorf("%w: board snapshot is invalid: %v", ErrUnavailable, err)
	}
	return snapshot, nil
}
