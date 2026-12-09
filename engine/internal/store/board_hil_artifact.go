// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ReadBoardPinnedArtifact serves the bytes of the one closed artifact a
// running HIL attempt's catalog declaration pins, to the board agent that
// claimed the attempt. Every fact it checks is re-derived from the record,
// never trusted from the request: the caller must still be a live board
// agent, the attempt must be running and claimed by this actor through its
// audit trail, and the requested path must be exactly the path the catalog
// declaration pins through the run's own task edges. A request for anything
// else refuses.
func (s *Store) ReadBoardPinnedArtifact(ctx context.Context, actor BoardActor,
	hilAttemptID, requestedPath string, definitions HILDefinitionCatalog) ([]byte, error) {
	if s == nil || s.pool == nil || ctx == nil || actor.kind != "board_agent" ||
		actor.role != "board_agent" || !validBoardID(actor.boardID) ||
		!ValidID(hilAttemptID) || requestedPath == "" ||
		definitions == nil || definitions.Digest() == "" {
		return nil, fmt.Errorf("%w: board pinned artifact read arguments", ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: begin pinned artifact read: %v", ErrUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := revalidateBoardActor(ctx, tx, actor); err != nil {
		return nil, err
	}
	var taskID, taskName, runID, attemptState, scope string
	err = tx.QueryRow(ctx, `SELECT t.id::text,t.name,t.run_id::text,a.state,t.scope
		FROM task_attempts a JOIN tasks t ON t.id=a.task_id WHERE a.id=$1`,
		hilAttemptID).Scan(&taskID, &taskName, &runID, &attemptState, &scope)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("%w: read pinned artifact attempt: %v", ErrUnavailable, err)
	}
	if attemptState != "running" || scope != "hil" {
		return nil, fmt.Errorf("%w: artifact read outside a running HIL attempt", ErrDenied)
	}
	var claimed bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit
		WHERE actor_id=$1 AND action='board.hil.attempt_claimed' AND target_type='attempt'
		AND target_id=$2)`, actor.id, hilAttemptID).Scan(&claimed)
	if err != nil {
		return nil, fmt.Errorf("%w: verify HIL claim audit: %v", ErrUnavailable, err)
	}
	if !claimed {
		return nil, fmt.Errorf("%w: board agent did not claim this HIL attempt", ErrDenied)
	}
	definition, found := definitions.Task(taskName)
	if !found || definition.Scope != "hil" || definition.HIL == nil ||
		definition.HIL.BoardID != actor.boardID {
		return nil, fmt.Errorf("%w: artifact read names no HIL task on this board", ErrConflict)
	}
	if requestedPath != definition.HIL.Artifact.Path {
		return nil, fmt.Errorf("%w: requested path is not the pinned artifact path", ErrDenied)
	}
	rows, err := readPinnedArtifactRows(ctx, tx, runID, taskID, definition.HIL.Artifact.FromTask)
	if err != nil {
		return nil, err
	}
	pinned, err := pinArtifactResolution(rows, definition.HIL.Artifact)
	if err != nil {
		return nil, err
	}
	chunks, err := tx.Query(ctx, `SELECT bytes FROM agent_artifact_chunks
		WHERE attempt_id=$1 AND path=$2 ORDER BY seq`, pinned.AttemptID, pinned.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: read pinned artifact bytes: %v", ErrUnavailable, err)
	}
	defer chunks.Close()
	data := make([]byte, 0, pinned.TotalBytes)
	sum := sha256.New()
	for chunks.Next() {
		var part []byte
		if err := chunks.Scan(&part); err != nil {
			return nil, fmt.Errorf("%w: scan pinned artifact chunk: %v", ErrUnavailable, err)
		}
		data = append(data, part...)
		sum.Write(part)
	}
	if err := chunks.Err(); err != nil {
		return nil, fmt.Errorf("%w: stream pinned artifact chunks: %v", ErrUnavailable, err)
	}
	if int64(len(data)) != pinned.TotalBytes {
		return nil, fmt.Errorf("%w: pinned artifact holds %d bytes, its record says %d",
			ErrConflict, len(data), pinned.TotalBytes)
	}
	if hex.EncodeToString(sum.Sum(nil)) != pinned.SHA256 {
		return nil, fmt.Errorf("%w: pinned artifact bytes do not match their recorded digest", ErrConflict)
	}
	return data, nil
}
