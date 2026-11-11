//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8ci/internal/protocol"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The store-side log and event ceilings against the integration database.
//
// Each bound is proved on both sides of its edge: the exact ceiling is
// accepted or served, and one unit past it is refused with the store's
// contract error rather than silently truncated or carried through.

func runningCeilingAttempt(t *testing.T, ctx context.Context) (*Store, *pgxpool.Pool, []byte, *protocol.Assignment) {
	t.Helper()
	st, pool, cert, cat, _, facts := dispatchFixture(t)
	grant, err := st.ClaimAgentTask(ctx, cert, facts, cat, strings.Repeat("a", 40))
	if err != nil || grant == nil {
		t.Fatalf("claim failed: %+v, %v", grant, err)
	}
	err = st.AcknowledgeAgentAssignment(ctx, cert, protocol.Ack{
		SchemaVersion: protocol.Version, AssignmentID: grant.AssignmentID,
		AttemptID: grant.AttemptID, AssignmentVersion: grant.AssignmentVersion,
		FencingToken: grant.FencingToken, CatalogSHA256: grant.CatalogSHA256,
		SourceSnapshotSHA256: grant.Source.SnapshotSHA256, HostFacts: facts,
	})
	if err != nil {
		t.Fatalf("acknowledge failed: %v", err)
	}
	return st, pool, cert, grant
}

func agentLogChunkFor(grant *protocol.Assignment, sequence int64, data []byte) protocol.LogChunk {
	sum := sha256.Sum256(data)
	return protocol.LogChunk{
		SchemaVersion:     protocol.Version,
		AssignmentID:      grant.AssignmentID,
		AttemptID:         grant.AttemptID,
		AssignmentVersion: grant.AssignmentVersion,
		FencingToken:      grant.FencingToken,
		Sequence:          sequence,
		Stream:            "stdout",
		StepName:          "format-tree-check",
		DataBase64:        base64.StdEncoding.EncodeToString(data),
		SHA256:            hex.EncodeToString(sum[:]),
	}
}

func seedLogChunkRange(t *testing.T, ctx context.Context, pool *pgxpool.Pool, attemptID string, firstSeq, lastSeq int64, data []byte) {
	t.Helper()
	sum := sha256.Sum256(data)
	_, err := pool.Exec(ctx, `INSERT INTO log_chunks
		(attempt_id, stream, seq, monotonic_offset_ns, sha256, bytes, agent_step_key)
		SELECT $1, 'stdout', seq, 0, $2, $3, 'format-tree-check'
		FROM generate_series($4::bigint, $5::bigint) AS seq`,
		attemptID, hex.EncodeToString(sum[:]), data, firstSeq, lastSeq)
	if err != nil {
		t.Fatalf("seed log_chunks %d..%d: %v", firstSeq, lastSeq, err)
	}
}

func TestIntegrationAgentLogChunkCountCeiling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, pool, cert, grant := runningCeilingAttempt(t, ctx)

	oneByte := []byte("x")
	seedLogChunkRange(t, ctx, pool, grant.AttemptID, 1, maxAgentLogChunks-1, oneByte)

	if err := st.SaveAgentLog(ctx, cert, agentLogChunkFor(grant, maxAgentLogChunks, oneByte)); err != nil {
		t.Fatalf("chunk at maxAgentLogChunks (%d) was refused: %v", maxAgentLogChunks, err)
	}
	err := st.SaveAgentLog(ctx, cert, agentLogChunkFor(grant, maxAgentLogChunks+1, oneByte))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("chunk at maxAgentLogChunks+1 (%d) returned %v, want ErrConflict", maxAgentLogChunks+1, err)
	}

	var maxSeq int64
	if err := pool.QueryRow(ctx, `SELECT COALESCE(MAX(seq), 0) FROM log_chunks WHERE attempt_id=$1`, grant.AttemptID).Scan(&maxSeq); err != nil {
		t.Fatal(err)
	}
	if maxSeq != maxAgentLogChunks {
		t.Fatalf("stored max seq = %d, want %d", maxSeq, maxAgentLogChunks)
	}
}

func TestIntegrationAgentLogByteTotalCeiling(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, pool, cert, grant := runningCeilingAttempt(t, ctx)

	const maxChunkColumnBytes = 65536
	const fullChunks = (maxAgentLogBytes - 10) / maxChunkColumnBytes
	const remainderBytes = (maxAgentLogBytes - 10) % maxChunkColumnBytes

	seedLogChunkRange(t, ctx, pool, grant.AttemptID, 1, fullChunks, bytes.Repeat([]byte("a"), maxChunkColumnBytes))
	seedLogChunkRange(t, ctx, pool, grant.AttemptID, fullChunks+1, fullChunks+1, bytes.Repeat([]byte("b"), remainderBytes))

	var seededBytes int64
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(octet_length(bytes)), 0) FROM log_chunks WHERE attempt_id=$1`, grant.AttemptID).Scan(&seededBytes); err != nil {
		t.Fatal(err)
	}
	if seededBytes != maxAgentLogBytes-10 {
		t.Fatalf("seeded bytes = %d, want %d", seededBytes, maxAgentLogBytes-10)
	}

	atCeilingSeq := int64(fullChunks + 2)
	if err := st.SaveAgentLog(ctx, cert, agentLogChunkFor(grant, atCeilingSeq, bytes.Repeat([]byte("c"), 10))); err != nil {
		t.Fatalf("10-byte chunk reaching maxAgentLogBytes (%d) was refused: %v", maxAgentLogBytes, err)
	}
	err := st.SaveAgentLog(ctx, cert, agentLogChunkFor(grant, atCeilingSeq+1, []byte("d")))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("1-byte chunk past maxAgentLogBytes returned %v, want ErrConflict", err)
	}

	var finalBytes int64
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(octet_length(bytes)), 0) FROM log_chunks WHERE attempt_id=$1`, grant.AttemptID).Scan(&finalBytes); err != nil {
		t.Fatal(err)
	}
	if finalBytes != maxAgentLogBytes {
		t.Fatalf("stored total bytes = %d, want %d", finalBytes, maxAgentLogBytes)
	}
}

func createRunWithEventOfBytes(t *testing.T, ctx context.Context, st *Store, pool *pgxpool.Pool, targetBytes int) string {
	t.Helper()
	in := testRun()
	in.IdempotencyKey = "run-" + mustID(t)
	in.RequestSHA256 = strings.Repeat("d", 64)
	run, err := st.CreateRun(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	// Postgres renders a single-key jsonb object as text with one space after
	// the colon, so building in that canonical form keeps both the input
	// literal and the stored text representation at targetBytes.
	const prefix, suffix = `{"p": "`, `"}`
	payload := prefix + strings.Repeat("p", targetBytes-len(prefix)-len(suffix)) + suffix
	if len(payload) != targetBytes {
		t.Fatalf("built payload length = %d, want %d", len(payload), targetBytes)
	}
	eventID := mustID(t)
	_, err = pool.Exec(ctx, `INSERT INTO run_events (run_id, event_seq, id, kind, data)
		SELECT $1, COALESCE(MAX(event_seq), 0) + 1, $2, 'ceiling.probe', $3::jsonb
		FROM run_events WHERE run_id = $1`, run.ID, eventID, payload)
	if err != nil {
		t.Fatalf("insert run_events (%d bytes): %v", targetBytes, err)
	}
	var storedLen int
	if err := pool.QueryRow(ctx, `SELECT length(data::text) FROM run_events WHERE id=$1`, eventID).Scan(&storedLen); err != nil {
		t.Fatal(err)
	}
	if storedLen != targetBytes {
		t.Fatalf("stored text length = %d, want %d", storedLen, targetBytes)
	}
	return run.ID
}

func TestIntegrationRunEventSizeCeiling(t *testing.T) {
	st, pool := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	exactRunID := createRunWithEventOfBytes(t, ctx, st, pool, maxRunEventBytes)
	page, err := st.RunEvents(ctx, exactRunID, 0, MaxEventPageSize)
	if err != nil {
		t.Fatalf("run event at maxRunEventBytes (%d) was refused: %v", maxRunEventBytes, err)
	}
	if len(page.Events) != 2 || len(page.Events[1].Data) != maxRunEventBytes {
		t.Fatalf("events=%d second-len=%d, want 2 and %d", len(page.Events), len(page.Events[1].Data), maxRunEventBytes)
	}

	overRunID := createRunWithEventOfBytes(t, ctx, st, pool, maxRunEventBytes+1)
	if _, err := st.RunEvents(ctx, overRunID, 0, MaxEventPageSize); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("run event at maxRunEventBytes+1 (%d) returned %v, want ErrUnavailable", maxRunEventBytes+1, err)
	}
}
