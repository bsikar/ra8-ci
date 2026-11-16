//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func assertAppendOnlyErr(t *testing.T, err error, op string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s unexpectedly succeeded; expected append-only rejection", op)
	}
	if !strings.Contains(err.Error(), "audit is append-only") {
		t.Fatalf("%s failed with %v, want %q", op, err, "audit is append-only")
	}
}

func execExpectAppendOnlyTx(t *testing.T, ctx context.Context, tx pgx.Tx, op, query string, args ...any) {
	t.Helper()
	// Use a savepoint so the expected trigger exception does not abort tx.
	sp, err := tx.Begin(ctx)
	if err != nil {
		t.Fatalf("%s begin savepoint: %v", op, err)
	}
	_, execErr := sp.Exec(ctx, query, args...)
	assertAppendOnlyErr(t, execErr, op)
	if rbErr := sp.Rollback(ctx); rbErr != nil {
		t.Fatalf("%s rollback savepoint: %v", op, rbErr)
	}
}

func verifyConcurrentPoolOpsWhileTxOpen(t *testing.T, ctx context.Context, pool *pgxpool.Pool, attID, otherID string, now time.Time) string {
	t.Helper()
	_, delErr := pool.Exec(ctx, "DELETE FROM hil_observations WHERE id = $1", otherID)
	assertAppendOnlyErr(t, delErr, "concurrent DELETE on hil_observations")

	_, updErr := pool.Exec(ctx, "UPDATE hil_observations SET duration_ns = 2000000 WHERE id = $1", otherID)
	assertAppendOnlyErr(t, updErr, "concurrent UPDATE on hil_observations")

	insertedID := seedHILObs(t, ctx, pool, attID, now)
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM hil_observations WHERE id = $1", insertedID)
	return insertedID
}

func verifyTxScopedHILGuards(t *testing.T, ctx context.Context, tx pgx.Tx, otherID, atCutoffID, newerID string) {
	t.Helper()
	execExpectAppendOnlyTx(t, ctx, tx, "in-tx UPDATE on hil_observations",
		"UPDATE hil_observations SET duration_ns = 2000000 WHERE id = $1", otherID)
	execExpectAppendOnlyTx(t, ctx, tx, "in-tx DELETE at cutoff boundary",
		"DELETE FROM hil_observations WHERE id = $1", atCutoffID)
	execExpectAppendOnlyTx(t, ctx, tx, "in-tx DELETE newer than cutoff",
		"DELETE FROM hil_observations WHERE id = $1", newerID)
}

func TestIntegrationRetentionConcurrentHILAppendOnly(t *testing.T) {
	_, pool := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	now := time.Now().UTC().Truncate(time.Microsecond)
	cutoff := now.Add(-180 * 24 * time.Hour)
	_, attID := seedRunHierarchy(t, ctx, pool, false, now.Add(-200*24*time.Hour), time.Time{})
	expiredID := seedHILObs(t, ctx, pool, attID, cutoff.Add(-time.Hour))
	otherID := seedHILObs(t, ctx, pool, attID, cutoff.Add(-2*time.Hour))
	atCutoffID := seedHILObs(t, ctx, pool, attID, cutoff)
	newerID := seedHILObs(t, ctx, pool, attID, cutoff.Add(time.Hour))

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	if err := setHILPruneScope(ctx, tx, true, cutoff); err != nil {
		t.Fatalf("enable hil_observations prune scope: %v", err)
	}
	tag, err := tx.Exec(ctx, "DELETE FROM hil_observations WHERE id = $1", expiredID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("scoped DELETE of expired row failed: tag=%v err=%v", tag, err)
	}

	insertedID := verifyConcurrentPoolOpsWhileTxOpen(t, ctx, pool, attID, otherID, now)
	verifyTxScopedHILGuards(t, ctx, tx, otherID, atCutoffID, newerID)

	if err := setHILPruneScope(ctx, tx, false, time.Time{}); err != nil {
		t.Fatalf("clear hil_observations prune scope: %v", err)
	}
	execExpectAppendOnlyTx(t, ctx, tx, "in-tx DELETE after scope cleared",
		"DELETE FROM hil_observations WHERE id = $1", otherID)

	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit scoped prune tx: %v", err)
	}
	assertRowState(t, ctx, pool, false, "SELECT 1 FROM hil_observations WHERE id = $1", expiredID)
	for _, keepID := range []string{otherID, atCutoffID, newerID, insertedID} {
		assertRowState(t, ctx, pool, true, "SELECT 1 FROM hil_observations WHERE id = $1", keepID)
	}
	_, postErr := pool.Exec(ctx, "DELETE FROM hil_observations WHERE id = $1", otherID)
	assertAppendOnlyErr(t, postErr, "post-commit DELETE on hil_observations")
}

func countPruneAuditSince(t *testing.T, ctx context.Context, pool *pgxpool.Pool, since time.Time) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx,
		"SELECT count(*) FROM audit WHERE action = 'db.prune' AND happened_at >= $1", since).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func assertSafetyRowsExist(t *testing.T, ctx context.Context, pool *pgxpool.Pool, attID string, ib1, ib2 [3]string, hilIDs ...string) {
	t.Helper()
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM log_chunks WHERE attempt_id = $1", attID)
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM resource_samples WHERE attempt_id = $1", attID)
	qInbox := "SELECT 1 FROM github_scaleset_inbox WHERE scale_set_id=$1 AND session_id=$2 AND message_id=$3"
	assertRowState(t, ctx, pool, true, qInbox, ib1[0], ib1[1], ib1[2])
	assertRowState(t, ctx, pool, true, qInbox, ib2[0], ib2[1], ib2[2])
	for _, id := range hilIDs {
		assertRowState(t, ctx, pool, true, "SELECT 1 FROM hil_observations WHERE id = $1", id)
	}
}

func runMidPruneCancelCase(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time, cancelTable, attID string, ib1, ib2 [3]string, hilIDs ...string) {
	t.Helper()
	var callStart time.Time
	if err := pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&callStart); err != nil {
		t.Fatal(err)
	}
	policy := DefaultRetentionPolicy()
	policy.BatchSize = 1

	pruneCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	_, err := pruneWithBatchHook(pruneCtx, pool, policy, now, func(table string, _ int64) {
		if table == cancelTable {
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("prune cancelled at %s: got err=%v, want context.Canceled", cancelTable, err)
	}

	assertSafetyRowsExist(t, ctx, pool, attID, ib1, ib2, hilIDs...)
	if n := countPruneAuditSince(t, ctx, pool, callStart); n != 0 {
		t.Fatalf("cancelled prune committed %d db.prune audit rows, want 0", n)
	}
	_, delErr := pool.Exec(ctx, "DELETE FROM hil_observations WHERE id = $1", hilIDs[0])
	assertAppendOnlyErr(t, delErr, "post-cancel direct DELETE on hil_observations")
}

func TestIntegrationRetentionMidPruneCancellationAtomicity(t *testing.T) {
	_, pool := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	now := time.Now().UTC().Truncate(time.Microsecond)
	_, attID := seedRunHierarchy(t, ctx, pool, true, now.Add(-92*24*time.Hour), now.Add(-91*24*time.Hour))
	t91, t92 := now.Add(-91*24*time.Hour), now.Add(-92*24*time.Hour)
	s1, se1, m1 := seedInbox(t, ctx, pool, &t92, &t91)
	s2, se2, m2 := seedInbox(t, ctx, pool, &t92, &t91)
	ib1, ib2 := [3]string{s1, se1, m1}, [3]string{s2, se2, m2}
	hil1 := seedHILObs(t, ctx, pool, attID, now.Add(-181*24*time.Hour))
	hil2 := seedHILObs(t, ctx, pool, attID, now.Add(-182*24*time.Hour))

	t.Run("cancel after inbox batch", func(t *testing.T) {
		runMidPruneCancelCase(t, ctx, pool, now, "github_scaleset_inbox", attID, ib1, ib2, hil1, hil2)
	})
	t.Run("cancel mid hil_observations loop", func(t *testing.T) {
		runMidPruneCancelCase(t, ctx, pool, now, "hil_observations", attID, ib1, ib2, hil1, hil2)
	})
}
