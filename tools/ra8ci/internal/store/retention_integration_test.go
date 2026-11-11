//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func seedRunHierarchy(t *testing.T, ctx context.Context, pool *pgxpool.Pool, isTerminal bool, started, ended time.Time) (string, string) {
	t.Helper()
	runID, taskID, attemptID := mustID(t), mustID(t), mustID(t)
	runState, taskState, attemptState := "running", "running", "running"
	var runResult, runEnded, taskEnded, attemptEnded any
	if isTerminal {
		runState, taskState, attemptState = "terminal", "succeeded", "succeeded"
		runResult, runEnded = "succeeded", ended
		taskEnded, attemptEnded = ended, ended
	}

	insertRunHierarchyRows(t, ctx, pool, runID, taskID, attemptID, runState, runResult, started, runEnded, taskState, taskEnded, attemptState, attemptEnded)
	insertAttemptChildren(t, ctx, pool, attemptID)
	return runID, attemptID
}

func insertRunHierarchyRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, runID, taskID, attemptID, runState string, runResult any, started time.Time, runEnded any, taskState string, taskEnded any, attemptState string, attemptEnded any) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO runs
		(id, trigger, actor_id, repository, commit_sha, snapshot_sha256, catalog_sha256,
		 state, execution_result, started_at, ended_at)
		VALUES ($1, 'itest', 'tester', 'test/repo', $2, $3, $4, $5, $6, $7, $8)`,
		runID, strings.Repeat("a", 40), strings.Repeat("b", 64), strings.Repeat("c", 64),
		runState, runResult, started, runEnded); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO tasks
		(id, run_id, task_key, name, tier, scope, deadline_seconds, state, started_at, ended_at)
		VALUES ($1, $2, 'tk', 'task', 'required', 'runner', 60, $3, $4, $5)`,
		taskID, runID, taskState, started, taskEnded); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO task_attempts
		(id, task_id, attempt_no, state, engine, started_at, ended_at, deadline_at)
		VALUES ($1, $2, 1, $3, 'host', $4, $5, $6)`,
		attemptID, taskID, attemptState, started, attemptEnded, started.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func insertAttemptChildren(t *testing.T, ctx context.Context, pool *pgxpool.Pool, attemptID string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO log_chunks
		(attempt_id, stream, seq, monotonic_offset_ns, sha256, bytes)
		VALUES ($1, 'stdout', 0, 0, $2, $3)`,
		attemptID, strings.Repeat("0", 64), []byte("test log")); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO resource_samples
		(attempt_id, sample_no, monotonic_offset_ns, interval_ns)
		VALUES ($1, 0, 0, 1000000000)`,
		attemptID); err != nil {
		t.Fatal(err)
	}
}

func seedInbox(t *testing.T, ctx context.Context, pool *pgxpool.Pool, rcv, proc *time.Time) (string, string, string) {
	t.Helper()
	ssID, sessID, msgID := "ss-"+mustID(t), "sess-"+mustID(t), "msg-"+mustID(t)
	if _, err := pool.Exec(ctx, `INSERT INTO github_scaleset_inbox
		(scale_set_id, session_id, message_id, payload, received_at, processed_at)
		VALUES ($1, $2, $3, '{}'::jsonb, $4, $5)`,
		ssID, sessID, msgID, rcv, proc); err != nil {
		t.Fatal(err)
	}
	return ssID, sessID, msgID
}

func seedIdemKey(t *testing.T, ctx context.Context, pool *pgxpool.Pool, expiresAt time.Time) (string, string) {
	t.Helper()
	pID, key := "pr-"+mustID(t), "k-"+mustID(t)
	if _, err := pool.Exec(ctx, `INSERT INTO idempotency_keys
		(principal_id, method, path, key, request_sha256, response_status, response_body, expires_at)
		VALUES ($1, 'POST', '/test', $2, $3, 200, '{}'::jsonb, $4)`,
		pID, key, strings.Repeat("1", 64), expiresAt); err != nil {
		t.Fatal(err)
	}
	return pID, key
}

func seedHILObs(t *testing.T, ctx context.Context, pool *pgxpool.Pool, attemptID string, obsAt time.Time) string {
	t.Helper()
	obsID := mustID(t)
	bModel := "board-" + mustID(t)
	if _, err := pool.Exec(ctx, `INSERT INTO hil_observations
		(id, attempt_id, manifest_path, board_model, fixture_revision, profile_sha256,
		 program_family, mode, step_key, duration_ns, succeeded, evidence_complete, timed_out, observed_at)
		VALUES ($1, $2, 'examples/demo/hil.conf', $3, 'rev-1', $4, 'fam', 'alive', 'step',
		 1000000, true, true, false, $5)`,
		obsID, attemptID, bModel, strings.Repeat("2", 64), obsAt); err != nil {
		t.Fatal(err)
	}
	return obsID
}

func checkExists(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, args ...any) bool {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(ctx, "SELECT EXISTS ("+query+")", args...).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

func verifyInitialSeedExists(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	attA, attB, attC string, inbox1, inbox2, inbox3 [3]string, idem1, idem2 [2]string, hil1, hil2 string) {
	t.Helper()
	for _, att := range []string{attA, attB, attC} {
		if !checkExists(t, ctx, pool, "SELECT 1 FROM log_chunks WHERE attempt_id = $1", att) ||
			!checkExists(t, ctx, pool, "SELECT 1 FROM resource_samples WHERE attempt_id = $1", att) {
			t.Fatalf("chunks/samples for %s missing", att)
		}
	}
	for _, ib := range [][3]string{inbox1, inbox2, inbox3} {
		q := "SELECT 1 FROM github_scaleset_inbox WHERE scale_set_id=$1 AND session_id=$2 AND message_id=$3"
		if !checkExists(t, ctx, pool, q, ib[0], ib[1], ib[2]) {
			t.Fatalf("inbox row %v missing", ib)
		}
	}
	for _, idm := range [][2]string{idem1, idem2} {
		q := "SELECT 1 FROM idempotency_keys WHERE principal_id=$1 AND method='POST' AND path='/test' AND key=$2"
		if !checkExists(t, ctx, pool, q, idm[0], idm[1]) {
			t.Fatalf("idempotency row %v missing", idm)
		}
	}
	if !checkExists(t, ctx, pool, "SELECT 1 FROM hil_observations WHERE id=$1", hil1) ||
		!checkExists(t, ctx, pool, "SELECT 1 FROM hil_observations WHERE id=$1", hil2) {
		t.Fatalf("hil observation missing")
	}
}

func verifyPostPruneState(t *testing.T, ctx context.Context, pool *pgxpool.Pool,
	attA, attB, attC string, inbox1, inbox2, inbox3 [3]string, idem1, idem2 [2]string, hil1, hil2 string) {
	t.Helper()
	assertRowState(t, ctx, pool, false, "SELECT 1 FROM log_chunks WHERE attempt_id = $1", attA)
	assertRowState(t, ctx, pool, false, "SELECT 1 FROM resource_samples WHERE attempt_id = $1", attA)
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM log_chunks WHERE attempt_id = $1", attB)
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM resource_samples WHERE attempt_id = $1", attB)
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM log_chunks WHERE attempt_id = $1", attC)
	assertRowState(t, ctx, pool, true, "SELECT 1 FROM resource_samples WHERE attempt_id = $1", attC)

	qInbox := "SELECT 1 FROM github_scaleset_inbox WHERE scale_set_id=$1 AND session_id=$2 AND message_id=$3"
	assertRowState(t, ctx, pool, false, qInbox, inbox1[0], inbox1[1], inbox1[2])
	assertRowState(t, ctx, pool, true, qInbox, inbox2[0], inbox2[1], inbox2[2])
	assertRowState(t, ctx, pool, true, qInbox, inbox3[0], inbox3[1], inbox3[2])

	qIdem := "SELECT 1 FROM idempotency_keys WHERE principal_id=$1 AND method='POST' AND path='/test' AND key=$2"
	assertRowState(t, ctx, pool, false, qIdem, idem1[0], idem1[1])
	assertRowState(t, ctx, pool, true, qIdem, idem2[0], idem2[1])

	qHIL := "SELECT 1 FROM hil_observations WHERE id=$1"
	assertRowState(t, ctx, pool, false, qHIL, hil1)
	assertRowState(t, ctx, pool, true, qHIL, hil2)
}

func assertRowState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, wantExists bool, query string, args ...any) {
	t.Helper()
	exists := checkExists(t, ctx, pool, query, args...)
	if exists != wantExists {
		t.Fatalf("query %s with args %v: got exists=%v, want %v", query, args, exists, wantExists)
	}
}

func verifyAuditRecord(t *testing.T, ctx context.Context, pool *pgxpool.Pool, callStart time.Time) {
	t.Helper()
	var auditCount int
	var reasonJSON []byte
	err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(MAX(reason::text), '')
		FROM audit WHERE action = 'db.prune' AND happened_at >= $1`, callStart).Scan(&auditCount, &reasonJSON)
	if err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expected exactly 1 db.prune audit row, got %d", auditCount)
	}

	var reason struct {
		Deleted map[string]int64  `json:"deleted"`
		Cutoffs map[string]string `json:"cutoffs"`
	}
	if err := json.Unmarshal(reasonJSON, &reason); err != nil {
		t.Fatalf("failed to unmarshal audit reason: %v", err)
	}
	for _, target := range pruneTargets {
		if _, ok := reason.Deleted[target.table]; !ok {
			t.Fatalf("audit reason deleted missing table key %q", target.table)
		}
	}
}

func seedTestEntities(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time) (string, string, string, [3]string, [3]string, [3]string, [2]string, [2]string, string, string) {
	t.Helper()
	_, attA := seedRunHierarchy(t, ctx, pool, true, now.Add(-92*24*time.Hour), now.Add(-91*24*time.Hour))
	_, attB := seedRunHierarchy(t, ctx, pool, true, now.Add(-90*24*time.Hour), now.Add(-89*24*time.Hour))
	_, attC := seedRunHierarchy(t, ctx, pool, false, now.Add(-200*24*time.Hour), time.Time{})

	t91, t92 := now.Add(-91*24*time.Hour), now.Add(-92*24*time.Hour)
	t89, t90 := now.Add(-89*24*time.Hour), now.Add(-90*24*time.Hour)
	t200 := now.Add(-200 * 24 * time.Hour)

	s1, se1, m1 := seedInbox(t, ctx, pool, &t92, &t91)
	s2, se2, m2 := seedInbox(t, ctx, pool, &t90, &t89)
	s3, se3, m3 := seedInbox(t, ctx, pool, &t200, nil)

	p1, k1 := seedIdemKey(t, ctx, pool, now.Add(-24*time.Hour))
	p2, k2 := seedIdemKey(t, ctx, pool, now.Add(24*time.Hour))

	hil1 := seedHILObs(t, ctx, pool, attC, now.Add(-181*24*time.Hour))
	hil2 := seedHILObs(t, ctx, pool, attC, now.Add(-179*24*time.Hour))

	return attA, attB, attC, [3]string{s1, se1, m1}, [3]string{s2, se2, m2}, [3]string{s3, se3, m3}, [2]string{p1, k1}, [2]string{p2, k2}, hil1, hil2
}

func assertBatchLoopPrunes(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time) {
	t.Helper()
	t91, t92 := now.Add(-91*24*time.Hour), now.Add(-92*24*time.Hour)
	s1, se1, m1 := seedInbox(t, ctx, pool, &t92, &t91)
	s2, se2, m2 := seedInbox(t, ctx, pool, &t92, &t91)

	policy := DefaultRetentionPolicy()
	policy.BatchSize = 1
	counts, err := Prune(ctx, pool, policy, now)
	if err != nil {
		t.Fatalf("Prune with BatchSize=1 failed: %v", err)
	}
	var inboxDeleted int64
	for _, c := range counts {
		if c.Table == "github_scaleset_inbox" {
			inboxDeleted = c.Deleted
		}
	}
	if inboxDeleted < 2 {
		t.Fatalf("expected at least 2 inbox deletions with BatchSize=1, got %d", inboxDeleted)
	}

	qInbox := "SELECT 1 FROM github_scaleset_inbox WHERE scale_set_id=$1 AND session_id=$2 AND message_id=$3"
	assertRowState(t, ctx, pool, false, qInbox, s1, se1, m1)
	assertRowState(t, ctx, pool, false, qInbox, s2, se2, m2)
}

func assertImmediateRePruneIsZero(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time) {
	t.Helper()
	var callStart time.Time
	if err := pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&callStart); err != nil {
		t.Fatal(err)
	}
	zeroCounts, err := Prune(ctx, pool, DefaultRetentionPolicy(), now)
	if err != nil {
		t.Fatalf("second Prune failed: %v", err)
	}
	for _, c := range zeroCounts {
		if c.Deleted != 0 {
			t.Fatalf("table %s deleted %d rows on immediate re-prune, want 0", c.Table, c.Deleted)
		}
	}
	var secondAuditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit WHERE action = 'db.prune' AND happened_at >= $1`,
		callStart).Scan(&secondAuditCount); err != nil {
		t.Fatal(err)
	}
	if secondAuditCount != 0 {
		t.Fatalf("expected 0 audit rows on second prune, got %d", secondAuditCount)
	}
}

func TestIntegrationRetentionPrune(t *testing.T) {
	_, pool := integrationStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	now := time.Now().UTC()
	attA, attB, attC, ib1, ib2, ib3, idm1, idm2, hil1, hil2 := seedTestEntities(t, ctx, pool, now)

	// 1. PruneDryRun first
	dryCounts, err := PruneDryRun(ctx, pool, DefaultRetentionPolicy(), now)
	if err != nil {
		t.Fatalf("PruneDryRun failed: %v", err)
	}
	if len(dryCounts) != len(pruneTargets) {
		t.Fatalf("dryCounts length %d != %d", len(dryCounts), len(pruneTargets))
	}
	verifyInitialSeedExists(t, ctx, pool, attA, attB, attC, ib1, ib2, ib3, idm1, idm2, hil1, hil2)

	// 2. Prune
	var callStart time.Time
	if err := pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&callStart); err != nil {
		t.Fatal(err)
	}
	pruneCounts, err := Prune(ctx, pool, DefaultRetentionPolicy(), now)
	if err != nil {
		t.Fatalf("Prune failed: %v", err)
	}
	if len(pruneCounts) != len(pruneTargets) {
		t.Fatalf("pruneCounts length %d != %d", len(pruneCounts), len(pruneTargets))
	}
	verifyPostPruneState(t, ctx, pool, attA, attB, attC, ib1, ib2, ib3, idm1, idm2, hil1, hil2)

	// 3. Exactly one audit row with action = 'db.prune'
	verifyAuditRecord(t, ctx, pool, callStart)

	// 4. Batch loop repeats with BatchSize: 1
	assertBatchLoopPrunes(t, ctx, pool, now)

	// 5. Run Prune again at once: every count is 0, no audit row
	assertImmediateRePruneIsZero(t, ctx, pool, now)
}
