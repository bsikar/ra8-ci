// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/board"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RetentionPolicy says how long each history table keeps rows. Zero values are invalid.
type RetentionPolicy struct {
	TerminalEvidence time.Duration // log_chunks, agent_artifact_chunks, resource_samples
	Processed        time.Duration // processed github_scaleset_inbox rows, demand_deliveries
	YieldSamples     time.Duration // board_yield_samples
	HILObservations  time.Duration // hil_observations
	TelemetryRaw     time.Duration // commit_telemetry, pr_cost_telemetry (rolled up before delete)
	BatchSize        int           // rows deleted per statement
}

// DefaultRetentionPolicy: 90d, 90d, 2*board.MaxHandoffSampleAge, 180d, 5000.
func DefaultRetentionPolicy() RetentionPolicy {
	return RetentionPolicy{
		TerminalEvidence: 90 * 24 * time.Hour,
		Processed:        90 * 24 * time.Hour,
		YieldSamples:     2 * board.MaxHandoffSampleAge,
		HILObservations:  180 * 24 * time.Hour,
		TelemetryRaw:     90 * 24 * time.Hour,
		BatchSize:        5000,
	}
}

// Validate: every duration > 0; 1 <= BatchSize <= 50000;
// YieldSamples >= board.MaxHandoffSampleAge. Errors wrap ErrInvalid and name the field.
func (p RetentionPolicy) Validate() error {
	if p.TerminalEvidence <= 0 {
		return fmt.Errorf("%w: TerminalEvidence must be greater than zero", ErrInvalid)
	}
	if p.Processed <= 0 {
		return fmt.Errorf("%w: Processed must be greater than zero", ErrInvalid)
	}
	if p.YieldSamples <= 0 {
		return fmt.Errorf("%w: YieldSamples must be greater than zero", ErrInvalid)
	}
	if p.YieldSamples < board.MaxHandoffSampleAge {
		return fmt.Errorf("%w: YieldSamples must be at least board.MaxHandoffSampleAge", ErrInvalid)
	}
	if p.HILObservations <= 0 {
		return fmt.Errorf("%w: HILObservations must be greater than zero", ErrInvalid)
	}
	if p.TelemetryRaw <= 0 {
		return fmt.Errorf("%w: TelemetryRaw must be greater than zero", ErrInvalid)
	}
	if p.BatchSize < 1 || p.BatchSize > 50000 {
		return fmt.Errorf("%w: BatchSize must be between 1 and 50000", ErrInvalid)
	}
	return nil
}

// PruneCount is the number of rows one table lost (or would lose) in a prune.
type PruneCount struct {
	Table   string
	Deleted int64
}

type pruneTarget struct {
	table     string
	fromWhere string
	cutoff    func(p RetentionPolicy, now time.Time) time.Time
}

var pruneTargets = []pruneTarget{
	{
		table: "log_chunks",
		fromWhere: `FROM log_chunks c
JOIN task_attempts a ON a.id = c.attempt_id
JOIN tasks t ON t.id = a.task_id
JOIN runs r ON r.id = t.run_id
WHERE r.state = 'terminal' AND r.ended_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.TerminalEvidence)
		},
	},
	{
		table: "agent_artifact_chunks",
		fromWhere: `FROM agent_artifact_chunks c
JOIN task_attempts a ON a.id = c.attempt_id
JOIN tasks t ON t.id = a.task_id
JOIN runs r ON r.id = t.run_id
WHERE r.state = 'terminal' AND r.ended_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.TerminalEvidence)
		},
	},
	{
		table: "resource_samples",
		fromWhere: `FROM resource_samples c
JOIN task_attempts a ON a.id = c.attempt_id
JOIN tasks t ON t.id = a.task_id
JOIN runs r ON r.id = t.run_id
WHERE r.state = 'terminal' AND r.ended_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.TerminalEvidence)
		},
	},
	{
		table: "github_scaleset_inbox",
		fromWhere: `FROM github_scaleset_inbox c
WHERE c.processed_at IS NOT NULL AND c.processed_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.Processed)
		},
	},
	{
		table: "demand_deliveries",
		fromWhere: `FROM demand_deliveries c
WHERE c.received_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.Processed)
		},
	},
	{
		table: "idempotency_keys",
		fromWhere: `FROM idempotency_keys c
WHERE c.expires_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC()
		},
	},
	{
		table: "board_yield_samples",
		fromWhere: `FROM board_yield_samples c
WHERE c.recorded_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.YieldSamples)
		},
	},
	{
		table: "hil_observations",
		fromWhere: `FROM hil_observations c
WHERE c.observed_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.HILObservations)
		},
	},
	{
		table: "commit_telemetry",
		fromWhere: `FROM commit_telemetry c
WHERE c.recorded_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.TelemetryRaw)
		},
	},
	{
		table: "pr_cost_telemetry",
		fromWhere: `FROM pr_cost_telemetry c
WHERE c.recorded_at < $1`,
		cutoff: func(p RetentionPolicy, now time.Time) time.Time {
			return now.UTC().Add(-p.TelemetryRaw)
		},
	},
}

// Prune deletes expired history rows in bounded per-batch transactions so row
// locks and WAL stay small while live controllers continue writing. It runs as
// the migration role (the runtime role cannot delete). Running it twice in a
// row deletes nothing the second time. When anything was deleted it appends one
// audit row (action "db.prune") in a final short transaction.
func Prune(ctx context.Context, pool *pgxpool.Pool, policy RetentionPolicy, now time.Time) ([]PruneCount, error) {
	return pruneWithBatchHook(ctx, pool, policy, now, nil)
}

func pruneWithBatchHook(ctx context.Context, pool *pgxpool.Pool, policy RetentionPolicy, now time.Time, afterBatch func(string, int64)) ([]PruneCount, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if pool == nil {
		return nil, fmt.Errorf("%w: database pool is nil", ErrInvalid)
	}

	counts := make([]PruneCount, 0, len(pruneTargets))
	var totalDeleted int64
	for _, target := range pruneTargets {
		cutoff := target.cutoff(policy, now)
		deleted, err := pruneTargetBatched(ctx, pool, target, cutoff, policy.BatchSize, afterBatch)
		if err != nil {
			return nil, err
		}
		totalDeleted += deleted
		counts = append(counts, PruneCount{Table: target.table, Deleted: deleted})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if totalDeleted > 0 {
		tx, err := pool.Begin(ctx)
		if err != nil {
			return nil, err
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if err := recordPruneAudit(ctx, tx, counts, policy, now); err != nil {
			return nil, err
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
	}
	return counts, nil
}

type txBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

func pruneTargetBatched(ctx context.Context, pool txBeginner, target pruneTarget, cutoff time.Time, batchSize int, afterBatch func(string, int64)) (int64, error) {
	if target.table == "hil_observations" {
		// Align query cutoff and GUC cutoff text at Postgres microsecond resolution.
		cutoff = cutoff.UTC().Truncate(time.Microsecond)
	}
	deleteSQL := telemetryPruneSQL(target)
	var tableDeleted int64
	for {
		if err := ctx.Err(); err != nil {
			return tableDeleted, err
		}
		n, err := pruneSingleBatchTx(ctx, pool, target.table, deleteSQL, cutoff, batchSize)
		if err != nil {
			return tableDeleted, err
		}
		tableDeleted += n
		if afterBatch != nil && n > 0 {
			afterBatch(target.table, n)
		}
		if n < int64(batchSize) {
			break
		}
	}
	return tableDeleted, nil
}

func pruneSingleBatchTx(ctx context.Context, pool txBeginner, table, deleteSQL string, cutoff time.Time, batchSize int) (int64, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if table == "hil_observations" {
		if err := setHILPruneScope(ctx, tx, true, cutoff); err != nil {
			return 0, err
		}
	}
	n, err := execPruneBatch(ctx, tx, table, deleteSQL, cutoff, batchSize)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return n, nil
}

func setHILPruneScope(ctx context.Context, tx pgx.Tx, enabled bool, cutoff time.Time) error {
	state, cutoffText := "off", ""
	if enabled {
		state = "on"
		cutoffText = cutoff.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano)
	}
	_, err := tx.Exec(ctx,
		"SELECT set_config('ra8ci.hil_observations_prune', $1, true), set_config('ra8ci.hil_observations_prune_before', $2, true)",
		state, cutoffText)
	return err
}

func recordPruneAudit(ctx context.Context, tx pgx.Tx, counts []PruneCount, policy RetentionPolicy, now time.Time) error {
	deletedMap := make(map[string]int64, len(counts))
	for _, c := range counts {
		deletedMap[c.Table] = c.Deleted
	}
	cutoffsMap := make(map[string]string, len(pruneTargets))
	for _, target := range pruneTargets {
		cutoffsMap[target.table] = target.cutoff(policy, now).Format(time.RFC3339)
	}
	reason := map[string]any{
		"deleted": deletedMap,
		"cutoffs": cutoffsMap,
	}
	return appendAudit(ctx, tx, "ra8ci-db-prune", "db.prune", "database", "retention", "succeeded", "", "", "", reason)
}

// PruneDryRun counts what Prune would delete, deletes nothing and writes no audit row.
func PruneDryRun(ctx context.Context, pool *pgxpool.Pool, policy RetentionPolicy, now time.Time) ([]PruneCount, error) {
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	if pool == nil {
		return nil, fmt.Errorf("%w: database pool is nil", ErrInvalid)
	}
	counts := make([]PruneCount, 0, len(pruneTargets))
	for _, target := range pruneTargets {
		cutoff := target.cutoff(policy, now)
		query := "SELECT count(*) " + target.fromWhere
		var count int64
		if err := pool.QueryRow(ctx, query, cutoff).Scan(&count); err != nil {
			return nil, err
		}
		counts = append(counts, PruneCount{
			Table:   target.table,
			Deleted: count,
		})
	}
	return counts, nil
}
