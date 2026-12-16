// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
	"github.com/jackc/pgx/v5"
)

// TelemetryTargetRef identifies an observed (repository, source, target) tuple.
type TelemetryTargetRef struct {
	Repository string `json:"repository"`
	Source     string `json:"source"`
	Target     string `json:"target"`
}

// TelemetryDailyRollup holds a daily rolled-up telemetry bucket.
type TelemetryDailyRollup struct {
	BucketDate         string  `json:"bucket_date"`
	Repository         string  `json:"repository"`
	Branch             string  `json:"branch"`
	Source             string  `json:"source"`
	Target             string  `json:"target"`
	SampleCount        int     `json:"sample_count"`
	AvgTextBytes       int64   `json:"avg_text_bytes"`
	MaxTextBytes       int64   `json:"max_text_bytes"`
	AvgRodataBytes     int64   `json:"avg_rodata_bytes"`
	AvgDataBytes       int64   `json:"avg_data_bytes"`
	AvgBSSBytes        int64   `json:"avg_bss_bytes"`
	AvgFlashBytes      int64   `json:"avg_flash_bytes"`
	MaxFlashBytes      int64   `json:"max_flash_bytes"`
	AvgRAMBytes        int64   `json:"avg_ram_bytes"`
	MaxRAMBytes        int64   `json:"max_ram_bytes"`
	AvgTestDurationMS  int64   `json:"avg_test_duration_ms"`
	MaxTestDurationMS  int64   `json:"max_test_duration_ms"`
	AvgEmulatorMIPS    float64 `json:"avg_emulator_mips"`
	MinEmulatorMIPS    float64 `json:"min_emulator_mips"`
	AvgMCDCCoveragePct float64 `json:"avg_mcdc_coverage_pct"`
	TotalCloudCostUSD  float64 `json:"total_cloud_cost_usd"`
}

// TelemetryTrendQuery filters historical telemetry queries.
type TelemetryTrendQuery struct {
	Repository string
	Branch     string
	Source     string
	Target     string
	Since      time.Time
	Limit      int
}

// TelemetryTrendsResult returns chronological telemetry points, rollups, targets, and regression alerts.
type TelemetryTrendsResult struct {
	Points  []telemetry.Point           `json:"points"`
	Rollups []TelemetryDailyRollup      `json:"rollups"`
	Targets []TelemetryTargetRef        `json:"targets"`
	Alerts  []telemetry.RegressionAlert `json:"alerts"`
}

// IngestTelemetry validates and appends commit telemetry and PR cost records in one transaction.
func (s *Store) IngestTelemetry(ctx context.Context, actor string, req telemetry.IngestRequest) (int, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return 0, ErrInvalid
	}
	if strings.TrimSpace(actor) == "" {
		return 0, fmt.Errorf("%w: actor is empty", ErrInvalid)
	}
	if err := req.Validate(); err != nil {
		return 0, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	commitTS := req.CommitTimestamp.UTC()
	if commitTS.IsZero() {
		commitTS = time.Now().UTC()
	}

	var inserted int
	err := s.withTx(ctx, "ingest telemetry", func(tx pgx.Tx) error {
		nSamples, err := insertCommitTelemetrySamples(ctx, tx, actor, req, commitTS)
		if err != nil {
			return err
		}
		nCosts, err := insertPRCostSamples(ctx, tx, actor, req)
		if err != nil {
			return err
		}
		inserted = nSamples + nCosts
		return appendAudit(ctx, tx, actor, "telemetry.ingest", req.Repository, req.CommitSHA, "succeeded", "", "", "", map[string]any{
			"samples":  nSamples,
			"pr_costs": nCosts,
			"branch":   req.Branch,
			"pr":       req.PRNumber,
		})
	})
	if err != nil {
		return 0, err
	}
	return inserted, nil
}

func insertCommitTelemetrySamples(ctx context.Context, tx pgx.Tx, actor string, req telemetry.IngestRequest, commitTS time.Time) (int, error) {
	inserted := 0
	for _, sample := range req.Samples {
		id, err := NewID()
		if err != nil {
			return 0, err
		}
		metaBytes := []byte("{}")
		if len(sample.Metadata) > 0 {
			metaBytes, err = json.Marshal(sample.Metadata)
			if err != nil {
				return 0, fmt.Errorf("%w: encode sample metadata: %v", ErrInvalid, err)
			}
		}
		tag, err := tx.Exec(ctx, `INSERT INTO commit_telemetry (
			id, repository, branch, commit_sha, pr_number, workflow_run_id,
			source, target, elf_path, elf_sha256,
			text_bytes, rodata_bytes, data_bytes, bss_bytes,
			test_duration_ms, emulator_mips, mcdc_coverage_pct,
			cloud_cost_usd, provider, actor_id, metadata, commit_timestamp
		) VALUES (
			$1, $2, $3, $4, $5, $6,
			$7, $8, $9, $10,
			$11, $12, $13, $14,
			$15, $16, $17,
			$18, $19, $20, $21::jsonb, $22
		) ON CONFLICT (repository, commit_sha, source, target, workflow_run_id)
		WHERE workflow_run_id > 0 DO NOTHING`,
			id, req.Repository, req.Branch, req.CommitSHA, req.PRNumber, req.WorkflowRunID,
			sample.Source, sample.Target, sample.ELFPath, sample.ELFSHA256,
			sample.ELFSections.TextBytes, sample.ELFSections.RodataBytes, sample.ELFSections.DataBytes, sample.ELFSections.BSSBytes,
			sample.TestDurationMS, sample.EmulatorMIPS, sample.MCDCCoveragePct,
			sample.CloudCostUSD, sample.Provider, actor, string(metaBytes), commitTS)
		if err != nil {
			return 0, fmt.Errorf("%w: insert commit telemetry: %v", ErrUnavailable, err)
		}
		inserted += int(tag.RowsAffected())
	}
	return inserted, nil
}

func insertPRCostSamples(ctx context.Context, tx pgx.Tx, actor string, req telemetry.IngestRequest) (int, error) {
	inserted := 0
	for _, cost := range req.PRCosts {
		if req.PRNumber <= 0 {
			return 0, fmt.Errorf("%w: pr_number must be > 0 when pr_costs are provided", ErrInvalid)
		}
		id, err := NewID()
		if err != nil {
			return 0, err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO pr_cost_telemetry (
			id, repository, pr_number, commit_sha, workflow_run_id,
			provider, tier, vm_runs, duration_seconds, cost_usd, actor_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			id, req.Repository, req.PRNumber, req.CommitSHA, req.WorkflowRunID,
			cost.Provider, cost.Tier, cost.VMRuns, cost.DurationSeconds, cost.CostUSD, actor)
		if err != nil {
			return 0, fmt.Errorf("%w: insert pr cost telemetry: %v", ErrUnavailable, err)
		}
		inserted += int(tag.RowsAffected())
	}
	return inserted, nil
}

// QueryTelemetryTrends returns chronological telemetry points, daily rollups, targets, and regression alerts.
func (s *Store) QueryTelemetryTrends(ctx context.Context, q TelemetryTrendQuery) (TelemetryTrendsResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return TelemetryTrendsResult{}, ErrInvalid
	}
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	since := q.Since.UTC()
	if since.IsZero() {
		since = time.Now().UTC().Add(-30 * 24 * time.Hour)
	}

	points, err := s.queryCommitTelemetryPoints(ctx, q, since, limit)
	if err != nil {
		return TelemetryTrendsResult{}, err
	}
	rollups, err := s.queryTelemetryRollups(ctx, q, since, limit)
	if err != nil {
		return TelemetryTrendsResult{}, err
	}
	targets, err := s.queryTelemetryTargets(ctx, q.Repository)
	if err != nil {
		return TelemetryTrendsResult{}, err
	}
	alerts := telemetry.EvaluateRegressions(points)
	if alerts == nil {
		alerts = []telemetry.RegressionAlert{}
	}
	return TelemetryTrendsResult{
		Points:  points,
		Rollups: rollups,
		Targets: targets,
		Alerts:  alerts,
	}, nil
}

func (s *Store) queryCommitTelemetryPoints(ctx context.Context, q TelemetryTrendQuery, since time.Time, limit int) ([]telemetry.Point, error) {
	rows, err := s.pool.Query(ctx, `SELECT
		id::text, repository, branch, commit_sha, pr_number, workflow_run_id,
		source, target, elf_path, elf_sha256,
		text_bytes, rodata_bytes, data_bytes, bss_bytes, flash_bytes, ram_bytes,
		test_duration_ms, emulator_mips, mcdc_coverage_pct, cloud_cost_usd, provider,
		commit_timestamp, recorded_at
		FROM commit_telemetry
		WHERE recorded_at >= $1
			AND ($2 = '' OR repository = $2)
			AND ($3 = '' OR branch = $3)
			AND ($4 = '' OR source = $4)
			AND ($5 = '' OR target = $5)
		ORDER BY commit_timestamp DESC, recorded_at DESC
		LIMIT $6`,
		since, q.Repository, q.Branch, q.Source, q.Target, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: query telemetry points: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	points := make([]telemetry.Point, 0)
	for rows.Next() {
		var p telemetry.Point
		if err := rows.Scan(
			&p.ID, &p.Repository, &p.Branch, &p.CommitSHA, &p.PRNumber, &p.WorkflowRunID,
			&p.Source, &p.Target, &p.ELFPath, &p.ELFSHA256,
			&p.ELFSections.TextBytes, &p.ELFSections.RodataBytes, &p.ELFSections.DataBytes, &p.ELFSections.BSSBytes,
			&p.ELFSections.FlashBytes, &p.ELFSections.RAMBytes,
			&p.TestDurationMS, &p.EmulatorMIPS, &p.MCDCCoveragePct, &p.CloudCostUSD, &p.Provider,
			&p.CommitTimestamp, &p.RecordedAt,
		); err != nil {
			return nil, fmt.Errorf("%w: scan telemetry point: %v", ErrUnavailable, err)
		}
		points = append(points, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate telemetry points: %v", ErrUnavailable, err)
	}
	for i, j := 0, len(points)-1; i < j; i, j = i+1, j-1 {
		points[i], points[j] = points[j], points[i]
	}
	return points, nil
}

func (s *Store) queryTelemetryRollups(ctx context.Context, q TelemetryTrendQuery, since time.Time, limit int) ([]TelemetryDailyRollup, error) {
	rows, err := s.pool.Query(ctx, `SELECT
		to_char(bucket_date, 'YYYY-MM-DD'), repository, branch, source, target,
		sample_count, avg_text_bytes, max_text_bytes,
		avg_rodata_bytes, avg_data_bytes, avg_bss_bytes,
		avg_flash_bytes, max_flash_bytes, avg_ram_bytes, max_ram_bytes,
		avg_test_duration_ms, max_test_duration_ms,
		avg_emulator_mips, min_emulator_mips, avg_mcdc_coverage_pct, total_cloud_cost_usd
		FROM telemetry_daily_rollups
		WHERE bucket_date >= ($1 AT TIME ZONE 'UTC')::date
			AND ($2 = '' OR repository = $2)
			AND ($3 = '' OR branch = $3)
			AND ($4 = '' OR source = $4)
			AND ($5 = '' OR target = $5)
		ORDER BY bucket_date ASC, source ASC, target ASC
		LIMIT $6`,
		since, q.Repository, q.Branch, q.Source, q.Target, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: query telemetry rollups: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	out := make([]TelemetryDailyRollup, 0)
	for rows.Next() {
		var r TelemetryDailyRollup
		if err := rows.Scan(
			&r.BucketDate, &r.Repository, &r.Branch, &r.Source, &r.Target,
			&r.SampleCount, &r.AvgTextBytes, &r.MaxTextBytes,
			&r.AvgRodataBytes, &r.AvgDataBytes, &r.AvgBSSBytes,
			&r.AvgFlashBytes, &r.MaxFlashBytes, &r.AvgRAMBytes, &r.MaxRAMBytes,
			&r.AvgTestDurationMS, &r.MaxTestDurationMS,
			&r.AvgEmulatorMIPS, &r.MinEmulatorMIPS, &r.AvgMCDCCoveragePct, &r.TotalCloudCostUSD,
		); err != nil {
			return nil, fmt.Errorf("%w: scan telemetry rollup: %v", ErrUnavailable, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate telemetry rollups: %v", ErrUnavailable, err)
	}
	return out, nil
}

func (s *Store) queryTelemetryTargets(ctx context.Context, repository string) ([]TelemetryTargetRef, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT repository, source, target
		FROM commit_telemetry
		WHERE ($1 = '' OR repository = $1)
		ORDER BY repository ASC, source ASC, target ASC
		LIMIT 200`, repository)
	if err != nil {
		return nil, fmt.Errorf("%w: query telemetry targets: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	out := make([]TelemetryTargetRef, 0)
	for rows.Next() {
		var ref TelemetryTargetRef
		if err := rows.Scan(&ref.Repository, &ref.Source, &ref.Target); err != nil {
			return nil, fmt.Errorf("%w: scan telemetry target: %v", ErrUnavailable, err)
		}
		out = append(out, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate telemetry targets: %v", ErrUnavailable, err)
	}
	return out, nil
}

// QueryLatestTargetPoints fetches the latest telemetry point per (source, target)
// for a branch, PR number, or commit SHA (used by PR-vs-dev delta reporting).
func (s *Store) QueryLatestTargetPoints(ctx context.Context, repository, branch string, prNumber int, commitSHA string) ([]telemetry.Point, error) {
	if s == nil || s.pool == nil || ctx == nil || strings.TrimSpace(repository) == "" {
		return nil, ErrInvalid
	}
	if branch == "" && prNumber <= 0 && commitSHA == "" {
		return nil, fmt.Errorf("%w: branch, pr_number, or commit_sha is required", ErrInvalid)
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (source, target)
		id::text, repository, branch, commit_sha, pr_number, workflow_run_id,
		source, target, elf_path, elf_sha256,
		text_bytes, rodata_bytes, data_bytes, bss_bytes, flash_bytes, ram_bytes,
		test_duration_ms, emulator_mips, mcdc_coverage_pct, cloud_cost_usd, provider,
		commit_timestamp, recorded_at
		FROM commit_telemetry
		WHERE repository = $1
			AND ($2 = '' OR branch = $2)
			AND ($3 = 0 OR pr_number = $3)
			AND ($4 = '' OR commit_sha = $4)
		ORDER BY source ASC, target ASC, commit_timestamp DESC, recorded_at DESC`,
		repository, branch, prNumber, commitSHA)
	if err != nil {
		return nil, fmt.Errorf("%w: query latest target points: %v", ErrUnavailable, err)
	}
	defer rows.Close()

	out := make([]telemetry.Point, 0)
	for rows.Next() {
		var p telemetry.Point
		if err := rows.Scan(
			&p.ID, &p.Repository, &p.Branch, &p.CommitSHA, &p.PRNumber, &p.WorkflowRunID,
			&p.Source, &p.Target, &p.ELFPath, &p.ELFSHA256,
			&p.ELFSections.TextBytes, &p.ELFSections.RodataBytes, &p.ELFSections.DataBytes, &p.ELFSections.BSSBytes,
			&p.ELFSections.FlashBytes, &p.ELFSections.RAMBytes,
			&p.TestDurationMS, &p.EmulatorMIPS, &p.MCDCCoveragePct, &p.CloudCostUSD, &p.Provider,
			&p.CommitTimestamp, &p.RecordedAt,
		); err != nil {
			return nil, fmt.Errorf("%w: scan latest target point: %v", ErrUnavailable, err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate latest target points: %v", ErrUnavailable, err)
	}
	return out, nil
}
