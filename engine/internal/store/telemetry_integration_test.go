//go:build integration

// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/internal/telemetry"
	"github.com/bsikar/ra8-ci/engine/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openTelemetryIntegrationStore(t *testing.T) (*Store, func()) {
	t.Helper()
	dsn := os.Getenv("RA8_CI_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("RA8_CI_TEST_PG_DSN is unset")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)

	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewID()
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	schema := "ra8_ci_tel_" + strings.ReplaceAll(id, "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	config = config.Copy()
	config.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	if err := migrations.Apply(ctx, pool); err != nil {
		pool.Close()
		admin.Close()
		t.Fatal(err)
	}
	st := &Store{pool: pool}
	cleanup := func() {
		st.Close()
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		_, _ = admin.Exec(cctx, "DROP SCHEMA "+quoted+" CASCADE")
		admin.Close()
	}
	return st, cleanup
}

func TestTelemetryIngestTrendsCostsDeltaAndRollupRetention(t *testing.T) {
	st, cleanup := openTelemetryIntegrationStore(t)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	now := time.Now().UTC().Truncate(time.Second)
	sha1 := strings.Repeat("1", 40)
	sha2 := strings.Repeat("2", 40)

	// Insert baseline commit on dev.
	n, err := st.IngestTelemetry(ctx, "ci-runner-1", telemetry.IngestRequest{
		SchemaVersion:   telemetry.SchemaVersion,
		Repository:      "bsikar/ra8-firmware",
		Branch:          "dev",
		CommitSHA:       sha1,
		WorkflowRunID:   1001,
		CommitTimestamp: now.Add(-2 * time.Hour),
		Samples: []telemetry.Sample{{
			Source:          telemetry.SourceFirmware,
			Target:          "ek_ra8d2::blink",
			ELFPath:         "zig-out/arm/blink.elf",
			ELFSHA256:       strings.Repeat("a", 64),
			ELFSections:     telemetry.ELFSections{TextBytes: 9000, RodataBytes: 1000, DataBytes: 0, BSSBytes: 1000},
			TestDurationMS:  1000,
			EmulatorMIPS:    100.0,
			MCDCCoveragePct: 85.0,
			Provider:        "azure",
			CloudCostUSD:    0.05,
		}},
	})
	if err != nil || n != 1 {
		t.Fatalf("IngestTelemetry baseline = (%d, %v), want (1, nil)", n, err)
	}

	// Idempotent replay with same workflow_run_id inserts 0 duplicates.
	nDup, err := st.IngestTelemetry(ctx, "ci-runner-1", telemetry.IngestRequest{
		SchemaVersion:   telemetry.SchemaVersion,
		Repository:      "bsikar/ra8-firmware",
		Branch:          "dev",
		CommitSHA:       sha1,
		WorkflowRunID:   1001,
		CommitTimestamp: now.Add(-2 * time.Hour),
		Samples: []telemetry.Sample{{
			Source:      telemetry.SourceFirmware,
			Target:      "ek_ra8d2::blink",
			ELFSections: telemetry.ELFSections{TextBytes: 9000, RodataBytes: 1000, DataBytes: 0, BSSBytes: 1000},
		}},
	})
	if err != nil || nDup != 0 {
		t.Fatalf("duplicate IngestTelemetry = (%d, %v), want (0, nil)", nDup, err)
	}

	// Insert PR commit with >5% flash bloat and >10% MIPS drop + PR costs.
	n2, err := st.IngestTelemetry(ctx, "ci-runner-1", telemetry.IngestRequest{
		SchemaVersion:   telemetry.SchemaVersion,
		Repository:      "bsikar/ra8-firmware",
		Branch:          "feat/test",
		CommitSHA:       sha2,
		PRNumber:        42,
		WorkflowRunID:   1002,
		CommitTimestamp: now.Add(-1 * time.Hour),
		Samples: []telemetry.Sample{{
			Source:          telemetry.SourceFirmware,
			Target:          "ek_ra8d2::blink",
			ELFPath:         "zig-out/arm/blink.elf",
			ELFSections:     telemetry.ELFSections{TextBytes: 9800, RodataBytes: 1000, DataBytes: 0, BSSBytes: 1020},
			TestDurationMS:  1050,
			EmulatorMIPS:    85.0,
			MCDCCoveragePct: 87.5,
			Provider:        "gcp",
			CloudCostUSD:    0.08,
		}},
		PRCosts: []telemetry.PRCostSample{
			{Provider: "azure", Tier: 1, VMRuns: 2, DurationSeconds: 120, CostUSD: 0.06},
			{Provider: "gcp", Tier: 2, VMRuns: 1, DurationSeconds: 90, CostUSD: 0.02},
		},
	})
	if err != nil || n2 != 3 {
		t.Fatalf("IngestTelemetry PR = (%d, %v), want (3, nil)", n2, err)
	}

	// Query trends and verify regression alerts (>5% flash bloat and >10% MIPS drop).
	trends, err := st.QueryTelemetryTrends(ctx, TelemetryTrendQuery{
		Repository: "bsikar/ra8-firmware",
		Since:      now.Add(-24 * time.Hour),
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("QueryTelemetryTrends() error = %v", err)
	}
	if len(trends.Points) != 2 || len(trends.Alerts) < 2 {
		t.Fatalf("unexpected trends: points=%d alerts=%+v", len(trends.Points), trends.Alerts)
	}

	// Query costs and verify 4 tiers + PR #42 aggregation.
	costs, err := st.QueryTelemetryCosts(ctx, TelemetryCostQuery{
		Repository: "bsikar/ra8-firmware",
		Since:      now.Add(-24 * time.Hour),
		Limit:      20,
	})
	if err != nil {
		t.Fatalf("QueryTelemetryCosts() error = %v", err)
	}
	if len(costs.TierUtilization) != 4 || len(costs.PRCosts) != 1 || costs.PRCosts[0].PRNumber != 42 {
		t.Fatalf("unexpected costs: %+v", costs)
	}
	if math.Abs(costs.PRCosts[0].TotalCostUSD-0.08) > 1e-6 {
		t.Fatalf("PR #42 total cost = %v, want 0.08", costs.PRCosts[0].TotalCostUSD)
	}

	// Verify latest target points for PR-vs-dev delta report.
	basePts, err := st.QueryLatestTargetPoints(ctx, "bsikar/ra8-firmware", "dev", 0, "")
	if err != nil || len(basePts) != 1 {
		t.Fatalf("QueryLatestTargetPoints(dev) = (%d, %v)", len(basePts), err)
	}
	headPts, err := st.QueryLatestTargetPoints(ctx, "bsikar/ra8-firmware", "", 42, "")
	if err != nil || len(headPts) != 1 {
		t.Fatalf("QueryLatestTargetPoints(pr=42) = (%d, %v)", len(headPts), err)
	}
	delta := telemetry.BuildDeltaReport("bsikar/ra8-firmware", "dev", "feat/test", 42, basePts, headPts)
	if delta.TotalFlashDelta != 800 || !delta.HasAlerts {
		t.Fatalf("unexpected delta: %+v", delta)
	}

	// Age both rows past TelemetryRaw retention and verify Prune rolls up then deletes raw rows idempotently.
	oldStamp := now.Add(-120 * 24 * time.Hour)
	if _, err := st.pool.Exec(ctx, `UPDATE commit_telemetry SET recorded_at = $1`, oldStamp); err != nil {
		t.Fatal(err)
	}
	if _, err := st.pool.Exec(ctx, `UPDATE pr_cost_telemetry SET recorded_at = $1`, oldStamp); err != nil {
		t.Fatal(err)
	}

	policy := DefaultRetentionPolicy()
	dryCounts, err := PruneDryRun(ctx, st.pool, policy, now)
	if err != nil {
		t.Fatalf("PruneDryRun() error = %v", err)
	}
	foundCommitDry := false
	for _, c := range dryCounts {
		if c.Table == "commit_telemetry" && c.Deleted == 2 {
			foundCommitDry = true
		}
	}
	if !foundCommitDry {
		t.Fatalf("PruneDryRun counts missing commit_telemetry=2: %+v", dryCounts)
	}

	counts, err := Prune(ctx, st.pool, policy, now)
	if err != nil {
		t.Fatalf("Prune() error = %v", err)
	}
	var prunedCommit, prunedCost int64
	for _, c := range counts {
		if c.Table == "commit_telemetry" {
			prunedCommit = c.Deleted
		}
		if c.Table == "pr_cost_telemetry" {
			prunedCost = c.Deleted
		}
	}
	if prunedCommit != 2 || prunedCost != 2 {
		t.Fatalf("Prune deleted commit=%d cost=%d, want 2, 2", prunedCommit, prunedCost)
	}

	// Second prune deletes nothing (idempotent).
	counts2, err := Prune(ctx, st.pool, policy, now)
	if err != nil {
		t.Fatalf("second Prune() error = %v", err)
	}
	for _, c := range counts2 {
		if c.Deleted != 0 {
			t.Fatalf("second Prune() deleted %d from %s, want 0", c.Deleted, c.Table)
		}
	}

	// Rollups preserved historical data!
	var rollupSamples int
	if err := st.pool.QueryRow(ctx, `SELECT COALESCE(SUM(sample_count), 0) FROM telemetry_daily_rollups`).Scan(&rollupSamples); err != nil {
		t.Fatal(err)
	}
	if rollupSamples != 2 {
		t.Fatalf("telemetry_daily_rollups sample_count sum = %d, want 2", rollupSamples)
	}
	var rollupRuns int
	if err := st.pool.QueryRow(ctx, `SELECT COALESCE(SUM(vm_runs), 0) FROM telemetry_provider_daily_rollups`).Scan(&rollupRuns); err != nil {
		t.Fatal(err)
	}
	if rollupRuns != 3 {
		t.Fatalf("telemetry_provider_daily_rollups vm_runs sum = %d, want 3", rollupRuns)
	}
}
