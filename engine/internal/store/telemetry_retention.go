// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func telemetryPruneSQL(target pruneTarget) string {
	switch target.table {
	case "commit_telemetry":
		return `WITH doomed AS (
	DELETE FROM commit_telemetry
	WHERE ctid IN (SELECT c.ctid FROM commit_telemetry c WHERE c.recorded_at < $1 LIMIT $2)
	RETURNING *
),
rolled AS (
	INSERT INTO telemetry_daily_rollups (
		bucket_date, repository, branch, source, target,
		sample_count, avg_text_bytes, max_text_bytes,
		avg_rodata_bytes, avg_data_bytes, avg_bss_bytes,
		avg_flash_bytes, max_flash_bytes, avg_ram_bytes, max_ram_bytes,
		avg_test_duration_ms, max_test_duration_ms,
		avg_emulator_mips, min_emulator_mips,
		avg_mcdc_coverage_pct, total_cloud_cost_usd, updated_at
	)
	SELECT
		(recorded_at AT TIME ZONE 'UTC')::date,
		repository, branch, source, target,
		COUNT(*)::integer,
		ROUND(AVG(text_bytes))::bigint, MAX(text_bytes)::bigint,
		ROUND(AVG(rodata_bytes))::bigint, ROUND(AVG(data_bytes))::bigint, ROUND(AVG(bss_bytes))::bigint,
		ROUND(AVG(flash_bytes))::bigint, MAX(flash_bytes)::bigint,
		ROUND(AVG(ram_bytes))::bigint, MAX(ram_bytes)::bigint,
		ROUND(AVG(test_duration_ms))::bigint, MAX(test_duration_ms)::bigint,
		AVG(emulator_mips)::double precision, MIN(emulator_mips)::double precision,
		AVG(mcdc_coverage_pct)::double precision, COALESCE(SUM(cloud_cost_usd), 0)::double precision,
		clock_timestamp()
	FROM doomed
	GROUP BY 1, 2, 3, 4, 5
	ON CONFLICT (bucket_date, repository, branch, source, target) DO UPDATE SET
		avg_text_bytes = ((telemetry_daily_rollups.avg_text_bytes::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_text_bytes::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		max_text_bytes = GREATEST(telemetry_daily_rollups.max_text_bytes, EXCLUDED.max_text_bytes),
		avg_rodata_bytes = ((telemetry_daily_rollups.avg_rodata_bytes::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_rodata_bytes::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		avg_data_bytes = ((telemetry_daily_rollups.avg_data_bytes::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_data_bytes::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		avg_bss_bytes = ((telemetry_daily_rollups.avg_bss_bytes::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_bss_bytes::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		avg_flash_bytes = ((telemetry_daily_rollups.avg_flash_bytes::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_flash_bytes::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		max_flash_bytes = GREATEST(telemetry_daily_rollups.max_flash_bytes, EXCLUDED.max_flash_bytes),
		avg_ram_bytes = ((telemetry_daily_rollups.avg_ram_bytes::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_ram_bytes::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		max_ram_bytes = GREATEST(telemetry_daily_rollups.max_ram_bytes, EXCLUDED.max_ram_bytes),
		avg_test_duration_ms = ((telemetry_daily_rollups.avg_test_duration_ms::numeric * telemetry_daily_rollups.sample_count + EXCLUDED.avg_test_duration_ms::numeric * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count))::bigint,
		max_test_duration_ms = GREATEST(telemetry_daily_rollups.max_test_duration_ms, EXCLUDED.max_test_duration_ms),
		avg_emulator_mips = (telemetry_daily_rollups.avg_emulator_mips * telemetry_daily_rollups.sample_count + EXCLUDED.avg_emulator_mips * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count),
		min_emulator_mips = LEAST(telemetry_daily_rollups.min_emulator_mips, EXCLUDED.min_emulator_mips),
		avg_mcdc_coverage_pct = (telemetry_daily_rollups.avg_mcdc_coverage_pct * telemetry_daily_rollups.sample_count + EXCLUDED.avg_mcdc_coverage_pct * EXCLUDED.sample_count) / (telemetry_daily_rollups.sample_count + EXCLUDED.sample_count),
		total_cloud_cost_usd = telemetry_daily_rollups.total_cloud_cost_usd + EXCLUDED.total_cloud_cost_usd,
		sample_count = telemetry_daily_rollups.sample_count + EXCLUDED.sample_count,
		updated_at = clock_timestamp()
	RETURNING 1
)
SELECT COALESCE((SELECT COUNT(*) FROM doomed), 0) + (0 * COALESCE((SELECT COUNT(*) FROM rolled), 0))`
	case "pr_cost_telemetry":
		return `WITH doomed AS (
	DELETE FROM pr_cost_telemetry
	WHERE ctid IN (SELECT c.ctid FROM pr_cost_telemetry c WHERE c.recorded_at < $1 LIMIT $2)
	RETURNING *
),
rolled AS (
	INSERT INTO telemetry_provider_daily_rollups (
		bucket_date, repository, provider, tier,
		pr_count, vm_runs, total_duration_seconds, total_cost_usd, updated_at
	)
	SELECT
		(recorded_at AT TIME ZONE 'UTC')::date,
		repository, provider, MIN(tier)::integer,
		COUNT(DISTINCT pr_number)::integer,
		COALESCE(SUM(vm_runs), 0)::integer,
		COALESCE(SUM(duration_seconds), 0)::bigint,
		COALESCE(SUM(cost_usd), 0)::double precision,
		clock_timestamp()
	FROM doomed
	GROUP BY 1, 2, 3
	ON CONFLICT (bucket_date, repository, provider) DO UPDATE SET
		pr_count = telemetry_provider_daily_rollups.pr_count + EXCLUDED.pr_count,
		vm_runs = telemetry_provider_daily_rollups.vm_runs + EXCLUDED.vm_runs,
		total_duration_seconds = telemetry_provider_daily_rollups.total_duration_seconds + EXCLUDED.total_duration_seconds,
		total_cost_usd = telemetry_provider_daily_rollups.total_cost_usd + EXCLUDED.total_cost_usd,
		updated_at = clock_timestamp()
	RETURNING 1
)
SELECT COALESCE((SELECT COUNT(*) FROM doomed), 0) + (0 * COALESCE((SELECT COUNT(*) FROM rolled), 0))`
	default:
		return fmt.Sprintf("DELETE FROM %s WHERE ctid IN (SELECT c.ctid %s LIMIT $2)", target.table, target.fromWhere)
	}
}

func execPruneBatch(ctx context.Context, tx pgx.Tx, table, deleteSQL string, cutoff time.Time, batchSize int) (int64, error) {
	if table == "commit_telemetry" || table == "pr_cost_telemetry" {
		var n int64
		if err := tx.QueryRow(ctx, deleteSQL, cutoff, batchSize).Scan(&n); err != nil {
			return 0, err
		}
		return n, nil
	}
	tag, err := tx.Exec(ctx, deleteSQL, cutoff, batchSize)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
