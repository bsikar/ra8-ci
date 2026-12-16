-- Daily telemetry rollups and retention indexing for commit_telemetry and pr_cost_telemetry.
CREATE TABLE telemetry_daily_rollups (
    bucket_date date NOT NULL,
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 512),
    branch text NOT NULL DEFAULT '' CHECK (length(branch) <= 255),
    source text NOT NULL CHECK (source IN ('ra8-firmware', 'ra8-emulator', 'ra8-ci')),
    target text NOT NULL CHECK (length(target) BETWEEN 1 AND 128),
    sample_count integer NOT NULL CHECK (sample_count > 0),
    avg_text_bytes bigint NOT NULL CHECK (avg_text_bytes >= 0),
    max_text_bytes bigint NOT NULL CHECK (max_text_bytes >= 0),
    avg_rodata_bytes bigint NOT NULL CHECK (avg_rodata_bytes >= 0),
    avg_data_bytes bigint NOT NULL CHECK (avg_data_bytes >= 0),
    avg_bss_bytes bigint NOT NULL CHECK (avg_bss_bytes >= 0),
    avg_flash_bytes bigint NOT NULL CHECK (avg_flash_bytes >= 0),
    max_flash_bytes bigint NOT NULL CHECK (max_flash_bytes >= 0),
    avg_ram_bytes bigint NOT NULL CHECK (avg_ram_bytes >= 0),
    max_ram_bytes bigint NOT NULL CHECK (max_ram_bytes >= 0),
    avg_test_duration_ms bigint NOT NULL CHECK (avg_test_duration_ms >= 0),
    max_test_duration_ms bigint NOT NULL CHECK (max_test_duration_ms >= 0),
    avg_emulator_mips double precision NOT NULL CHECK (avg_emulator_mips >= 0),
    min_emulator_mips double precision NOT NULL CHECK (min_emulator_mips >= 0),
    avg_mcdc_coverage_pct double precision NOT NULL CHECK (avg_mcdc_coverage_pct >= 0 AND avg_mcdc_coverage_pct <= 100),
    total_cloud_cost_usd double precision NOT NULL DEFAULT 0 CHECK (total_cloud_cost_usd >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (bucket_date, repository, branch, source, target)
);

CREATE INDEX telemetry_daily_rollups_repo_date_idx
    ON telemetry_daily_rollups (repository, bucket_date DESC);

CREATE TABLE telemetry_provider_daily_rollups (
    bucket_date date NOT NULL,
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 512),
    provider text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_-]{0,31}$'),
    tier integer NOT NULL CHECK (tier BETWEEN 1 AND 4),
    pr_count integer NOT NULL DEFAULT 0 CHECK (pr_count >= 0),
    vm_runs integer NOT NULL DEFAULT 0 CHECK (vm_runs >= 0),
    total_duration_seconds bigint NOT NULL DEFAULT 0 CHECK (total_duration_seconds >= 0),
    total_cost_usd double precision NOT NULL DEFAULT 0 CHECK (total_cost_usd >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (bucket_date, repository, provider)
);

CREATE INDEX telemetry_provider_daily_rollups_date_idx
    ON telemetry_provider_daily_rollups (bucket_date DESC, provider);

CREATE INDEX commit_telemetry_recorded_idx
    ON commit_telemetry (recorded_at);

CREATE INDEX pr_cost_telemetry_recorded_idx
    ON pr_cost_telemetry (recorded_at);

REVOKE DELETE, TRUNCATE ON telemetry_daily_rollups, telemetry_provider_daily_rollups FROM PUBLIC;
