-- Per-commit firmware/emulator telemetry and per-PR cloud cost/provider usage.
CREATE TABLE commit_telemetry (
    id uuid PRIMARY KEY,
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 512),
    branch text NOT NULL DEFAULT '' CHECK (length(branch) <= 255),
    commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    pr_number integer NOT NULL DEFAULT 0 CHECK (pr_number >= 0),
    workflow_run_id bigint NOT NULL DEFAULT 0 CHECK (workflow_run_id >= 0),
    source text NOT NULL CHECK (source IN ('ra8-firmware', 'ra8-emulator', 'ra8-ci')),
    target text NOT NULL CHECK (length(target) BETWEEN 1 AND 128),
    elf_path text NOT NULL DEFAULT '' CHECK (length(elf_path) <= 512),
    elf_sha256 text NOT NULL DEFAULT '' CHECK (elf_sha256 = '' OR elf_sha256 ~ '^[0-9a-f]{64}$'),
    text_bytes bigint NOT NULL DEFAULT 0 CHECK (text_bytes >= 0),
    rodata_bytes bigint NOT NULL DEFAULT 0 CHECK (rodata_bytes >= 0),
    data_bytes bigint NOT NULL DEFAULT 0 CHECK (data_bytes >= 0),
    bss_bytes bigint NOT NULL DEFAULT 0 CHECK (bss_bytes >= 0),
    flash_bytes bigint GENERATED ALWAYS AS (text_bytes + rodata_bytes + data_bytes) STORED,
    ram_bytes bigint GENERATED ALWAYS AS (data_bytes + bss_bytes) STORED,
    test_duration_ms bigint NOT NULL DEFAULT 0 CHECK (test_duration_ms >= 0),
    emulator_mips double precision NOT NULL DEFAULT 0 CHECK (emulator_mips >= 0),
    mcdc_coverage_pct double precision NOT NULL DEFAULT 0 CHECK (mcdc_coverage_pct >= 0 AND mcdc_coverage_pct <= 100),
    cloud_cost_usd double precision NOT NULL DEFAULT 0 CHECK (cloud_cost_usd >= 0),
    provider text NOT NULL DEFAULT '' CHECK (provider = '' OR provider ~ '^[a-z][a-z0-9_-]{0,31}$'),
    actor_id text NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 256),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
    commit_timestamp timestamptz NOT NULL DEFAULT clock_timestamp(),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE UNIQUE INDEX commit_telemetry_run_dedup_idx
    ON commit_telemetry (repository, commit_sha, source, target, workflow_run_id)
    WHERE workflow_run_id > 0;

CREATE INDEX commit_telemetry_repo_target_time_idx
    ON commit_telemetry (repository, source, target, commit_timestamp DESC, recorded_at DESC);

CREATE INDEX commit_telemetry_repo_commit_idx
    ON commit_telemetry (repository, commit_sha, recorded_at DESC);

CREATE INDEX commit_telemetry_repo_branch_idx
    ON commit_telemetry (repository, branch, commit_timestamp DESC);

CREATE INDEX commit_telemetry_pr_idx
    ON commit_telemetry (repository, pr_number, recorded_at DESC)
    WHERE pr_number > 0;

CREATE TABLE pr_cost_telemetry (
    id uuid PRIMARY KEY,
    repository text NOT NULL CHECK (length(repository) BETWEEN 1 AND 512),
    pr_number integer NOT NULL CHECK (pr_number > 0),
    commit_sha text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    workflow_run_id bigint NOT NULL DEFAULT 0 CHECK (workflow_run_id >= 0),
    provider text NOT NULL CHECK (provider ~ '^[a-z][a-z0-9_-]{0,31}$'),
    tier integer NOT NULL CHECK (tier BETWEEN 1 AND 4),
    vm_runs integer NOT NULL DEFAULT 1 CHECK (vm_runs >= 0),
    duration_seconds bigint NOT NULL DEFAULT 0 CHECK (duration_seconds >= 0),
    cost_usd double precision NOT NULL DEFAULT 0 CHECK (cost_usd >= 0),
    actor_id text NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 256),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX pr_cost_telemetry_repo_pr_idx
    ON pr_cost_telemetry (repository, pr_number, recorded_at DESC);

CREATE INDEX pr_cost_telemetry_provider_time_idx
    ON pr_cost_telemetry (provider, recorded_at DESC);

REVOKE UPDATE, DELETE, TRUNCATE ON commit_telemetry, pr_cost_telemetry FROM PUBLIC;
