-- Track per-VM estimated hourly and finalized cloud cost on runner_vms
-- and index active cloud VMs and spend windows for cross-region guardrails.

ALTER TABLE runner_vms
    ADD COLUMN IF NOT EXISTS hourly_cost_usd double precision NOT NULL DEFAULT 0
        CHECK (hourly_cost_usd >= 0),
    ADD COLUMN IF NOT EXISTS estimated_cost_usd double precision NOT NULL DEFAULT 0
        CHECK (estimated_cost_usd >= 0);

CREATE INDEX IF NOT EXISTS runner_vms_provider_active_idx
    ON runner_vms (provider)
    WHERE state <> 'released';

CREATE INDEX IF NOT EXISTS runner_vms_provider_spend_window_idx
    ON runner_vms (provider, created_at, ended_at)
    WHERE hourly_cost_usd > 0;
