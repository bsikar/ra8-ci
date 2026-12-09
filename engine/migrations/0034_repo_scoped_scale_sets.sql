-- Scope scale_set_id ledgers by repository so repositories sharing a numeric
-- scale_set_id never collide or cross-reap reservations or inbox messages.
-- Additive and backwards-compatible with existing rows.

ALTER TABLE github_scaleset_inbox
    ADD COLUMN IF NOT EXISTS repository text NOT NULL DEFAULT '';

ALTER TABLE github_scaleset_inbox
    DROP CONSTRAINT IF EXISTS github_scaleset_inbox_pkey,
    ADD PRIMARY KEY (repository, scale_set_id, session_id, message_id);

CREATE INDEX IF NOT EXISTS github_scaleset_inbox_repo_pending_idx
    ON github_scaleset_inbox (repository, scale_set_id, received_at)
    WHERE processed_at IS NULL;

DO $$
DECLARE
    c text;
BEGIN
    SELECT conname INTO c
    FROM pg_constraint
    WHERE conrelid = 'runner_vms'::regclass
      AND contype = 'u'
      AND pg_get_constraintdef(oid) LIKE 'UNIQUE (scale_set_id, workflow_run_id, workflow_attempt, job_id)%';
    IF c IS NOT NULL THEN
        EXECUTE format('ALTER TABLE runner_vms DROP CONSTRAINT %I', c);
    END IF;
END $$;

ALTER TABLE runner_vms
    ADD CONSTRAINT runner_vms_repo_scale_set_attempt_job_key
    UNIQUE (repository, scale_set_id, workflow_run_id, workflow_attempt, job_id);

DROP INDEX IF EXISTS runner_vms_one_job_idx;
CREATE UNIQUE INDEX runner_vms_one_job_idx
    ON runner_vms (repository, scale_set_id, job_id);

DROP INDEX IF EXISTS runner_vms_one_active_runner_idx;
CREATE UNIQUE INDEX runner_vms_one_active_runner_idx
    ON runner_vms (repository, scale_set_id, external_runner_id)
    WHERE external_runner_id IS NOT NULL AND state <> 'released';

CREATE INDEX IF NOT EXISTS runner_vms_repo_scale_set_state_idx
    ON runner_vms (repository, scale_set_id, state)
    WHERE state <> 'released';
