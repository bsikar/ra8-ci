-- Convert runner_vms job-identity uniqueness from table-wide constraints/indexes
-- to partial unique indexes (WHERE state <> 'released') so a reaped/released
-- primary reservation preserves audit history without blocking an overflow-tier
-- retry for the same (repository, scale_set_id, job_id).

ALTER TABLE runner_vms
    DROP CONSTRAINT IF EXISTS runner_vms_repo_scale_set_attempt_job_key;

DROP INDEX IF EXISTS runner_vms_repo_scale_set_attempt_job_key;
CREATE UNIQUE INDEX runner_vms_repo_scale_set_attempt_job_key
    ON runner_vms (repository, scale_set_id, workflow_run_id, workflow_attempt, job_id)
    WHERE state <> 'released';

DROP INDEX IF EXISTS runner_vms_one_job_idx;
CREATE UNIQUE INDEX runner_vms_one_job_idx
    ON runner_vms (repository, scale_set_id, job_id)
    WHERE state <> 'released';

CREATE INDEX IF NOT EXISTS runner_vms_repo_scale_set_job_lookup_idx
    ON runner_vms (repository, scale_set_id, job_id, created_at DESC);
