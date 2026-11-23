-- GitHub Actions Runner Scale Set direct assignments deliver JobAssigned,
-- JobStarted, and JobCompleted messages without a prior JobAvailable pool
-- acquisition, leaving runner_request_id at 0 while binding the job by its
-- unique job_id, workflow_run_id, and workflow_attempt. Admit 0 alongside
-- positive request IDs while continuing to reject negative values.
ALTER TABLE runner_vms
    DROP CONSTRAINT runner_vms_runner_request_id_check,
    ADD CONSTRAINT runner_vms_runner_request_id_check CHECK (runner_request_id >= 0);
