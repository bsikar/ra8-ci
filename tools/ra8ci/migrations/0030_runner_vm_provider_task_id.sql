-- The provider seam's persisted names stop carrying the Proxmox task-id name
-- (RA8CI-143). The runner_vm_operations column upid becomes provider_task_id;
-- RENAME COLUMN is data-preserving and Postgres rewrites the CHECK that
-- references the column (the length bound from 0006). No resolution_source
-- row is rewritten: historical 'upid' values stay readable as history, new
-- resolutions write 'provider_task_id', and the CHECK admits both names.
ALTER TABLE runner_vm_operations
    RENAME COLUMN upid TO provider_task_id;

ALTER TABLE runner_vm_operations
    DROP CONSTRAINT runner_vm_operation_resolution_source_check,
    ADD CONSTRAINT runner_vm_operation_resolution_source_check CHECK (
        resolution_source IS NULL OR resolution_source IN
            ('provider_task_id', 'upid', 'clone_marker', 'operator', 'terraform_state', 'terraform_preflight')
    );
