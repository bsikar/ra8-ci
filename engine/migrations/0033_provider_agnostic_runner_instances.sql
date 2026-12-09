-- Generalize runner_vms from Proxmox-specific numeric VMID/node/pool columns
-- to provider-agnostic instance identifiers and topology fields.
ALTER TABLE runner_vms
    ADD COLUMN provider text NOT NULL DEFAULT 'proxmox'
        CHECK (provider ~ '^[a-z][a-z0-9_-]{0,31}$');

DROP INDEX IF EXISTS runner_vms_one_active_vmid_idx;

ALTER TABLE runner_vms
    DROP CONSTRAINT IF EXISTS runner_vms_check,
    DROP CONSTRAINT IF EXISTS runner_vms_template_vmid_check,
    DROP CONSTRAINT IF EXISTS runner_vms_vmid_check,
    DROP CONSTRAINT IF EXISTS runner_vms_node_check,
    DROP CONSTRAINT IF EXISTS runner_vms_pool_check;

ALTER TABLE runner_vms
    RENAME COLUMN vmid TO instance_id;
ALTER TABLE runner_vms
    RENAME COLUMN template_vmid TO template_id;
ALTER TABLE runner_vms
    RENAME COLUMN node TO location;
ALTER TABLE runner_vms
    RENAME COLUMN pool TO scope;

ALTER TABLE runner_vms
    ALTER COLUMN instance_id TYPE text USING instance_id::text,
    ALTER COLUMN template_id TYPE text USING template_id::text;

ALTER TABLE runner_vms
    ADD CONSTRAINT runner_vms_instance_id_check
        CHECK (instance_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'),
    ADD CONSTRAINT runner_vms_template_id_check
        CHECK (template_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$' AND template_id <> instance_id),
    ADD CONSTRAINT runner_vms_location_check
        CHECK (length(location) BETWEEN 1 AND 128),
    ADD CONSTRAINT runner_vms_scope_check
        CHECK (length(scope) BETWEEN 1 AND 128);

CREATE UNIQUE INDEX runner_vms_one_active_instance_idx
    ON runner_vms (provider, location, instance_id)
    WHERE state <> 'released';
