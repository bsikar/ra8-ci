-- Exact VM names and the disposable VM allowlist belong to the registered provider.
ALTER TABLE runner_vms
    DROP CONSTRAINT runner_vms_vmid_check,
    ADD CONSTRAINT runner_vms_vmid_check CHECK (vmid >= 100),
    DROP CONSTRAINT runner_vms_vm_name_check,
    ADD CONSTRAINT runner_vms_vm_name_check CHECK (vm_name ~ '^[a-z0-9][a-z0-9-]{0,62}$');
