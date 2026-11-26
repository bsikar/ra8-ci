-- The provider seam's persisted provider-kind value stops carrying the
-- Proxmox name (RA8CI-143). The direct-provider path is 'direct'; historical
-- rows keep 'proxmox' and no row is rewritten. The CHECKs admit both names:
-- the column CHECK from 0010 (rewritten with its auto-generated name), the
-- provider-evidence CHECK from 0010, and the reconciliation-evidence CHECK
-- from 0025. The column DEFAULT moves to 'direct' so a write that omits
-- provider_kind produces the neutral value.
ALTER TABLE runner_vm_operations
    ALTER COLUMN provider_kind SET DEFAULT 'direct';

ALTER TABLE runner_vm_operations
    DROP CONSTRAINT runner_vm_operations_provider_kind_check,
    ADD CONSTRAINT runner_vm_operations_provider_kind_check CHECK (
        provider_kind IN ('direct', 'proxmox', 'terraform')
    );

ALTER TABLE runner_vm_operations
    DROP CONSTRAINT runner_vm_operation_provider_evidence_check,
    ADD CONSTRAINT runner_vm_operation_provider_evidence_check CHECK (
        (provider_kind IN ('direct', 'proxmox') AND terraform_version IS NULL AND plan_sha256 IS NULL
            AND module_sha256 IS NULL AND input_sha256 IS NULL
            AND provider_lock_sha256 IS NULL AND state_identity_sha256 IS NULL)
        OR
        (provider_kind = 'terraform' AND terraform_version IS NOT NULL AND plan_sha256 IS NOT NULL
            AND module_sha256 IS NOT NULL AND input_sha256 IS NOT NULL
            AND provider_lock_sha256 IS NOT NULL AND state_identity_sha256 IS NOT NULL)
    );

ALTER TABLE runner_vm_operations
    DROP CONSTRAINT runner_vm_operation_reconciliation_evidence_check,
    ADD CONSTRAINT runner_vm_operation_reconciliation_evidence_check CHECK (
        (provider_kind IN ('direct', 'proxmox') AND reconciliation_sha256 IS NULL)
        OR
        (provider_kind = 'terraform' AND
            ((status = 'unresolved' AND reconciliation_sha256 IS NULL)
            OR (status IN ('succeeded', 'failed') AND reconciliation_sha256 IS NOT NULL)
            OR (status = 'failed' AND resolution_source = 'terraform_preflight'
                AND reconciliation_sha256 IS NULL AND terraform_apply_started_at IS NULL)
            OR (status IN ('succeeded', 'failed') AND resolution_source = 'operator'
                AND resolution_approval_id IS NOT NULL AND reconciliation_sha256 IS NULL)))
    );
