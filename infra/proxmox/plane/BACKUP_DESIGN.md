# Plane recovery

The plane is rebuildable from version-controlled configuration. After losing
the Proxmox host, rebuild the plane and runner templates and rerun interrupted
jobs. Keep guest lifecycle reconciliation for failures where the host survives.

RA8CI-113 retires network-filesystem retention and database restore as plane
requirements. Apply the replacement bootstrap and verify that the local API and CI run
with WAL archiving disabled before detaching the legacy repository.

The local state-store recovery procedure is in [STATE_BACKUP.md](STATE_BACKUP.md).
