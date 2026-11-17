# Plane recovery

The plane is rebuildable from version-controlled configuration. After losing
the Proxmox host, rebuild the plane and runner templates and rerun interrupted
jobs. Keep guest lifecycle reconciliation for failures where the host survives.

RA8CI-113 retires network-filesystem retention and database restore as plane
requirements. The existing service bootstrap and startup checks still require
the old database backup repository until the reviewed cutover removes that
dependency and validates startup against a fresh database. Retire the live
repository only after the replacement startup path has been verified.

The local state-store recovery procedure is in [STATE_BACKUP.md](STATE_BACKUP.md).
