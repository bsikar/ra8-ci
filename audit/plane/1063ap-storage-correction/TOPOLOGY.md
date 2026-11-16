# Database repository continuation

**Design only; not installed or independently accepted.**

Use a separate DB-only unprivileged CT, configured while stopped. Select its
ID, address, endpoint and resources only after fresh global collision, route,
capacity and ownership metadata. Preserve CT 9102 and its state-service process,
configuration, listeners, credentials, memory and bind mounts. This candidate
contains no PVE plan, shared-CT hotplug operation or executable service template.

The repository process, account, store and credentials must be separate from the
state service. Preserve loopback-only internal listeners and use a legitimate TLS
endpoint with reviewed SANs. A positive mounted-backing identity dependency must
prevent startup when the intended backing is absent or replaced by an ordinary
directory. Directory existence alone is insufficient.

The rendered policy permits only slash-delimited `ra8ci-control/` listing and
`ra8ci-control/*` objects for the exact proposed static writer and restore-reader
ARNs. The reader has no write/delete/multipart mutation actions. Pattern tests
are policy-model evidence only; they do not establish SeaweedFS authorization or
pgBackRest protocol behavior. Do not publish the policy or generate credentials
from this candidate.

Before a bounded pilot, run the exact pinned stack against a small representative
isolated corpus. Prove multipart initiation/upload/complete/abort/list, writer
backup/expire/restore and reader denies, locking/fsync/rename, metadata reopen and
crash recovery, missing-backing refusal, and an actual SQL restore. Resolve the
NFS-backed metadata durability contract before production data; do not silently
put authoritative metadata on unprotected CT-root storage.

A 250 GiB first run and a 31-day simulation are not prerequisites solely for
first-pilot semantics. They belong to later performance and retention acceptance.
The pilot still requires an explicit initial data/WAL cap, free-space stop
thresholds and working failure-notification delivery before unattended use.

Application/board trust, new scoped material custody and off-host recovery,
failure delivery, API and real board-job proof remain separate gates. Existing
keys, state history and accepted backups must remain unchanged. Timers stay off.
