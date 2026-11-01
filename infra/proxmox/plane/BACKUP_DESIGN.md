# Backup reconciliation and recovery design

This is a proposed design, not implemented backup automation or evidence of a
restore. RA8FW-1063b does not change guest backup behavior. Nightly encrypted
off-host copies, independent key escrow and restore verification remain pending.

## Preserve the existing database recovery contract

The approved ticket requests nightly `pg_dump` encrypted with age, retaining 14
daily and 8 weekly copies. The existing protected-control-VM playbook instead
configures pgBackRest with encrypted S3 storage and continuous WAL archiving,
a daily full backup, a 15-minute archive check and at least 30 days of full-backup
history. Its repository cipher is AES-256-CBC and PostgreSQL forces a WAL switch
within 15 minutes. Neither mechanism is an implementation of the other.

Retain the pgBackRest/WAL mechanism and its 30-day policy unchanged. Add the
requested logical dump/age series as an independent recovery/export layer with
14 successful daily recovery points and 8 successful weekly recovery points.
Weekly promotion must preserve a complete successful artifact independently of
daily expiry. Never replace the 30-day pgBackRest policy with 14 daily copies.
Failed or unverified jobs must not advance retention or erase the last known
recoverable copy. Exact scheduling, expiry and alerting require implementation
and review; no timer or retention job is provided here.

Do not set backup or restore approvals merely because the dump series exists.
The playbook requires reviewed deployment/network/off-VM-backup approvals, a
successful pgBackRest check and a first full off-VM backup. Initial convergence
holds the API stopped until a separate-VM restore drill is approved. The API
then requires a valid signed readiness attestation: repository info no older
than 20 minutes, a completed full backup no older than 48 hours, and a restore
drill no older than 90 days. The monitor refreshes evidence every 15 minutes.
Preserve the distinct signing identity and persisted drill receipt; do not
fabricate timestamps or broaden the API identity's ability to sign evidence.

## Network boundary and proposed controller pull

The current host policy permits the controller to initiate approved connections
to the plane subnet, and permits only DNS/HTTP/HTTPS internet egress from that
subnet. It drops private-range and host egress. A plane-to-private-TrueNAS NFS
mount cannot work under this default-deny policy. Do not open private networks,
add general NFS access, or change host policy as part of state-store convergence.

Use a trusted backup controller outside the plane and its hypervisor failure
domain. The proposed data paths are:

- Controller to state store: CA-verified HTTPS S3 on the explicitly approved
  endpoint/port, with a dedicated read-only bucket identity including the version
  enumeration and retrieval permissions needed for recovery. Do not reuse the
  administrative or OpenTofu writer identity. Use unique probe-free production
  key selection and capture exact version IDs and checksums in a manifest.
- Controller to database VM: pinned-host-key SSH on the already reviewed
  management port, with a dedicated restricted backup identity and a root-owned
  forced export command. Disable forwarding, PTY and arbitrary shell execution.
  The export command must use a reviewed local PostgreSQL backup role and reject
  caller-supplied command fragments. Database socket access remains local.
- Controller to off-host storage: initiate a separate authenticated connection
  from the controller to an approved backup dataset or object repository. A
  reviewed narrowly scoped controller storage ACL may use NFS/SMB or HTTPS;
  the plane never mounts that destination. Store encrypted artifacts with a
  storage identity restricted to the backup dataset. Prefer immutable retention
  or separately administered snapshots so controller compromise cannot erase
  all recovery points.

These are proposed connections, not newly granted access. Verify the existing
controller route and firewall source/port restrictions before enabling jobs.
Allow only each reviewed destination, protocol and service identity; no broad
private CIDR exceptions. Do not place actual addresses or hostnames in this
repository. Placeholder endpoint `https://backup.example.invalid` is an example,
not an operational configuration.

Stream each nightly database dump over SSH directly into age encryption on the
controller, then upload the ciphertext. Avoid plaintext dump files and persist
no decryption keys on the guest. Use a PostgreSQL-version-compatible `pg_dump`
custom-format archive, and capture required globals/roles through a separately
reviewed export with the same encryption. Check every pipeline stage and verify
ciphertext integrity before marking the run complete. Capture schema/application
version, PostgreSQL version, UTC timestamp and recovery checksums in a protected
manifest. Exact export helper, timer, role grants and command lines remain to be
implemented; this paragraph is not a ready-to-run command.

For state-store recovery, pull the selected backend object's encrypted current
version and retained versions plus a manifest over HTTPS, then wrap the archive
with age before off-host storage. Record a quiesced snapshot boundary or another
reviewed consistency method, and exclude live lock objects from restored active
state. Object export is a logical recovery copy, not a filesystem image of
SeaweedFS. If a physical store snapshot is additionally required, stop/quiesce
writes or use a documented consistent snapshot method; never copy a live data
directory and assert it is recoverable.

The existing pgBackRest repository remains a genuinely off-VM S3 destination.
Controller-pulled dumps do not replace its synchronous archive/check path or
satisfy its startup gates. If that destination is private and blocked, approval
remains pending until a narrowly reviewed reachable endpoint is implemented and
checked. A controller-pull job alone cannot repair guest-to-repository WAL
reachability. Additional off-host pgBackRest copies must preserve a complete,
consistent repository and WAL chain through a reviewed snapshot/native-copy
procedure; do not treat an uncoordinated object listing as a valid repository.

## Key escrow and separate failure domains

Escrow production OpenTofu backend encryption material separately from both the
state bucket and its backup archive. Separately escrow the application-layer
32-byte database Terraform-state key, the pgBackRest repository cipher secret,
and age recovery identities. The OpenTofu backend and application database state
keys have different purposes and must not be conflated. Keep each in a distinct
protected secret-manager record, with an independent recovery route if that
manager or the plane is lost. Do not store plaintext keys in backup manifests,
Git, Terraform state, shell arguments, inventories or shared logs.

The encryption job needs only the age public recipient. Recovery identities
belong with separately authorized recovery operators, with documented access
and an offline or independent sealed recovery copy. Escrow S3 recovery access
and CA trust/configuration references as protected recovery inputs; neither
plain credential files nor secret-manager exports belong in the backup bundle.
Test recovery without depending on credentials held only by the failed guest.

## Evidence required before acceptance

1. Produce at least one successful nightly run for both state export and logical
   database backup, with end-to-end exit status, ciphertext checksum, manifest,
   storage location reference and independently checked retention behavior.
   Exercise failure alerts for export, encryption, upload and expired evidence.
2. On an isolated replacement store, retrieve a selected off-host state recovery
   point using escrowed keys. Verify the encrypted envelope, decrypt through the
   pinned OpenTofu configuration and inspect/plan with infrastructure mutations
   disabled. Demonstrate restored versions and lock behavior with disposable
   keys. Do not replay an old production lock or apply production resources.
3. Restore pgBackRest and WAL to a separate isolated VM, verify target recovery
   time, representative data/audit rows and application-encrypted state using
   independent escrow. Separately decrypt and restore the logical archive and
   required globals into another empty test cluster. Record both outcomes;
   success of one method does not prove the other.
4. Keep dispatch and board grants drained until Proxmox guest identities and the
   board agent generation high-water are reconciled. Record actual UTC drill
   time, backup identity, software versions, checks and recovery duration. Only
   then may the operator supply the existing approval and receipt inputs.

No live job, network change, storage ACL, retention change, escrow operation or
restore drill was performed by this documentation slice. Repository checks and
offline probe tests cannot establish these operational acceptance results.
