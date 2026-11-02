# Controller state export: bounded 1063c slice

This implements a controller-pulled logical export of selected OpenTofu state
objects. It adds no database backup behavior, deployment approval, routing,
credential provisioning, secret export or live recovery evidence. Preserve every
gate in STATE_STORE.md and BACKUP_DESIGN.md, including pgBackRest/WAL retention,
the separate logical database backup and its restore evidence. RA8FW-1063 remains
open until the coordinator establishes the remaining operational evidence.

## Runtime contract

Install the three `ra8ci_plane_backup*.py` operational modules together on a
trusted Linux controller, beside the reviewed PR-50 `ra8ci_plane_state.py` and
`ra8ci_plane_probes.py`. The backup imports the existing `safe_path`, binary
checksum check, and the probe's pinned v0 envelope validator. That last helper
is private today: this is an explicit same-revision compatibility contract. No
probe is invoked. Preserve the prior modules; do not deploy the fixture modules
or selftest as operational dependencies. Use Python 3.11 or newer.

The CLI is:

```sh
python3 -B MODULE_DIRECTORY/ra8ci_plane_backup.py backup --config CONFIG
```

Uppercase words in commands denote operator-supplied paths, not literal values.
There are no endpoint, credentials, object-key or storage defaults. The single
runtime JSON file must contain exactly these fields:

| Fields | Required protected input |
| --- | --- |
| `endpoint`, `ca` | Plain HTTPS S3 origin and absolute private CA file path |
| `bucket`, `region` | Exact approved bucket and signing region |
| `access_key`, `secret_key` | Dedicated backup identity, never admin/writer credentials |
| `identity_role` | Literal `backup-read-only`, an operator attestation, not an IAM test |
| `keys` | Nonempty reviewed list of exact `.tfstate` object keys |
| `recipient` | One native public `age1...` recipient, never a recovery identity |
| `mountpoint`, `mount_source`, `mount_fs`, `mount_root` | Absolute mountpoint, exact kernel source, NFS/NFS4/CIFS type, mountinfo filesystem root |
| `repository`, `series` | Pre-created absolute series directory below that mount and stable lowercase series name |
| `age_binary`, `age_sha256` | Absolute installed executable and independently reviewed SHA-256 pin |

All values except `keys` are strings. The loader sorts keys and rejects
duplicates. Keys are case-sensitive literals, limited to letters, digits,
underscore, hyphen, dot and slash. Empty/traversal components, probe/selftest
names, wildcards and lock names are forbidden. Histories with null version IDs,
deleted current states or missing current states fail. Only supported v0
PBKDF2 encrypted envelopes are accepted, including metadata/base64 checks and
rejection of plaintext resource fields. This checks envelope structure; only an
independent OpenTofu-key drill can authenticate/decrypt the underlying state.

The configuration and CA must be regular, nonsymlink files owned by the job UID,
mode 0600. The repository must exist, be job-owned mode 0700, and be dedicated to
this series. Managed files are 0600 and point/staging directories are 0700.
Every ancestor must be owned by root or the job UID and must not be writable
by group/other. Symlink components are forbidden. The pinned age executable and
ancestors must also be root/job-controlled without group/other writes. Provision
these inputs through an approved protected channel, never through argv or logs.
Do not place them under a shared writable temporary directory.

The S3 client uses only GET, explicit CA verification, no redirects, no proxy
environment and no ambient credential chain. Credentials appear only in the
in-process SigV4 header. This module cannot establish whether supplied credentials
were reused or whether server policy grants excess privilege. Before scheduling,
the coordinator must independently review the dedicated identity's effective
policy: list versions for the allowed bucket/key prefixes and retrieve only
reviewed exact keys/versions, with no writes, deletes or administration. A
prefix can include adjacent lock names in listings; the exporter filters exact
keys and never retrieves a neighbour or a lock. Do not grant the backup identity
secret-manager export access.

On the pinned SeaweedFS 4.50 deployment, exact legacy Read strings alone are
insufficient. Follow the exact-principal/exact-object bucket-policy procedure
in [STATE_STORE.md](STATE_STORE.md). A successful version listing is not proof
of permission to fetch any selected version. Validate the complete live export
using the dedicated identity, and independently verify denied writes, deletes
and neighbouring-object reads.

No downloads occur. Install age from independently verified distribution
artifacts and record the executable digest in protected configuration. The job
has only its public recipient. Recovery identities and production OpenTofu keys
must be independently escrowed outside both the bucket and backup repository.

## Consistency, bounds and failures

For each exact key, enumerate all version pages, record current/history/delete
marker identities and UTC modification times, and GET each nondeleted version
by its version ID, requiring a matching `x-amz-version-id` response header. Enumerate
the entire selection again after retrieval and require identical identities and
current flags. The manifest records schema, UTC start time, series, bucket,
region, exact keys, boundary type, every version/deletion identity and each
payload's size and SHA-256. It contains no endpoint, credentials or secret keys.
Deletion markers are history records only, never restored objects.

This is a logical observed boundary, not a filesystem/store snapshot or an
atomic transaction across state keys. Version IDs must identify immutable
objects and version enumeration must be trustworthy. Concurrent updates that
change observed histories abort. Short-lived changes between observations and
cross-key application transactions cannot be ruled out. Quiesce writers when
the recovery objective needs a coordinated infrastructure transaction. An
incomplete or inaccessible pinned version aborts rather than being skipped.

Bounds are 64 keys, 4096 total versions including deletion markers, 32 MiB per
response/state object, 256 MiB total state bytes, 8 MiB manifest and 4096 pages
per key. Exceeding a bound fails, rather than truncating history. Age has a
180-second process timeout; GET uses a 45-second socket timeout. A Linux alarm
bounds the whole CLI job to 30 minutes, also covering slow/drip responses.
The service template adds a 31-minute ceiling and kills the job's control group.
The controller must monitor kernel/storage stalls as well; a userspace deadline
cannot guarantee cancellation of uninterruptible filesystem I/O.

Stage only encrypted state envelopes plus their manifest in a private tar, then
pass file streams through the pinned age executable. Check its exit status,
fsync ciphertext, make and fsync any weekly copy, write/fsync a receipt, fsync
the staging directory, rename the complete directory, and fsync the repository.
No existing recovery point is replaced. Staging uses fixed owned filenames,
never recursive repository cleanup. On a normal failure or handled signal,
remove only those private pending files after rechecking the mount. If identity
checks fail, or SIGKILL/power loss prevents cleanup, leave the partial pending
directory for operator review. Any unexpected child or incomplete point blocks
subsequent jobs. Do not blindly delete partial directories: first restore the
expected mount and verify ownership, fixed contents and that no job holds the
repository lock. Preserve evidence before manually removing the exact partial.

Final publication is the commit boundary. Retention is attempted only after the
new point and its receipt/ciphertext validate. A later retention/fsync error
returns nonzero and may leave an additional committed point. Keep it and
investigate; do not undo publication. An interrupted prune can leave an old
partial point and blocks future jobs for manual reconciliation. No export or
encryption failure starts retention. Missing receipts, checksum failures,
unrecognized files, foreign series and symlinks stop the job without cleanup of
successful points. Root-controlled ancestors and a single trusted job identity
are required; this is not a defense against a malicious process with that UID
or a hostile storage administrator.

## Mount, schedule and retention

The mount guard reads this process's Linux mountinfo and requires the exact
configured mountpoint, source, filesystem and filesystem root. It requires
read/write mount and superblock flags, compares repository device identity,
rejects nested mounts on its path, and pins the kernel mount ID across the job.
Checks precede staging, encryption, copying, commit and every deletion/cleanup.
An absent mount with a same-named local directory cannot pass. Replacing a
mount with an otherwise identically named mount also fails during the run.
Unavailability surfaced by read/write/fsync is fatal. Validate actual remote
storage durability and power-loss behavior before enabling the timer.

Only NFS/NFS4/CIFS are supported in this bounded slice. Approve their exact
source and controller-only storage ACL independently. A network filesystem type
does not itself prove a separate failure domain: the coordinator must verify
the source is off-controller and off-hypervisor. No host or plane firewall
changes are provided. Storage snapshots/immutability administered separately
are recommended, since the controller's retention identity can delete points.

Use exactly one job/controller and one series per repository. A nonblocking
kernel lock on the persistent `.backup.lock` inode covers export and retention.
Never unlink that lock file. On network filesystems, verify effective locking
and that no other controller runs this series. Two jobs sharing a repository
cannot overlap; distinct repositories have distinct locks. Repeated successful
dates and backward clock movement fail, leaving existing points intact.

Keep the latest 14 successful distinct UTC daily points and the latest eight
successful ISO weekly points. The first successful export in an ISO week writes
an independent full `weekly.age` copy, not a link. If the scheduled first day
fails, the next success promotes. Weekly ownership keeps its complete point
directory after daily expiry, including that separate ciphertext copy. The
selection is deterministic across year boundaries and sparse failed dates.
Failed dates do not consume a daily or weekly slot. Initial series necessarily
need 14 successful dates/eight successful weeks to fill these windows; never
fabricate older recovery points. The retained union can contain more than 14
daily artifacts. Deletion visits only fixed children of validated owned point
directories, never a broad glob or recursive traversal.

The `.service.in` and `.timer.in` files are review-only templates. Substitute
all tokens from protected runtime input, validate units on Linux, and give each
configured job a unique matching service/timer basename. The timer runs at
02:15 UTC with missed-run catch-up. Do not install or enable these templates
without coordinator deployment review. They define no alert destination.
The repository/mount must be outside the system/home trees protected by the
unit. `ProtectSystem=full` preserves the approved storage mount rather than
adding a writable bind overlay at the repository that the nested-mount guard
would reject. Job-UID filesystem permissions restrict writes to the dedicated
repository. Validate the actual mountinfo from inside the service namespace.
All failures exit nonzero; an external monitor must observe service failures,
missing/stale successful UTC points, retention capacity and failed drills.
The CLI intentionally prints only fixed status messages, not paths, credentials,
object keys or subprocess diagnostics. The nonsecret local `receipt.json`
contains UTC time, series, weekly designation and ciphertext SHA-256.

## Isolated recovery procedure

1. Obtain a selected daily or independent weekly ciphertext and its receipt from
   the approved off-host repository. Verify expected mount/source separately and
   preserve the originals. Carry the expected SHA-256, series, UTC time, bucket,
   region and exact reviewed key set through an independent trusted channel.
   A receipt writable by the same attacker as the archive is not independent
   authenticity evidence. Age decryption authenticates its ciphertext; the
   separately held digest binds this exact recovery point and prevents silent
   substitution with another valid archive.
2. Use an isolated Linux sandbox with no production credentials, provider
   credentials, metadata-service access or production network path. Preinstall
   the reviewed modules, pinned age and OpenTofu binaries from verified media.
   Do not run configuration from the archive. Separately retrieve the escrowed
   age identity and the production OpenTofu encryption key through the approved
   independent recovery route. Verify they are available without the failed
   guest or its secret manager. Keep identity/key files private and do not
   export a secret manager or place keys in the archive.
3. Prepare a private JSON `SELECTION` with exactly `series`, `bucket`, `region`,
   `keys` (sorted), `sha256` and `created`. The created string is the receipt's
   timezone-aware UTC ISO timestamp. Set paths below a job-owned mode-0700
   sandbox parent with trusted ancestors. The archive, selection and identity
   must be regular private mode-0600 files owned by this recovery UID.

   ```sh
   python3 -B MODULE_DIRECTORY/ra8ci_plane_backup.py recover \
     --selection SELECTION --archive CIPHERTEXT --identity ESCROW_IDENTITY \
     --age-binary PINNED_AGE --age-sha256 REVIEWED_BINARY_SHA256 --output NEW_SANDBOX
   ```

   `NEW_SANDBOX` must not already exist. The tool checks the separately supplied
   artifact digest, decrypts through the pinned binary, reads tar members without
   extraction, validates manifest identity/schema/boundary, all exact keys and
   version flags, complete current-state selection, sizes, SHA-256 and encrypted
   envelopes. Links, duplicate/extra/missing members, duplicate version IDs and
   unknown fields fail. Only after all checks does it atomically publish a
   manifest and numbered encrypted payload files in the new sandbox. It never
   writes to S3, replays a delete marker or restores any `.tflock` object. It
   accepts `weekly.age` directly with the same trusted receipt digest.
4. Read `manifest.json`. Select a nondeleted version for a reviewed exact key
   and identify its numbered file through the manifest, never by guessing index
   order. Copy that encrypted payload into a separate empty local-backend
   workspace as the selected local state. Preserve the exported version
   manifest. Do not write to the original remote backend or create active locks.
5. Independently verify the OpenTofu 1.13.0 binary against the approved digest
   in `ra8ci_plane_probes.py`/STATE_STORE.md. Reconstruct the approved production
   encryption stanza, including the original key-provider metadata address,
   with enforced encryption and the separately escrowed OpenTofu key supplied
   by a private local mechanism. Remove all production backend configuration.
   Key-provider compatibility is deployment-specific and must be reviewed;
   the recovery helper does not infer it from an untrusted archive.
6. Run the pinned binary's read-only local state inspection in that isolated
   workspace (for example, `tofu state list -state=SELECTED_LOCAL_STATE` with the
   reviewed encryption configuration). Capture redacted lineage/serial and
   expected resource-address/count assertions. Treat authentication/decryption
   failure as a failed drill. State contents can be sensitive after decryption;
   keep output private. Do not run `apply`, `destroy`, import, refresh or a plan
   that can contact production. If later verifying disposable remote-backend
   behavior, use a separately approved isolated replacement store and identity,
   disposable keys, and no production network access. Never copy an old lock.
7. Record actual UTC time, software pins, off-host point identity, escrow route,
   checksum/envelope/decryption assertions, isolation evidence and recovery
   duration. Destroy plaintext sandbox material according to the approved local
   procedure. This independent live/off-host/escrow drill remains a coordinator
   gate. Fixture recovery tests do not establish it.

## Offline acceptance entrypoint

In an applied validation checkout, the selftest imports installed shared modules
from the same directory and can be wired into `just check` without modifying
other gates:

```sh
python3 -B infra/proxmox/plane/ra8ci_plane_backup_selftest.py --scratch TEST_SCRATCH
```

For artifact-only testing, set `PYTHONPATH` to the read-only repository's plane
directory so the two unchanged shared modules can be imported. The script
directory takes precedence for the candidate modules. All temporary fixture data
goes beneath the explicit scratch argument. Use `-B` so the read-only clone
receives no bytecode. The suite blocks socket connects and uses reserved example
origins, dummy credentials, paginated fake S3 and checksum-framed fake output in
place of age. A separate real local Python-child test exercises descriptor
streams, bounded process execution, nonzero exit and stderr suppression.

Windows runs emulate POSIX permission metadata and mountinfo/device identities;
they use the actual native lock backend. POSIX policy checks also run directly
against deliberate good/bad metadata. Windows cannot establish Linux flock,
directory fsync, mount namespace behavior, effective NFS/CIFS locking, unit
validation or real age/OpenTofu compatibility. Run those platform/deployment
checks on the coordinator's approved Linux controller before scheduling. No
offline test contacts a live store, supplies real keys or applies infrastructure.
