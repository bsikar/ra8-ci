# Installed CLI compatibility correction

1063an confirmed that 1063am's JSON-only system.version decoding fails on the
installed plain TrueNAS-25.04.0 line. This successor accepts that exact line and
the equivalent JSON string; malformed values, other types and releases refuse.
1063aq verified the exact collector sources on the NAS using one read-only
in-memory inspection. Metadata acquisition and dataset preconditions passed;
that observation is not current execution authority and must be refreshed.

The actual collector took 6.134 seconds. Descriptor execution now performs one
fresh metadata/lineage check at its actual syscall boundary, rather than repeated
snapshots before journaling and again at adapter entry. Final pinned-descriptor
validation and scalar admission remain immediately before fchown/fchmod. The
five-readback lifecycle is covered explicitly to stay within the unchanged
60-second original-preflight freshness boundary. No timeout or safety bound is
widened.

# RA8CI-105 storage correction: review and handoff

Status: **UNAPPLIED. Author validation only. Independent acceptance is pending.**

This is a new, complete candidate namespace. It preserves the rejected 1063ai
package, its acceptance review, and the five partial 1063aj drafts. Do not copy
individual files into either historical package or use either old operational CLI.
The rejected 1063ak candidate and its 1063al independent REVISE report also remain byte-exact.
The two legacy module names in this candidate refuse both apply and receive
before reading a journal. Historical copies stay byte-exact and remain rejected.

## What can be reviewed now

The dataset proposal performs one fixed middleware dataset create followed by
descriptor-based, nonrecursive numeric fchown and fchmod. It preserves every
stable ZFS property and source except the explicitly listed volatile counters,
and every stable export field, including unknown installed fields, ID, aliases,
maproot and mapall. Full definitions remain in root-private journals. Public
handoffs should publish hashes and counts, never the private metadata contents.

An exclusive transaction records intent, before, every started/returned command,
the created GUID/mount checkpoint, after, and postconditions. Every mutation
checks exact package/input bytes, ancestry, clock and retained authority. Ownership
also rechecks fresh dataset and mount continuity. Reads and ownership use pinned,
non-following descriptors. Files use O_EXCL, private modes and file-before-parent
fsync; new directories sync child then parent. The runtime holds a nonblocking
host-wide flock and verifies its pathname still names the locked inode. Live
contexts require a separately pre-staged root-private exclusion directory at
`/var/lib/ra8ci-1063ap-exclusion`; every runtime uses that same resource lock.
The parent wrapper must use the default NAS adapter, with no fixture injection.

The 1063al review reproduced expiry during final lineage validation and receipt
creation despite a passing author suite. This version adds cheap current-clock
admission after every expensive guard and directly before each mutation syscall.

A separate, one-shot receive decision binds the exact package, host, plan, intent,
postconditions and complete command set. Receive revalidates both retained and
fresh state, rejects dataset GUID or mount replacement, and rechecks expiry after
readback before publishing completion. It retains a separate receive attempt on
failure. No retry, overwrite, cleanup, credential generation or rollback occurs.

The complete accepted dataset journal and receive bundle are required for a later
export predecessor. A copied success status or GUID alone is insufficient.

## Validation commands

From this directory, run:

```text
python -B verify_package.py
python -B test_correction.py
python -B -O test_correction.py
python -B verify_antecedents.py --root <historical-audit-plane-directory> --local-root <current-audit-plane-directory>
```

Linux/root tests additionally need a private mount and network namespace:

```text
unshare --net --mount --propagation private -- python3 -B test_correction.py
unshare --net --mount --propagation private -- python3 -B -O test_correction.py
```

The fixtures allocate only their own `/root/ra8ci-1063ap-*` temporary trees. Their
NAS adapter is synthetic. The metadata dispatcher is patched to refuse NAS calls.
The real descriptor test changes ownership/mode only on its own temporary
directory. The bind-mount test checks mount-namespace isolation before mounting
one test-owned directory over another and unmounts that fixture in a finally block.
Neither test mounts storage, calls middleware/ZFS, connects to a machine, creates
secrets, or runs SeaweedFS/PostgreSQL. Windows deliberately skips Linux/root tests.

## Required independent gate

A different reviewer must inspect the sealed whole package and its actual fixture
results. Record separate verdicts for dataset runtime, NFS export and topology.
There is no accepted review or operational authority in this package. Examples
are deliberately invalid. No executable application CLI or auto-approval helper
is supplied. Parent staging must establish the trusted interpreter/import path,
verify the out-of-band package seal before import, and stage every directory as
root-owned 0700 and every file as 0600 with no symlinks or writable ancestors.
Import all modules from that same staged tree with bytecode writing disabled.

An accepted dataset runtime may then receive a separately reviewed parent wrapper
that imports `Context`, `apply` and `receive`. Its inputs are root-private,
independently retained approval.json, preflight.json and review.json. Apply and
receive use distinct fresh decisions and a new runtime directory. Actual host
metadata, installed schema, pool identity, UID/GID slots and collisions must be
rebound immediately before that proposal. Historical snapshots establish none of
those current conditions. Only then may one dataset transaction and separate
receive be considered. Partial execution is UNKNOWN and cannot be replayed.

## Export is intentionally withheld

The export plan and predecessor validator are reviewable, but `apply` always
refuses the export phase before reserving a transaction or dispatching create.
The current collector cannot prove the installed NFS reload/client-continuity
boundary. Hashes supplied in an approval are insufficient proof. No generic
boolean enables it. A distinct installed-evidence adapter and acceptance must
precede an executable export continuation.

The known release implementation calls a shared nfs-server reload on
sharing.nfs.create. It regenerates the export surface. Existing NFS settings
changes use a restart path and remain outside this proposal. Future review must
bind installed middleware/unit/override/hook bytes, actual existing clients,
service identity, the precise shared reload effect and current dataset receipt.
It must reject a restart or existing settings/export changes. Do not enable or
restart NFS as an implicit workaround.

## Operational limits

The dataset budget remains 12 TiB quota/reservation, 27 TiB admission and a 15 TiB
post-reservation floor, including an unreserved 3 TiB recovery allowance. The WAL,
full-image count and overhead values are budgets, not retention certification.
No live capacity, custody, backup, SQL restore, application PKI, API, board-job,
failure-notification or timer gate is accepted by these fixtures.

See TOPOLOGY.md for the separate DB-only CT proposal. No ID/IP is allocated and
there is no PVE, CT configuration, guest convergence or service activation path.

## Receipt publication contract

The v4 receipt separates prepared_epoch, admission_epoch and ended. Preparation
writes and fsyncs complete.json.pending. After byte/ancestry validation, a cheap
scalar admission runs immediately before Linux renameat2(RENAME_NOREPLACE), the
atomic publication point. The directory is then fsynced and the deadline/freshness
is checked again. Expiry or an I/O failure cannot return an accepted bundle.

The published complete.json still has RECEIVE_PREPARED status. Neither that file
nor a pending file is an accepted predecessor. Only the normally returned bundle
has PARENT_RECEIVED, separate preparation/admission/completion clocks and the hash
of the prepared bytes. A separately reviewed parent wrapper must capture that
normal return directly into its protected dataset-predecessor handoff. It must
never reconstruct acceptance from files after an exception. The predecessor
validator requires that complete bundle and its retained command/readback lineage.

The staging host must provide libc renameat2 with RENAME_NOREPLACE. There is no
fallback to overwriting rename, link/unlink or recovery. Missing syscall support,
publication collision, expiry or fsync failure leaves UNKNOWN evidence for review.
