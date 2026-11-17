# Export transaction parent proposal

**UNAPPLIED. Independent wrapper review is required before NAS staging.**

This wrapper consumes only the exact accepted `1063ap` runtime (`AP_SEAL`), `1063ar`
review (`AR_SEAL`), `1063bg` NFS event-proof probe (`BG_SEAL`), `1063bh` NFS probe
review (`BH_SEAL`), `1063bi` snapshot-catalog continuity bridge (`BI_SEAL`) and
`1063bj` continuity/pre-op compatibility review (`BJ_SEAL`). All six manifest digests
are pinned constants in `parent_export.py`. It exposes `stage`, `preflight`, `apply`
and `receive` for `nas-export` only (`/mnt/raid-z2/ra8ci-pgbackrest` exported to
`10.0.10.2`). There is no dataset, service, PVE/guest, credential, backend-state,
rollback, cleanup or automatic retry mode.

## Interpreter and dual-source gate

Use Python with `-I -B`. Both `bootstrap.py` and the wrapper reject non-isolated or
bytecode-writing execution. The parent pins the exact reviewed `bootstrap.py`,
`parent_export.py` and `export_journal.py` bytes before transport. `bootstrap.process`
verifies both `parent_export.py` and `export_journal.py` SHA-256 digests before
executing them in memory. Packet data is JSON, not shell text.

The wrapper refuses Python/dynamic-loader startup injection variables before
observation or staging, then supplies a fixed `PATH`, `C.UTF-8` locale and disabled
bytecode `CHILD_ENVIRONMENT` to subprocesses (while `nfs_probe.py` additionally sets
`TZ=UTC` when invoking `systemctl` for UTC reload-timestamp parsing). That exact
`CHILD_ENVIRONMENT` is included in the execution identity retained across all four
phases.

For stdin transport, send one assembled Python program through SSH stdin with
`BatchMode=yes`, `StrictHostKeyChecking=yes` and bounded connection/process timeouts.
Emit only the typed JSON result; never persist raw stdout/stderr or private NAS
metadata in the repository.

## Separate parent phases

1. **Stage**: choose a new 32-character lowercase hexadecimal export namespace
   distinct from `dataset_namespace`. Supply the exact complete base64-encoded file
   maps for `1063ap`, `1063ar`, `1063bg`, `1063bh`, `1063bi` and `1063bj`, the
   expected `host_sha256`, and the expected `handoff_sha256` of the protected
   `/var/lib/ra8ci-1063as-<dataset_namespace>/runtime/dataset-predecessor.json`
   handoff. The wrapper verifies all six seals and review verdicts before imports,
   verifies the root-owned `0600` dataset predecessor handoff without copying private
   metadata out of `/var/lib`, collects fresh NAS metadata + qualified continuity +
   NFS probe observation (`admit_existing`), and exclusively creates
   `/var/lib/ra8ci-1063bm-<namespace>` (`0700` directories, `0600` files) plus an
   in-namespace filesystem atomic no-replace probe.
2. **Preflight**: verify staged `parent_export.py`, `export_journal.py`, all six
   upstream packages/reviews, boot/execution identity, retained probe, and unchanged
   dataset predecessor handoff. Acquire the host-wide lock, create a one-shot
   `preflight` marker, collect current NAS metadata, qualify continuity against the
   protected dataset predecessor via `continuity_bridge.qualify`, collect current NFS
   service/export/client/worker state via `nfs_probe.observe` + `admit_existing`,
   persist `runtime/preflight.json` privately (`ra8ci-1063bm-preflight-v1`), and
   return only public scope/hash/capacity/count/clock fields. Preflight grants zero
   mutation authority.
3. **Apply**: supply both a concrete `ra8ci-1063ap-nfs-impact-v4` decision
   (`accepted_effect = "sharing.nfs.create:shared-nfs-server-reload-only"`, bound to
   `exports_sha256`, `installed_metadata_sha256`, `client_inventory_sha256` and
   `service_identity_sha256`) and a short-lived `ra8ci-1063bm-apply-v1` approval
   bound to the exact staged code, upstream seals, plan, `preflight_sha256`,
   `qualification_sha256`, `nfs_before_sha256`, `nfs_impact_sha256`, `review_sha256`,
   `host_sha256`, and `transaction_id = namespace`. After re-verifying continuity and
   observing an immediately pre-dispatch `nfs_before` (requiring identical stable
   evidence digests and unchanged `event_identity` since preflight), the wrapper
   writes private `transaction/` and `nfs-journal/` intent records, dispatches the
   single `midclt call sharing.nfs.create` operation from `plan_v3.plan("nas-export")`
   once, records `0-returned.json`, collects fresh NAS metadata and `nfs_after`, and
   enforces both `metadata_v3.postconditions` and `nfs_probe.postconditions` (proving
   a distinct successful `exportfs -r` reload within `[floor(before.end), after.end]`,
   unchanged `nfs-server` invocation and `nfsd` worker set, preserved confirmed clients
   and existing exports, and exact new target export `/mnt/raid-z2/ra8ci-pgbackrest`
   restricted to `10.0.10.2` with nobody anonymous mapping and zero forbidden security
   flags). Any command failure or postcondition mismatch leaves retained `transaction/`
   and `nfs-journal/` evidence untouched without retry or cleanup.
4. **Receive**: supply a distinct short-lived `ra8ci-1063bm-receive-v1` decision bound
   to the exact returned `intent_sha256`, `post_sha256`, `commands_sha256` and
   `nfs_post_sha256`. The wrapper verifies both `journal_v3.verify_retained` and
   `verify_retained_nfs` (including full active target export security predicates),
   collects fresh NAS metadata (enforcing `metadata_v3.postconditions`,
   `metadata_v3.lineage` and structural equality against `retained["after"]`) plus
   fresh `nfs_probe.observe`, verifies zero subsequent reload or client/worker/export
   drift since `nfs_after`, publishes `complete.json` (`ra8ci-1063bm-prepared-v1`)
   inside `runtime/receive/`, and persists root-private `runtime/export-receipt.json`
   (whose inner `receipt` carries contract `ra8ci-1063bm-complete-v1`) only upon
   normal completion, readback verification, full `verify_export_receipt`
   reconstruction against retained/fresh/current state, context closure and unexpired
   clock admission.

## Authority and remaining scope

The user's maintenance-window confirmation (`Development hours are fine`) establishes
window timing for the shared NFS export reload once exact wrapper review (`ACCEPT`)
is complete; fresh live preflight digests and separately constructed short-lived
`nfs_impact`, `apply`, and `receive` decisions remain mandatory at execution time.
Completing `1063bm` on TrueNAS proves only the TrueNAS NFS export step; PVE storage
mount/attachment, VM 9100 / LXC 9102 plane deployment, OpenBao TLS dev setup and
encrypted pgBackRest backup/restore verification remain separate downstream steps.

## Verification

Run `test_export.py` using Python `-I -B` and `-I -B -O`. Windows runs the eight
portable protocol/authority/continuity/receipt cases and explicitly skips the nine
Linux/root private-directory cases. Linux/root fixtures must run in private mount and
network namespaces (`unshare --net --mount --propagation private`) using only
test-owned `/root` temporary trees and inert metadata/NFS adapters. Never contact any
live host during author or reviewer test execution.
