# Parent dataset execution proposal

**UNAPPLIED. Independent wrapper review is required before NAS staging.**

This wrapper consumes only the exact accepted 1063ap runtime and 1063ar review.
Their seals are constants in parent_dataset.py. It exposes stage, preflight,
apply and receive for `nas-dataset` only. There is no export, service, PVE/guest,
credential, backend-state, rollback, cleanup or automatic retry mode.

## Interpreter and source gate

Use Python with `-I -B`. Both bootstrap and wrapper reject non-isolated or
bytecode-writing execution. The parent pins the exact reviewed bootstrap and
parent_dataset.py bytes before transport. bootstrap.process verifies the parent
source hash before executing it. Packet data is JSON, not shell text.
The wrapper refuses Python/dynamic-loader startup injection variables before
observation or staging, then supplies a fixed PATH, C.UTF-8 locale and disabled
bytecode environment to metadata subprocesses. That environment is included in
the execution identity retained across phases.

For stdin transport, send one assembled Python program through SSH stdin, not a
large shell argument. That program checks the bootstrap SHA-256, imports its
verified bytes under a non-main module name, and calls process with the encoded
envelope and exact reviewed parent-source SHA-256. Emit only its typed result.
The SSH endpoint and jump trust remain pinned with BatchMode and strict host-key
checking; use finite connection/server-alive/process limits. No fallback, secret
prompt, raw stdout/stderr persistence or reconnect/replay belongs in this flow.

## Separate parent phases

1. Stage: choose a new 32-character lowercase hexadecimal identifier. Supply the
   exact complete base64-encoded 1063ap and 1063ar public file maps and the expected
   NAS host hash from independently observed metadata. The wrapper verifies both
   seals before imports, obtains fresh metadata/preconditions, verifies host
   identity, and exclusively creates `/var/lib/ra8ci-1063as-<identifier>`.
   Directories are root-owned 0700; files are root-owned 0600. Existing namespaces
   are never reused. Full metadata stays root-private on the NAS.
2. Stage also records the current boot, actual running Python/libc byte hashes,
   Python version and isolation flags. It runs a private filesystem probe inside
   the new namespace: exclusive write/fsync, renameat2(RENAME_NOREPLACE), readback,
   and one planned collision proving no overwrite. That expected collision is a
   negative test, not recovery. An unsupported primitive fails staging before
   dataset mutation. This probe does not certify database/NAS workload durability.
3. Preflight: verify staged parent/package/review, execution/boot identity and
   retained probe. Acquire the accepted host-wide lock, create a one-shot marker,
   collect current metadata and admit capacity/collisions/ownership. Persist the
   exact preflight privately and return only scope/hash/capacity/clock fields.
   This creates no operation authority. Existing markers refuse another attempt.
4. Apply: the parent independently binds a fresh decision to those exact public
   hashes, the runtime plan, host and review, with transaction_id equal to the
   namespace. Do not use an example or derive success from a checkbox. Supply
   the exact v4 authority to this separate invocation. The wrapper retains it
   exclusively and invokes the accepted runtime once. The sole allowed plan is
   the new 12 TiB dataset and descriptor-based numeric ownership/mode changes.
   No export or existing storage definition is updated. Only a normal return
   yields the hashes needed for the separate receive decision.
5. Receive: supply a distinct current v4 decision bound to the actual returned
   intent/postcondition/command hashes. Capture only the runtime's normal accepted
   return directly into the root-private dataset-predecessor.json handoff. Never
   reconstruct a failed return from complete.json or pending/status files.
   Final parent acknowledgement follows handoff readback, context closure,
   response hashing and current authority/readback admission.

The parent must validate every normal response: contract, mode, namespace,
package/source/host/boot/execution hashes, expected status and phase-specific
bindings. Save only the parsed public response and its hashes. Transport failure,
an absent/malformed response, UNKNOWN, expiry or persistence failure establishes
no accepted handoff, even if private JSON happens to exist. Retain the packet
identity and private journals; do not retry, overwrite, regenerate, clean up or
repair implicitly. Use a fresh reviewed continuation for unresolved outcomes.

## Authority and remaining scope

The user's RA8CI setup instruction supplies the parent task scope, not an
independent technical verdict. The exact wrapper must pass its own independent
review, and fresh host/preflight evidence and separately retained decisions remain
mandatory. The runtime review itself supplies no live operation authority.

The dataset budget is unchanged: 12 TiB reservation/quota, 27 TiB admission and
15 TiB post-reservation floor including the unreserved 3 TiB recovery allowance.
No retention/performance certification, service readiness, export acceptance or
new key generation follows this dataset step. The six observed existing exports
and the shared NFS service remain outside mutation scope.

## Verification

Run test_parent.py using Python `-I -B` and `-I -B -O`. Windows runs the portable
protocol cases and explicitly skips Linux/root fixtures. Linux/root fixtures must
run in private mount/network namespaces. They use only test-owned `/root` temporary
trees and an inert metadata/mutation adapter. Never run actual NAS modes in tests.
All literal live decisions remain outside the repository and examples stay invalid.
