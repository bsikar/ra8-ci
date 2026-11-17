# Independent NFS export transaction wrapper review

## Prerequisites

Read exact sealed `1063bm-nfs-export-transaction` candidate, its `dependency-lock.json`,
prior sealed candidate/review (`1063bk`, `1063bl`), and upstream accepted
packages/reviews (`1063ap`, `1063ar`, `1063as`, `1063at`, `1063bg`, `1063bh`,
`1063bi`, `1063bj`). Verify `SHA256SUMS.json`, `MANIFEST.sha256`, `source-lock.json`,
and every dependency digest before and after review. Make zero edits to `1063bm` or
any prior `audit/plane/*` directory. Spawn no subagents, perform no Git/PR/YouTrack
actions, and **do not contact any live host (`truenas`, `proxmox`, or any SSH
endpoint)**. Report only in a NEW `audit/plane/1063bn-independent-nfs-export-review`
directory. Keep any temporary helper scripts in OS temp and record their full readable
source in `helper-sources.json` (no `.py` files inside `1063bn`).

## Mandatory checks

1. **Static & contract inspection**:
   - Confirm `bootstrap.py` enforces `-I -B` (`sys.flags.isolated == 1` and
     `sys.dont_write_bytecode`), validates `type(envelope) is dict` before key checks,
     pins both `parent_export.py` and `export_journal.py` SHA-256 digests before
     executing either source, and suppresses private exception strings
     (`UNKNOWN_NO_RETRY` with exception type only).
   - Confirm `parent_export.py` pins exact `AP_SEAL`, `AR_SEAL`, `BG_SEAL`, `BH_SEAL`,
     `BI_SEAL`, and `BJ_SEAL`, verifies all six manifests plus review verdicts (`AR`
     bounded dataset acceptance, `BH` accepts `1063bg`, `BJ` accepts `1063bi` and
     `PASS_INSTALLED_PREOP_COMPATIBILITY`), rejects colliding
     `namespace == dataset_namespace`, verifies root-owned `0600`
     `/var/lib/ra8ci-1063as-<dataset_namespace>/runtime/dataset-predecessor.json`
     against `handoff_sha256`, locks `PHASE = "nas-export"`, exposes only `stage`,
     `preflight`, `apply`, and `receive`, and invokes `export_journal.verify_export_receipt`
     on read-back `export-receipt.json` inside `receive`.
   - Confirm `export_journal.py` enforces both `authority_v3.nfs_impact` AND exact
     digest bindings (`exports_sha256`, `installed_metadata_sha256`,
     `client_inventory_sha256`, `service_identity_sha256`) on `ra8ci-1063ap-nfs-impact-v4`,
     enforces all 17 fields of `ra8ci-1063bm-apply-v1` and 15 fields of
     `ra8ci-1063bm-receive-v1`, re-checks preflight-to-apply NFS stability before
     command dispatch, retains both `transaction/` (`journal_v3.verify_retained`) and
     `nfs-journal/` (`verify_retained_nfs`), enforces target active export security
     predicates (`10.0.10.2(...)`, required options, nobody anonymous mapping, and
     forbidden options) in `verify_nfs_post_invariants` (`BK-2`), reconstructs all 22
     `ra8ci-1063bm-prepared-v1` and 25 `ra8ci-1063bm-complete-v1` fields from underlying
     evidence plus `retained -> fresh` and `fresh -> current` metadata/NFS continuity in
     `verify_export_receipt` (`BK-1`), and writes `export-receipt.json` only after
     normal completion without reconstructing from `complete.json`.
   - Confirm public responses (`stage`, `preflight`, `apply`, `receive`) leak no raw
     dataset/export/client maps or private host strings, and `PROCEDURE.md` matches
     the implementation (`BK-3`).
2. **4-mode author suite**:
   - Run `test_export.py` on Windows normal (`-I -B`), Windows optimized (`-I -B -O`),
     Linux/root normal (`wsl -d Ubuntu -u root -- unshare --net --mount --propagation private /usr/bin/python3 -I -B`),
     and Linux/root optimized (`-I -B -O`). Expect 17 tests: 8 portable passes + 9
     explicit skips on Windows, and all 17 passing on Linux/root.
3. **Independent negative & composition controls**:
   - Exercise independent reviewer controls beyond author tests in isolated temp/root
     fixtures without live host access, including:
     a) `nfs_impact` mutation with wrong `accepted_effect` or mismatched `service_identity_sha256`
        even when `nfs_impact_sha256` in `approval` is updated to match;
     b) unrelated ZFS non-snapshot dataset creation between `preflight` and `apply`
        refused by `continuity_bridge.qualify` before `sharing.nfs.create` is called;
     c) `ExecReload` timestamp outside `[floor(before.end), after.end]` or non-zero
        `status` refused before `postconditions.json` / `nfs-postconditions.json` are
        written;
     d) `receive` authority field tampering (e.g. `nfs_post_sha256` or expired clock),
        tampered `nfs-journal/nfs-postconditions.json`, synchronized 17-field
        `prepared`+`receipt` tampering (`BK-1`), post-apply second reload in
        `(fresh_nfs, current_nfs)` (`BK-1`), and forbidden target active export options
        in `nfs_after`/`fresh_nfs` (`BK-2`) all refused without accepting or writing
        `export-receipt.json`;
     e) repo lint/size compliance check on `1063bm` (`check_ruff.py --require`,
        `check_file_size.py`, and zero `1063bm` entries in `check_function_size.py`).
4. **Verdict & sealing**:
   - Re-verify byte immutability of `1063bm` and all upstream `audit/plane/*`
     dependencies (including `1063bk` and `1063bl`), write `RESULT.md`, `verdict.json`
     (`contract: "ra8ci-1063bm-independent-export-review-v1"`, `package_sha256`,
     `verdict: "ACCEPT"` or `"REJECT"` plus per-phase verdicts), `helper-sources.json`,
     logs/hashes, and seal `audit/plane/1063bn-independent-nfs-export-review` with
     `SHA256SUMS.json` and `MANIFEST.sha256`.
