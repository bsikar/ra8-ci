# Independent NFS export transaction wrapper review (`1063bn`)

Verdict: **ACCEPT** for exact candidate `1063bm-nfs-export-transaction` (`MANIFEST.sha256` = `01f8d594ddef411e440205042e517538067076b25be142bcf3aad5aada58424d`). Phase verdicts: `staging = ACCEPT`, `preflight = ACCEPT`, `apply = ACCEPT`, `receive = ACCEPT`, `export = ACCEPT`, `topology = DESIGN_ONLY`; `export_wrapper_accepted = true`, `live_authority = false`, `actual_host_execution_proved = false`. Zero live hosts (`truenas`, `proxmox`, `dev`, or any SSH/HTTP endpoint) were contacted, and zero candidate or upstream files were modified.

## Seal, lock, and lint/size verification

`before.json`, `after.json`, and `verification.json` confirm byte-for-byte immutability (`before.json == after.json`) across `1063bm` (11 files, `source-lock.json` matching all 4 `.py` hashes) and all 10 locked upstream packages in `dependency-lock.json` (`1063ap`, `1063ar`, `1063as`, `1063at`, `1063bg`, `1063bh`, `1063bi`, `1063bj`, `1063bk`, `1063bl`; 170 upstream files, 181 files total). Read-only repo lint and size checks (`lint-compliance.json`) passed cleanly:
- `check_ruff.py --require`: `clean (257 files, no lint findings)` (`exit_code = 0`)
- `check_file_size.py`: `2092 file(s) scanned, none over 1000 lines.` (`exit_code = 0`)
- `check_function_size.py audit/plane/1063bm-nfs-export-transaction`: `11 file(s) scanned, no functions over 60 lines.` (`exit_code = 0`, and zero `1063bm` entries repo-wide)

## Four-mode author and independent control execution

All eight isolated bytecode-free test runs exited zero (`commands.json`, `test-summary.json`), with Linux/root runs isolated via `wsl -d Ubuntu -u root -- unshare --net --mount --propagation private /usr/bin/python3`:

- **Author suite (`test_export.py`)**: Windows `-I -B` and `-I -B -O` each discovered 17, passed 8 portable tests, and explicitly skipped 9 Linux/root tests; Linux/root `-I -B` and `-I -B -O` each discovered 17 and passed all 17.
- **Independent reviewer controls (`helper-sources.json`)**: Windows `-I -B` and `-I -B -O` each discovered 12, passed 6 portable controls, and explicitly skipped 6 Linux/root controls; Linux/root `-I -B` and `-I -B -O` each discovered 12 and passed all 12. Independent controls verified:
  - **(3a)** `nfs_impact` mutations with wrong `accepted_effect` or mismatched `exports_sha256`, `installed_metadata_sha256`, `client_inventory_sha256`, or `service_identity_sha256` (plus boolean/expired/future/overlong clocks) refused even when `approval["nfs_impact_sha256"]` is updated to match;
  - **(3b)** unrelated ZFS non-snapshot filesystem creation (`raid-z2/rogue-fs`) before `preflight` or between `preflight` and `apply` refused by `continuity_bridge.qualify` before `sharing.nfs.create` is dispatched;
  - **(3c)** `ExecReload` timestamps outside `[floor(before.end), after.end]` and non-zero `ExecReload` `status` refused before `postconditions.json`, `nfs-postconditions.json`, or `apply-result.json` are published;
  - **(3d)** tampered `receive` authority fields (`nfs_post_sha256`, `parent_sha256`), expired receive clock, corrupted `nfs-journal/nfs-postconditions.json`, rewritten consistent `nfs-after.json` + `nfs-postconditions.json`, synchronized 17-field `prepared`+`receipt` tampering, post-apply second reload in `(fresh_nfs, current_nfs)`, and forbidden target active export options in `nfs_after`/`fresh_nfs` all refused without accepting or writing `export-receipt.json`;
  - **(3e)** full `ruff`, file-size, and function-size compliance; plus exhaustive 17-field `ra8ci-1063bm-apply-v1` and 15-field `ra8ci-1063bm-receive-v1` schema checks, colliding `namespace == dataset_namespace` refusal, weakened `AR`/`BH`/`BJ` review refusals, non-`0600` predecessor handoff refusal, bootstrap `-I`/`-B`/non-dict envelope (`ValueError`)/error-sanitization checks, and canary public-response sanitization across all four phases.

## Verified remediation of prior `1063bl` findings (`BK-1`, `BK-2`, `BK-3`)

1. **`BK-1` (`CLOSED`)**:
   - `export_journal.expected_prepared_export`, `verify_export_receipt_records`, and `verify_export_receipt` (`export_journal.py:606-643,765-875`) enforce the exact 8-key `export_bundle` schema, reconstruct all 22 `ra8ci-1063bm-prepared-v1` fields and all 25 `ra8ci-1063bm-complete-v1` fields directly from verified `stage`, `retained`, `retained_nfs`, `decision`, `fresh`, and `fresh_nfs` evidence, enforce `retained -> fresh` and `fresh -> current` metadata (`postconditions`, `lineage`, `structural`) and NFS (`verify_fresh_nfs_continuity` plus client preservation) continuity, and validate chronology and `verify_receive_decision` at `admission_epoch` and `ended`.
   - `parent_export.receive` (`parent_export.py:658-669`) verifies `read_back == raw` and invokes `export_journal.verify_export_receipt` on `json.loads(read_back)` prior to returning public success.

2. **`BK-2` (`CLOSED`)**:
   - `export_journal.verify_target_active_export` and `verify_nfs_post_invariants` (`export_journal.py:51-73,225-292`) enforce exact target path `/mnt/raid-z2/ra8ci-pgbackrest`, exact single client `10.0.10.2(...)`, all 8 required options (`sec=sys`, `rw`, `root_squash`, `no_all_squash`, `secure`, `sync`, `hide`, `no_subtree_check`), absence of all 11 forbidden options (`ro`, `insecure`, `no_root_squash`, `all_squash`, `async`, `crossmnt`, `nohide`, `zfs_snapdir`, `subtree_check`, `insecure_locks`, `no_auth_nlm`), `sec=sys` only, and `anonuid == 65534` / `anongid == 65534`, matching `1063bg/nfs_probe.py:postconditions` across `verify_retained_nfs`, `verify_fresh_nfs_continuity`, `parent_export.receive`, and `verify_export_receipt`.

3. **`BK-3` (`CLOSED`)**:
   - `PROCEDURE.md` (`lines 22-27, 75-87`) matches the implementation (`TZ=UTC` attributed to `nfs_probe.py`, `receive` steps and inner `ra8ci-1063bm-complete-v1` contract accurately described); `test_export.py` (`lines 164-178`) explicitly exercises colliding `namespace == dataset_namespace`; and `bootstrap.py` (`lines 44-48`) checks `type(envelope) is dict` before `set(envelope)`.

## Scope boundaries

This review grants `live_authority = false`. Live TrueNAS staging and execution still require a fresh export namespace distinct from `dataset_namespace`, fresh live preflight digests, and separately constructed short-lived `ra8ci-1063ap-nfs-impact-v4`, `ra8ci-1063bm-apply-v1`, and `ra8ci-1063bm-receive-v1` decisions. PVE NFS storage attachment, VM 9100 / LXC 9102 deployment, OpenBao TLS dev setup, and encrypted pgBackRest backup/restore verification remain separate downstream steps (`topology = DESIGN_ONLY`).
