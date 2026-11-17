# Independent live read-only NFS export postcheck result (`1063bp`)

An independent, strictly read-only live postcheck of the TrueNAS NFS export
transaction (`1063bo-nfs-export-execution`, seal
`1cf06d2eb30ddd4fb658925aa13ccc4cd85969ce94d5824bb229a31770a78c94`) completed in
a single bounded SSH observation (`1 / 1` host contact, `0` retries, `rc = 0`,
`stderr_bytes = 0`, `elapsed_seconds = 5.0`) via
`ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o ConnectionAttempts=1 -o ServerAliveInterval=5 -o ServerAliveCountMax=1 truenas "sudo -n /usr/bin/python3 -I -B -"`.

## Boundary and Immutability Guarantees

- **Zero host mutation on TrueNAS**: Executed entirely from `stdin` in an
  isolated bytecode-free interpreter (`-I -B`), with zero writes, zero staging,
  zero `transaction_v3` import (`transaction_v3_loaded = false`) or `Context`
  construction, zero `midclt` mutators, zero `systemctl` reload/restart actions,
  and zero file creation, deletion, `chmod`, or `chown` operations.
- **Zero lateral or external actions**: Zero contact to `pve1` or `dev`, and
  zero Git, PR, or YouTrack operations.
- **Zero private metadata persistence**: Raw SSH streams, private export paths
  or rows, and client IP/hostname strings were never persisted outside TrueNAS
  memory; only sanitized counts, predicates, and SHA-256 digests are recorded in
  `readonly-intent.json`, `readonly-response.json`, and `verdict.json`.
- **Predecessor immutability (`before.json == after.json`)**: All `10` pinned
  predecessor packages (`1063ap`, `1063ar`, `1063av`, `1063bg`, `1063bh`,
  `1063bi`, `1063bj`, `1063bm`, `1063bn`, `1063bo`) were verified before and
  after the observation with zero byte-level changes.

## In-Memory Retained-State and Live Continuity Verification

1. **In-memory seal and source-lock pinning**: Verified exact package seals and
   source/dependency locks in TrueNAS memory for `1063ap`
   (`ec2afc456b3af5b5bcdd246cc00b1df2063a424c1a7d6c9d07e96c071c9eee80`),
   `1063bg` (`1f1fbe215cbb3234ff218be6915602b9eae4f4f9c34b131de249cf0da49e7cfa`),
   `1063bi` (`a94d68410e96f33c1fdd3cc2c2c00d3e8d4d1a4666b8e08fb41c196b71c7439f`),
   and `1063bm` (`01f8d594ddef411e440205042e517538067076b25be142bcf3aad5aada58424d`,
   with `export_journal.py` =
   `2b440f504c1c2a22357175c1615557e0adb0f4b74fe874b804da850d22884d16` and
   `parent_export.py` =
   `17752b7f3fe6da7bbb6f935517454b8368ddcd532e7c883fffb85b06be558a0b`).
2. **Host, boot, and interpreter identity**: Verified unchanged `host_sha256`
   (`ecbb22111763b85067a23690ccc190e64e80e76fb07ea03d8d23dbe7c9d9b4f3`),
   `boot_sha256`
   (`7dbd35230166d5b6e13662d7863ebbe47cf5fc8c2285b1f0879f27a5f39880b8`), and
   `execution_identity()` digest
   (`b92dbe8b700983cbafc9026ec22dae880c15d5265513c7655f39e1d54aa5a628`).
3. **Protected root-private namespace verification (`O_RDONLY | O_NOFOLLOW`)**:
   Verified `0700`/`0600` root-owned records under
   `/var/lib/ra8ci-1063bm-826cda28155445038777314704c3567f`, including
   `stage.json` (`50a6190398aff05d0c5f4d5e3500c4555f95467e0560d2b180d6bc021bc07f29`),
   `runtime/review.json` (`e47c7817...`), `runtime/preflight.json`
   (`a164b7ed...`), `runtime/nfs-impact.json` (`21a02496...`),
   `runtime/approval.json` (`2d4649df...`), `runtime/receive-review.json`
   (`ceb59ccd...`), `runtime/apply-result.json` (`cef0f80f...`),
   `runtime/dataset-predecessor.json` (exact byte match to
   `ead10c43df029af9ec24068df957d6d543871223fd90338def1034532575bef6` and
   `/var/lib/ra8ci-1063as-29b9d0e5d4c641a6904760b08b270c2b/runtime/dataset-predecessor.json`),
   dual retained journals (`runtime/transaction` and `runtime/nfs-journal`),
   `runtime/receive` attempt records, and `runtime/export-receipt.json`
   (`handoff_sha256` =
   `4575bcf5b615ea50bc219f9090f7d19f016505e91cd16d49d014c8122751976a`,
   `receipt_sha256` =
   `fff6f80205310e0df508341fdbae6da65e6cd220b9bb7e4e9a0030b6fb3e327a`,
   `target_export_sha256` =
   `16bef4675b23afd7f73c7958c95c28a464d2c3110669ed25d1d760423de92019`,
   `target_guid` = `1827808907276753882`), passing
   `export_journal.verify_export_receipt` on the retained receipt bundle.
4. **Fresh live read-only observation (`EXACT_STRUCTURAL_CONTINUITY`)**:
   Collected fresh read-only `metadata_v3.snapshot(...)` and
   `nfs_probe.observe(...)` under a read-only clock/boot guard without lock or
   directory creation. Live `metadata_v3.structural(current_meta)` matched
   `metadata_v3.structural(export_bundle["fresh"])` byte-for-byte
   (`59dd19688bfac9e993f94c25319250910f2efc2ff07fb5a065dc8aceb53a4010`,
   `catalog_delta.classification = "UNCHANGED"`), and
   `export_journal.verify_export_receipt` passed directly on
   `(current_meta, current_nfs)`.
5. **Explicit target export and NFS service predicates**:
   - `/mnt/raid-z2/ra8ci-pgbackrest` is present in middleware `exports`
     (`meta_export_count = 7`, `target_export_sha256` =
     `16bef4675b23afd7f73c7958c95c28a464d2c3110669ed25d1d760423de92019`,
     `target_locked = false`, `target_guid = "1827808907276753882"`) and in
     active kernel/userland NFS exports (`active_export_count = 7`,
     `target_active_export_row_sha256` =
     `7489bb3d8c82f81242506981c45c1d8d8a0ead0ddcdf33c939f9dbfb7ab73fd1`,
     verified by `export_journal.verify_target_active_export`).
   - Available pool capacity is `17,682,978,294,736` bytes against the `15 TiB`
     (`16,492,674,416,640` bytes) post-reservation floor.
   - `nfs-server.service` is `RUNNING` (`ActiveState = "active"`,
     `SubState = "exited"`, `Result = "success"`, `ReloadResult = "success"`,
     `12` `nfsd` workers), with unchanged `InvocationID` digest
     (`f72480e0cf71c1c91aa3eca15fb63df6a2ffcf3cb5f8c0f7aa1f4c0d5a790ac3`),
     unchanged post-apply reload identity
     (`742cff6e62833c54197b7b93d94af49a9c2714d83a24e35b62cd8994f6290c04`), and
     all `3` baseline clients preserved and `"confirmed"` (`clients` digest =
     `78cdcd1fa60e7e33f4794e5996d9b2fc9e25beb6d018bd680951b2aaf92c967b`).

## Verdict and Scope Boundary

- **Postcheck Verdict**: `ACCEPT` (`PASS_INDEPENDENT_NFS_EXPORT_POSTCHECK`).
- **Authority & Topology**: `operation_authority = false`; `topology` remains
  `DESIGN_ONLY`. PVE NFS share mount/registration, DB-only backup repository CT
  provisioning, `pgBackRest` backup/restore protocol verification, and CI
  readiness remain downstream gates.
