# Live NFS export execution result (`1063bo`)

The exact independently accepted `1063bm-nfs-export-transaction` export wrapper
(`01f8d594ddef411e440205042e517538067076b25be142bcf3aad5aada58424d`, accepted by
`1063bn` seal `89975112f618b6807d67018ad1fb1fab8cc5f58ef0e0af7b49ad1b55dd2f2adb`),
composed with `1063ap` (`ec2afc45...`), `1063bi` (`a94d6841...`), and `1063bg`
(`1f1fbe21...`), completed separate one-shot `stage`, `preflight`, `apply`, and
`receive` SSH invocations on TrueNAS during the user-confirmed development-hours
window. All four invocations returned normal typed `ra8ci-1063bm-response-v1`
results (`transport_returncode = 0`, `validated = True`) with verified contract,
namespace (`826cda28155445038777314704c3567f`), dataset predecessor namespace
(`29b9d0e5d4c641a6904760b08b270c2b`), package/source/host/boot/execution hashes.
No reconnect, retry, or replay occurred.

- **Preflight (`PREFLIGHT_PASS_NO_EXECUTION_AUTHORITY`)**: Qualified dataset
  predecessor handoff (`ead10c43df029af9ec24068df957d6d543871223fd90338def1034532575bef6`)
  under `UNRELATED_SNAPSHOT_CATALOG_CHANGED` (`17` added, `17` removed, `0`
  replaced across `4` unrelated clock parents), verified `17,682,978,294,736`
  available bytes against the `15 TiB` post-reservation floor, and captured
  baseline read-only NFS evidence (`6` active exports, `3` established client
  records, `12` `nfsd` workers).
- **Apply (`POSTCHECK_PASS_RECEIVE_PENDING`)**: Consumed fresh short-lived
  `ra8ci-1063bm-apply-v1` and `ra8ci-1063ap-nfs-impact-v4`
  (`sharing.nfs.create:shared-nfs-server-reload-only`) decisions once, created
  the exact `/mnt/raid-z2/ra8ci-pgbackrest` export restricted to `10.0.10.2`
  (`sec=sys`, `rw`, `root_squash`, `anonuid=65534`, `anongid=65534`, `sync`,
  `no_subtree_check`), and verified `nfs-server.service` reload completion
  (`ExecReload` `exportfs -r` exit `0`) with unchanged service `InvocationID`,
  `7` active exports (`target_export_sha256` =
  `16bef4675b23afd7f73c7958c95c28a464d2c3110669ed25d1d760423de92019`), and all
  `3` existing client identities preserved.
- **Receive (`EXPORT_PARENT_RECEIVED`)**: Consumed a separate short-lived
  `ra8ci-1063bm-receive-v1` decision once, verified dual-journal lineage and
  fresh metadata/NFS continuity (`7` active exports, `3` clients, unchanged
  dataset GUID `1827808907276753882`), and committed the root-private self-sufficient
  `export-receipt.json` (`handoff_sha256` =
  `4575bcf5b615ea50bc219f9090f7d19f016505e91cd16d49d014c8122751976a`,
  `receipt_sha256` =
  `fff6f80205310e0df508341fdbae6da65e6cd220b9bb7e4e9a0030b6fb3e327a`).

`scope.json` and per-phase `*-intent.json` / `*-response.json` files retain only
sanitized public bindings and digests; raw SSH streams and private NAS metadata
were never persisted. `controller-source.json` records the local transport
script separately from reviewed wrapper code. Next verification gate: an
independent read-only postcheck on TrueNAS (`1063bp`), followed by PVE mount and
separate DB-only backup repository CT provisioning (`topology` remains
`DESIGN_ONLY` in this milestone).
