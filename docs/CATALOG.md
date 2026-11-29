# Catalog maintenance

Edit the external task manifest in `catalog/tasks.json` and run
`just catalog-regen` to validate it and refresh its canonical SHA-256
in `catalog/sha256.txt`. The recipe uses the pinned BenchCI source from
`BENCHCI_SOURCE_DIR` or a sibling BenchCI clone. Set `RA8CI_ENGINE` to an
already built engine to validate against that binary.
The recipe refreshes the pin only after that engine reports the exact
digest of the external catalog it loaded.

## Reviewing a catalog change

The digest pin is the review boundary: a PR that changes `tasks.json` must
carry the `sha256.txt` re-pin in the same change, and the engine rejects a mismatched pin. A change is reviewed as:

1. Run `just catalog-regen` and read the checklist it prints: the task set
   added or removed against HEAD, every changed scope, tier, OS, deadline or
   board-policy row, and the `ra8ci:<tool>` programs the manifest names.
2. A task naming a new tool needs that tool registered in the engine's
   `reviewedToolPrograms` and gate dispatch in the same change; a removed
   task needs its runner leases and spool rows retired.
3. After review, the digest recorded on an attempt, a HIL claim or a local
   spool entry is how a row is reconciled against the binary that ran.

## Offline inputs for the Linux EIL worker

Prepare inputs on a trusted Linux machine before launching the isolated worker.
Use the reviewed Zig and Arm GNU distributions, the Just binary, and an unpacked
Zig package cache. Keep a package lock with one Zig package ID per line, including
the transitive packages from the firmware and its pinned emulator. The checked-in
lock covers firmware `283313a3fbbb` and emulator `93a7a724c116`. Review the lock
along with any change to these source revisions.

```sh
python3 scripts/dev/stage_eil_toolchain.py \
  --zig-root "$ZIG_ROOT" --arm-root "$ARM_ROOT" --just "$JUST_BINARY" \
  --package-cache "$ZIG_PACKAGE_CACHE" --package-lock catalog/eil-packages.txt \
  --checkout "$DISPOSABLE_FIRMWARE_CHECKOUT" "$STAGING_DIRECTORY"
```

The command prints the new bundle directory after Zig has verified each package
against its pin. It also checks the emulator gitlink and seeds the two checkout-local
package directories. Keep both seeds with the disposable checkout when transferring
it to the worker. Nested builds use the bundle's shared package directory through
the Zig launcher. The emulator uses its checkout-local directory for relative
dependencies.

Point `BENCHCI_AGENT_TOOLCHAIN_DIR` at the bundle on the worker when launching a
BenchCI reservation agent with isolation enabled. Install the bundle with read
and search access for the dedicated worker account. The worker image supplies
Bubblewrap, CMake, Make, Ninja, Bash, Python, and the standard Linux build utilities.
Keep the worker TLS key outside the bundle and checkout. Remove the disposable
checkout and bundle when the run ends.

## Zig packages for a disposable emulator checkout

On Linux or Windows, seed the workspace with the reviewed packages before
launching the task. The package lock covers the emulator root build graph at
`93a7a724c116` and `f7828e284f0a`. Review the lock with source changes.

```powershell
python scripts/dev/stage_eil_toolchain.py --zig-root $ZigRoot `
  --package-cache $ZigPackageCache --package-lock catalog/emulator-packages.txt `
  --emulator-checkout $EmulatorCheckout --emulator-commit $Commit `
  $StagingDirectory
```

Use the installed Zig distribution and an unpacked package cache. The command
verifies the checkout commit and every package ID before creating `zig-pkg`.
It refuses an existing seed. The printed directory contains the verified package
bundle for transfer, and the seeded checkout is ready for the Zig build steps.
Keep both in disposable staging and remove them after qualification.
