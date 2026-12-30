# Golden VM Image Factory & Canary Promotion (`RA8CI-349`..`RA8CI-353`)

Single pinned toolchain manifest, non-disruptive candidate rebuild workflow,
1-VM-per-tier canary smoke gate, zero-downtime rollout/rollback procedure, and
stale-image garbage collection across all four compute tiers (see
[`CI_FLEET.md`](CI_FLEET.md#1-multi-tier-compute-hierarchy)).

## 1. Single Pinned Toolchain Manifest

All Linux and Windows golden image builders consume and verify against one
canonical manifest: [`infra/images/manifest.json`](../infra/images/manifest.json).

- **Toolchain parity gate:** [`infra/images/manifest_check.py`](../infra/images/manifest_check.py)
  verifies SHA-256 format validity and cross-checks exact version/checksum parity
  across:
  - [`scripts/dev/uv_release.json`](../scripts/dev/uv_release.json) and [`infra/ansible/roles/hil_bench/defaults/main.yml`](../infra/ansible/roles/hil_bench/defaults/main.yml)
  - Linux `qemu-system-misc` / `qemu-system-riscv32` parity across all four Linux tiers (for `multiarch-ports` RV32IMC smoke)
  - Azure Linux & Windows builders ([`infra/azure/images/setup_linux_image.sh`](../infra/azure/images/setup_linux_image.sh), [`infra/azure/images/setup_windows_image.ps1`](../infra/azure/images/setup_windows_image.ps1))
  - GCP Spot Linux builder ([`infra/gcp/images/setup_linux_image.sh`](../infra/gcp/images/setup_linux_image.sh))
  - Hyper-V Debian 12 builder ([`infra/hyperv/bake-ci-toolchain.sh`](../infra/hyperv/bake-ci-toolchain.sh))
  - Proxmox templates ([`scripts/dev/bake_proxmox_lab_template.sh`](../scripts/dev/bake_proxmox_lab_template.sh), [`scripts/dev/prepare_proxmox_lab_windows_template.sh`](../scripts/dev/prepare_proxmox_lab_windows_template.sh))

```sh
python3 -B infra/images/manifest_check.py --selftest
python3 -B infra/images/manifest_check.py
python3 -B infra/images/manifest_check.py --print-env
```

## 2. Non-Disruptive Candidate Rebuilds

Candidate rebuilds NEVER overwrite promoted image pointers used by live runner
pools:

- **Azure Compute Gallery:** [`infra/azure/images/build_linux_image.sh`](../infra/azure/images/build_linux_image.sh)
  and [`infra/azure/images/build_windows_image.sh`](../infra/azure/images/build_windows_image.sh)
  accept `--candidate`, publishing with `--exclude-from-latest true` and tags
  `channel=candidate,manifest_digest=<12-hex>`.
- **GCP Compute Engine:** [`infra/gcp/images/build_linux_image.sh`](../infra/gcp/images/build_linux_image.sh)
  accepts `--candidate`, capturing a timestamped image without attaching it to
  the live `ra8ci-linux-ubuntu2404` family until promotion.
- **Proxmox VE:** Candidate templates are baked into staging VMIDs (`9091` Linux,
  `9092` Windows) while live pools continue cloning protected templates `9001`
  and `9012`.
- **Hyper-V:** Candidate `.vhdx` parents are baked to a timestamped
  `.cand-<stamp>.vhdx` path while live runners stay on ReadOnly
  `D:\Hyper-V\Templates\ra8-debian12-base.vhdx`.

Plan or execute candidate rebuilds on pin drift or scheduled cadence via
[`infra/images/rebuild_candidates.py`](../infra/images/rebuild_candidates.py):

```sh
python3 -B infra/images/rebuild_candidates.py --selftest
python3 -B infra/images/rebuild_candidates.py --trigger scheduled --force \
  --hyperv-ssh-host <windows-host> --receipt-out /tmp/rebuild-receipt.json
python3 -B infra/images/rebuild_candidates.py --trigger pin-change --apply \
  --hyperv-ssh-host <windows-host> --receipt-out /tmp/rebuild-receipt.json
```

## 3. Automated 1-VM-per-Tier Canary Smoke Gate

Before any candidate image is promoted, [`infra/images/canary_gate.py`](../infra/images/canary_gate.py)
boots **one disposable candidate VM per tier** (tagged `managed-by=ra8-ci`,
`purpose=image-canary`, `channel=candidate`), verifies `/etc/ra8-ci-template-manifest.json`
(or Windows toolchain binaries), executes `ra8-firmware` and `ra8-emulator`
smoke checks, and destroys every canary VM inside a guaranteed cleanup block.

Promotion is **all-or-nothing**: if any tier fails smoke verification or leaks a
canary resource, promotion is blocked across all tiers.

```sh
python3 -B infra/images/canary_gate.py --selftest
python3 -B infra/images/canary_gate.py --apply \
  --receipt-in /tmp/rebuild-receipt.json \
  --azure-rg rg-ra8ci-images \
  --gcp-project <gcp-project-id> --gcp-zone us-central1-a \
  --proxmox-ssh-host pve --hyperv-ssh-host <windows-host> \
  --repo-smoke --receipt-out /tmp/canary-receipt.json
```

Pass `--hil-upload-host <hostname-or-ip>` (or set `RA8_CI_HIL_UPLOAD_HOST`) to
include the synthetic TLS reachability probe from GCP Linux canaries to the HIL
artifact upload endpoint.

## 4. Zero-Downtime Rollout & Rollback Procedure

### Rollout (After Canary Gate Passes)

1. **Azure:** Clear `excludeFromLatest` and tag `channel=promoted` on the
   candidate gallery version, then update `gallery_image_id` in the controller
   config and reload `ra8ci-plane`. In-flight VMs finish on their existing
   ephemeral `NvmeDisk`; new jobs immediately pick up the promoted version.
2. **GCP Spot:** Create/promote the image into `family=ra8ci-linux-ubuntu2404`
   with label `channel=promoted`. Existing Spot VMs run to completion; new
   overflow VMs resolve the updated family automatically.
3. **Proxmox:** Drain new clones briefly or swap the template pointer (`9001` /
   `9012`) after copying/renaming the verified staging template; already-running
   clones remain unaffected.
4. **Hyper-V:** Verify the `.sha256` sidecar, clear ReadOnly on the retired
   backup slot, rotate `ra8-debian12-base.vhdx` -> `.prev-<stamp>.vhdx` and the
   canary-verified `.cand-<stamp>.vhdx` -> `ra8-debian12-base.vhdx` (`ReadOnly`),
   then update `template_sha256` in controller config.

### Instant Rollback

Because the last **2 promoted generations** per `(tier, os)` are retained:

1. **Azure:** Point `gallery_image_id` back to the prior promoted version
   (`0.1.<N-1>`) or mark the bad version `excludeFromLatest=true` (`channel=rolled-back`).
2. **GCP:** Deprecate the bad image in `ra8ci-linux-ubuntu2404` (`gcloud compute images deprecate --state=OBSOLETE`) or recreate/activate the prior promoted image in the family.
3. **Proxmox:** Re-point controller `template_id` to the retained previous
   generation template ID (or restore template protection on the prior generation).
4. **Hyper-V:** Swap `ra8-debian12-base.vhdx` back to the retained `.prev-<stamp>.vhdx`
   parent and restore its `.sha256` hash in controller config.

## 5. Stale-Image Garbage Collection (`keep=2`)

[`infra/images/gc_images.py`](../infra/images/gc_images.py) enforces retention
per `(tier, os)` bucket across live cloud tiers (**Azure** and **GCP**; Proxmox
and Hyper-V template retention is currently managed manually):

- Always keeps the **last 2 promoted generations** (`retention.keep_promoted_generations: 2`).
- Never deletes any image marked `pinned=true` or `in_use=true` (detected from
  live cloud VM/instance references plus any JSON controller configs passed via
  `--config-dir`).
- Reaps unpinned candidate images older than `retention.candidate_max_age_hours` (`24h`).
- Fails loudly on missing `az`/`gcloud` binaries or non-zero CLI/auth exits.
- Defaults to dry-run (scanning `azure` when `--gcp-project` is omitted); pass
  `--gcp-project <id>` to include `gcp` and `--apply` to delete.

```sh
python3 -B infra/images/gc_images.py --selftest
python3 -B infra/images/gc_images.py --tier azure --config-dir /etc/ra8-ci
python3 -B infra/images/gc_images.py --tier azure --tier gcp --gcp-project <gcp-project-id> --config-dir /etc/ra8-ci --apply
```
