# GCP Compute Engine Runner Images

Pre-baked Ubuntu 24.04 LTS (`noble`) GCE VM images for ephemeral `ra8-ci`
GitHub Actions Spot runners on Google Cloud Platform, published into image
family `ra8ci-linux-ubuntu2404` (`ra8ci-linux-ubuntu2404-vYYYYMMDD`).

## Image Family & Builder Defaults

| Property | Value |
|---|---|
| Image Family | `ra8ci-linux-ubuntu2404` |
| Image Naming | `ra8ci-linux-ubuntu2404-vYYYYMMDD` |
| Base Image | `ubuntu-os-cloud` / `ubuntu-2404-lts-amd64` (Ubuntu 24.04 LTS) |
| Builder Region / Zone | `us-central1` / `us-central1-a` |
| Builder Machine Type | `c3d-standard-4` (`SPOT`, `DELETE` on termination, `max-run-duration=90m`) |
| Boot Disk | `40 GB` `pd-balanced` (`--boot-disk-auto-delete`) |

## Pre-baked Guest Layout (`setup_linux_image.sh`)

Installs the manifest-pinned Linux toolchain (see
[`infra/images/manifest.json`](../../images/manifest.json) and
[`docs/IMAGE_FACTORY.md`](../../../docs/IMAGE_FACTORY.md)), GitHub Actions
Runner (`/opt/ra8-ci-runner`), OpenSSH + passwordless sudo for `ra8ci`,
`systemd-resolved` (`1.1.1.1`, `1.0.0.1`), disabled `apt-daily*` /
`unattended-upgrades`, rootless Podman, `ZIG_GLOBAL_CACHE_DIR`
(`/home/ra8ci/.cache/zig`), and `tailscale` (disabled by default), then
generalizes the guest for GCE image capture. Reference cloud-init template:
`cloud-init-linux.cfg`.

## Building & Capturing

`build_linux_image.sh` enforces a pre-flight `billingEnabled == True` check,
launches an ephemeral Spot builder VM (`--provisioning-model=SPOT
--instance-termination-action=DELETE --max-run-duration=90m
--boot-disk-auto-delete`), runs `setup_linux_image.sh`, stops and captures
`ra8ci-linux-ubuntu2404-vYYYYMMDD` in family `ra8ci-linux-ubuntu2404` (or an
unattached candidate with `--candidate`), and **always deletes** the builder VM
and boot disk via an `EXIT`/`INT`/`TERM` trap.

```bash
./infra/gcp/images/build_linux_image.sh --project ra8-ci-burst-example
```
