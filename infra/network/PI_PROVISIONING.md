# infra/network/PI_PROVISIONING.md -- provisioning a Raspberry Pi on the bench

Headless provisioning notes for bringing up a fresh Raspberry Pi on the bench
network (for bench network tooling see [README.md](README.md)). Confirmed
against **`2026-06-18-raspios-arm64-lite`** (Raspberry Pi OS, Debian 13
"trixie", arm64, Lite).

## Debian 13 ("trixie") Boot-Partition Checklist & Gotchas

Before first boot, populate the boot (FAT) partition with all six files:

| File | Required Content & Gotcha |
|---|---|
| `config.txt` | Add `enable_uart=1`. `cmdline.txt` already sets `console=serial0,115200`, but UART stays completely silent without `enable_uart=1`. |
| `ssh` | Empty flag file. `ssh.service` ships disabled; `sshswitch.service` consumes this file on boot to enable `sshd` (writing `authorized_keys` via cloud-init does not enable it). |
| `userconf.txt` | Single line `username:sha512-hash` (e.g., `echo -n 'password' | openssl passwd -6 -stdin`). cloud-init `users:` silently creates no account on this image even while `hostname`/`packages` apply. |
| `user-data` | cloud-init `hostname`, `packages`, and SSH keys (not account creation; older Pi Imager `custom.toml` is silently ignored). |
| `network-config` | cloud-init network config -- applied **on first boot only**. Bumping `instance_id` re-runs `user-data` modules but never re-renders `network-config` (re-flash or edit live if wrong). |
| `meta-data` | cloud-init metadata (may be empty or carry `instance_id`). |

## Ubuntu 24.04 ("noble") arm64 & Zero-Touch Reprovisioning (`hil_bench`)

Live bench hosts running **Ubuntu 24.04 LTS (`noble`, arm64)** differ in a few
boot and network details:

- Enable UART0 in `/boot/firmware/config.txt` with `dtoverlay=uart0` instead of
  only `enable_uart=1`.
- NetworkManager + Netplan manage `wlan0` and the board-facing wired NIC
  (`eth0` or USB Ethernet dongle `enx...`). Set `hil_bench_eth_disable_nm_ipv4: true`
  so NetworkManager does not hold a persistent IPv4 address (such as
  `10.42.0.1/24` shared mode) on the board NIC, allowing `ra8-hil-privileged net-prepare`
  to manage the isolated bench test address cleanly. USB Ethernet dongles
  without a PTP hardware clock (`ethtool -T` reports `PTP Hardware Clock: none`)
  set `phc_index: null` in `fleet.yml` and `/etc/ra8-hil-privileged-policy.json`
  (still pinned to physical `/sys/devices/...` and permanent MAC, rejecting
  `/sys/devices/virtual/`).
- Join the tailnet (`tailscaled`) before converging `hil_bench` so the route
  guard keeps local bench subnets ahead of rule `5270`.
- Stage `ra8_probe` (`/usr/local/bin/ra8_probe`, or pass
  `hil_bench_ra8_probe_binary_src` + `hil_bench_ra8_probe_binary_sha256` to
  Ansible; zero SEGGER software binaries required) plus non-apt vendor packages
  (`box64` + Renesas Flash Programmer `rfp-cli`, `ra8_emulator`, WaveForms
  `.deb` for `ad2_tools`) and out-of-tree secrets/certs (`/etc/ra8-ci/tapo.env`,
  board-agent mTLS certs/keys, neutral signing key, `hil_bench_runner_*`).
- Converge with `just infra::apply star` -- provisions `/usr/local/bin/ra8-ci`,
  `/etc/udev/rules.d/99-uhubctl.rules`, multi-board `ra8-ci-board-agent*` units
  with `/etc/ra8-ci/deployment.yml`, `/usr/local/libexec/ra8-hil-board-power-cycle`
  + sudoers for automated POR recovery, and `ra8-ci-hil-runner.service`.
