#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Provision an Ubuntu 24.04 LTS Gen2 Azure builder VM with the full RA8 CI
# toolchain and prepare it for Azure Compute Gallery capture (generalized).

set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

ARM_GCC_RELEASE="${ARM_GCC_RELEASE:-15.2.rel1}"
ARM_GCC_SHA256="${ARM_GCC_SHA256:-597893282ac8c6ab1a4073977f2362990184599643b4c5ee34870a8215783a16}"
LLVM_VERSION="${LLVM_VERSION:-22}"
ZIG_VERSION="${ZIG_VERSION:-0.17.0}"
ZIG_SHA256="${ZIG_SHA256:-1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026}"
GO_VERSION="${GO_VERSION:-1.27.1}"
GO_SHA256="${GO_SHA256:-63d339f0da5ab53635a56f2490a7984dfe12dfcff22ad749f63edaf590168445}"
RUST_VERSION="${RUST_VERSION:-1.89.0}"
RUST_TARGET="${RUST_TARGET:-thumbv8m.main-none-eabihf}"
JUST_VERSION="${JUST_VERSION:-1.58.0}"
JUST_SHA256="${JUST_SHA256:-4a5cc2f53e6f0f8c59092a6cc38291eb729d46a7dd95d3ae582008881b84931d}"
SHELLCHECK_VERSION="${SHELLCHECK_VERSION:-0.11.0}"
SHELLCHECK_SHA256="${SHELLCHECK_SHA256:-8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198}"
SHFMT_VERSION="${SHFMT_VERSION:-3.13.1}"
SHFMT_SHA256="${SHFMT_SHA256:-fb096c5d1ac6beabbdbaa2874d025badb03ee07929f0c9ff67563ce8c75398b1}"
UV_VERSION="${UV_VERSION:-0.12.5}"
UV_SHA256="${UV_SHA256:-68a509da24b06b4223a1c0175fb5eb5bc79342b76cbeff0cfe51ac3f5b17b6b2}"
GH_RUNNER_VERSION="${GH_RUNNER_VERSION:-2.336.0}"
GH_RUNNER_SHA256="${GH_RUNNER_SHA256:-04cf0be1aff4c3ec3554466c39124ca250e3effd8873bb7e8d68535aa9505d5d}"

GUEST_USER="ra8ci"
SKIP_GENERALIZE="0"
PRINT_VERSIONS="0"

log() {
  printf '[setup_linux_image] %s\n' "$*" >&2
}

usage() {
  cat <<'EOF'
Usage: setup_linux_image.sh [--guest-user USER] [--skip-generalize] [--print-versions]
EOF
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --guest-user)
        if [ "$#" -lt 2 ]; then
          log "missing value for --guest-user"
          exit 2
        fi
        GUEST_USER="$2"
        shift 2
        ;;
      --skip-generalize)
        SKIP_GENERALIZE="1"
        shift
        ;;
      --print-versions)
        PRINT_VERSIONS="1"
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        log "unknown argument: $1"
        usage >&2
        exit 2
        ;;
    esac
  done

  if ! printf '%s' "${GUEST_USER}" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$'; then
    log "invalid --guest-user: ${GUEST_USER}"
    exit 2
  fi
}

print_pinned_versions() {
  cat <<EOF
{
  "arm_gcc": "${ARM_GCC_RELEASE}",
  "arm_gcc_compat_symlink": "/opt/arm-gnu-toolchain-13.3",
  "llvm": "${LLVM_VERSION}",
  "zig": "${ZIG_VERSION}",
  "go": "${GO_VERSION}",
  "rust": "${RUST_VERSION}",
  "rust_target": "${RUST_TARGET}",
  "just": "${JUST_VERSION}",
  "shellcheck": "${SHELLCHECK_VERSION}",
  "shfmt": "${SHFMT_VERSION}",
  "uv": "${UV_VERSION}",
  "gh_runner": "${GH_RUNNER_VERSION}",
  "guest_user": "${GUEST_USER}"
}
EOF
}

wait_for_apt_locks() {
  if command -v cloud-init >/dev/null 2>&1; then
    cloud-init status --wait >/dev/null 2>&1 || true
  fi
  systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
  systemctl stop apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true

  if command -v fuser >/dev/null 2>&1; then
    local attempts=0
    while fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/cache/apt/archives/lock >/dev/null 2>&1; do
      attempts=$((attempts + 1))
      if [ "${attempts}" -ge 60 ]; then
        log "timed out waiting for dpkg locks"
        exit 1
      fi
      sleep 5
    done
  fi
  dpkg --configure -a
}

configure_system_defaults() {
  mkdir -p /etc/systemd/resolved.conf.d
  cat >/etc/systemd/resolved.conf.d/lab-dns.conf <<'DNSCONF'
[Resolve]
DNS=1.1.1.1 1.0.0.1
DNSCONF
  chmod 0644 /etc/systemd/resolved.conf.d/lab-dns.conf
  systemctl restart systemd-resolved

  mkdir -p /etc/apt/apt.conf.d
  cat >/etc/apt/apt.conf.d/99ra8-timeouts <<'APTCONF'
Acquire::ForceIPv4 "true";
Acquire::http::Timeout "15";
Acquire::Retries "3";
APTCONF
  chmod 0644 /etc/apt/apt.conf.d/99ra8-timeouts

  mkdir -p /etc/sudoers.d
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "${GUEST_USER}" >/etc/sudoers.d/90-ra8ci-nopasswd
  chmod 0440 /etc/sudoers.d/90-ra8ci-nopasswd
}

install_apt_packages() {
  log "updating apt package index and installing base + build packages"
  apt-get -o DPkg::Lock::Timeout=120 update

  local icu_pkg="libicu74"
  if apt-cache show libicu72 >/dev/null 2>&1; then
    icu_pkg="libicu72"
  fi

  apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends \
    acl \
    bison \
    build-essential \
    ca-certificates \
    catatonit \
    ccache \
    cloud-guest-utils \
    cmake \
    curl \
    dbus-user-session \
    dfu-util \
    flex \
    fuse-overlayfs \
    gdb-multiarch \
    git \
    git-lfs \
    gnupg \
    gperf \
    graphviz \
    jq \
    "${icu_pkg}" \
    libcurl4-openssl-dev \
    libffi-dev \
    libfribidi0 \
    libharfbuzz0b \
    libkrb5-3 \
    liblttng-ust1 \
    libssl-dev \
    libssl3 \
    libusb-1.0-0 \
    locales \
    ninja-build \
    openssh-client \
    openssh-server \
    openssl \
    pkg-config \
    podman \
    poppler-utils \
    psmisc \
    python3 \
    python3-full \
    python3-pip \
    python3-venv \
    qemu-system-misc \
    slirp4netns \
    sudo \
    tar \
    tree \
    uidmap \
    unzip \
    wget \
    xz-utils \
    zip \
    zlib1g \
    zstd

  sed -i '/en_US.UTF-8/s/^# //' /etc/locale.gen
  locale-gen en_US.UTF-8
  git lfs install --system
}

configure_rootless_podman() {
  log "configuring rootless podman defaults"
  touch /etc/subuid /etc/subgid
  if ! grep -q "^${GUEST_USER}:" /etc/subuid; then
    printf '%s:100000:65536\n' "${GUEST_USER}" >>/etc/subuid
  fi
  if ! grep -q "^${GUEST_USER}:" /etc/subgid; then
    printf '%s:100000:65536\n' "${GUEST_USER}" >>/etc/subgid
  fi

  mkdir -p /etc/systemd/system/user@.service.d
  cat >/etc/systemd/system/user@.service.d/delegate.conf <<'DELEGATE'
[Service]
Delegate=yes
DELEGATE
  chmod 0644 /etc/systemd/system/user@.service.d/delegate.conf

  mkdir -p /etc/containers
  cat >/etc/containers/containers.conf <<'CCONF'
[containers]
[engine]
cgroup_manager = "systemd"
events_logger = "file"
CCONF
  cat >/etc/containers/storage.conf <<'SCONF'
[storage]
driver = "overlay"
runroot = "/run/containers/storage"
graphroot = "/var/lib/containers/storage"
rootless_storage_path = "$HOME/.local/share/containers/storage"

[storage.options.overlay]
mount_program = "/usr/bin/fuse-overlayfs"
SCONF
  chmod 0644 /etc/containers/containers.conf /etc/containers/storage.conf
}

install_llvm() {
  log "installing LLVM ${LLVM_VERSION} toolchain from apt.llvm.org"
  local keyring="/usr/share/keyrings/llvm-snapshot.gpg"
  local tmp_key="/tmp/llvm-snapshot.gpg.key"
  local list_file="/etc/apt/sources.list.d/llvm-toolchain-noble-${LLVM_VERSION}.list"

  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://apt.llvm.org/llvm-snapshot.gpg.key" \
    -o "${tmp_key}"
  mkdir -p /usr/share/keyrings
  rm -f "${keyring}"
  gpg --batch --dearmor -o "${keyring}" "${tmp_key}"
  chmod 0644 "${keyring}"
  rm -f "${tmp_key}"

  printf 'deb [signed-by=%s] http://apt.llvm.org/noble/ llvm-toolchain-noble-%s main\n' \
    "${keyring}" "${LLVM_VERSION}" >"${list_file}"
  chmod 0644 "${list_file}"

  apt-get -o DPkg::Lock::Timeout=120 update
  apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends \
    "clang-${LLVM_VERSION}" \
    "clang-format-${LLVM_VERSION}" \
    "lld-${LLVM_VERSION}"

  ln -sfn "/usr/bin/clang-${LLVM_VERSION}" /usr/bin/clang
  ln -sfn "/usr/bin/clang++-${LLVM_VERSION}" /usr/bin/clang++
  ln -sfn "/usr/bin/clang-format-${LLVM_VERSION}" /usr/bin/clang-format
  ln -sfn "/usr/bin/lld-${LLVM_VERSION}" /usr/bin/lld
  ln -sfn "/usr/bin/ld.lld-${LLVM_VERSION}" /usr/bin/ld.lld
}

install_arm_toolchain() {
  log "installing Arm GNU Toolchain ${ARM_GCC_RELEASE}"
  local tmp_arc="/tmp/arm-gnu-toolchain.tar.xz"
  local url="https://developer.arm.com/-/media/Files/downloads/gnu/${ARM_GCC_RELEASE}/binrel/arm-gnu-toolchain-${ARM_GCC_RELEASE}-x86_64-arm-none-eabi.tar.xz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 "${url}" -o "${tmp_arc}"
  printf '%s  %s\n' "${ARM_GCC_SHA256}" "${tmp_arc}" | sha256sum -c -
  rm -rf /opt/arm-gnu-toolchain-15.2 /opt/arm-gnu-toolchain-13.3
  mkdir -p /opt/arm-gnu-toolchain-15.2
  tar -xf "${tmp_arc}" -C /opt/arm-gnu-toolchain-15.2 --strip-components=1
  rm -f "${tmp_arc}"
  ln -s /opt/arm-gnu-toolchain-15.2 /opt/arm-gnu-toolchain-13.3
  local bin
  for bin in /opt/arm-gnu-toolchain-15.2/bin/arm-none-eabi-*; do
    ln -sf "${bin}" "/usr/local/bin/$(basename "${bin}")"
  done
  /opt/arm-gnu-toolchain-15.2/bin/arm-none-eabi-gcc -dumpfullversion
}

install_zig() {
  log "installing Zig ${ZIG_VERSION}"
  local tmp_arc="/tmp/zig.tar.xz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://ziglang.org/download/${ZIG_VERSION}/zig-x86_64-linux-${ZIG_VERSION}.tar.xz" -o "${tmp_arc}"
  printf '%s  %s\n' "${ZIG_SHA256}" "${tmp_arc}" | sha256sum -c -
  rm -rf /usr/local/zig
  mkdir -p /usr/local/zig
  tar -xf "${tmp_arc}" --strip-components=1 -C /usr/local/zig
  rm -f "${tmp_arc}"
  ln -sf /usr/local/zig/zig /usr/local/bin/zig
  test "$(/usr/local/bin/zig version)" = "${ZIG_VERSION}"
}

bake_zig_seed_cache() {
  local seed_dir="/opt/ra8/zig-seed-cache"
  local workdir
  workdir="$(mktemp -d)"
  log "baking Layer-0 Zig seed cache into ${seed_dir}"
  mkdir -p "${seed_dir}"
  chmod 0755 "${seed_dir}"

  cat >"${workdir}/host_seed.zig" <<'ZIGSEEDEOF'
const std = @import("std");
pub fn main() void {
    var buf: [32]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "seed-{d}", .{@as(u32, 1)}) catch return;
    std.mem.doNotOptimizeAway(msg.ptr);
}
ZIGSEEDEOF

  cat >"${workdir}/arm_seed.zig" <<'ZIGSEEDEOF'
export fn _start() callconv(.c) noreturn {
    var x: u64 = 123456789;
    var y: u64 = 7;
    const z: u64 = x / y;
    const w: f32 = @floatFromInt(z);
    while (w >= 0.0) {}
    unreachable;
}
ZIGSEEDEOF

  ZIG_GLOBAL_CACHE_DIR="${seed_dir}" ZIG_LOCAL_CACHE_DIR="${workdir}/local-host" \
    /usr/local/bin/zig build-exe "${workdir}/host_seed.zig" \
    -target x86_64-linux-gnu -mcpu=baseline -OReleaseSafe \
    -femit-bin="${workdir}/host_seed"

  local cpu
  for cpu in cortex_m85 cortex_m33; do
    ZIG_GLOBAL_CACHE_DIR="${seed_dir}" ZIG_LOCAL_CACHE_DIR="${workdir}/local-${cpu}" \
      /usr/local/bin/zig build-obj "${workdir}/arm_seed.zig" \
      -target thumb-freestanding-eabihf "-mcpu=${cpu}" -OReleaseSafe \
      -femit-bin="${workdir}/arm_${cpu}.o"
  done

  rm -rf "${workdir}" "${seed_dir}/tmp" "${seed_dir}/.tmp"
  find "${seed_dir}" -type f \( -name '*.lock' -o -name '.tmp*' \) -delete
  chmod -R a+rX "${seed_dir}"
}

install_go() {
  log "installing Go ${GO_VERSION}"
  local tmp_arc="/tmp/go.tar.gz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o "${tmp_arc}"
  printf '%s  %s\n' "${GO_SHA256}" "${tmp_arc}" | sha256sum -c -
  rm -rf /usr/local/go
  tar -xzf "${tmp_arc}" -C /usr/local
  rm -f "${tmp_arc}"
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
  ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
  test "$(/usr/local/bin/go version | awk '{print $3}')" = "go${GO_VERSION}"
}

install_rust() {
  log "installing Rust ${RUST_VERSION} with rust-docs and ${RUST_TARGET}"
  export RUSTUP_HOME=/usr/local/rustup
  export CARGO_HOME=/usr/local/cargo
  rm -rf "${RUSTUP_HOME}" "${CARGO_HOME}"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal \
    --default-toolchain "${RUST_VERSION}" \
    --component rust-docs \
    --component rustfmt \
    --component clippy \
    --target "${RUST_TARGET}"
  chmod -R a+rX "${RUSTUP_HOME}" "${CARGO_HOME}"
  local tc_bin="${RUSTUP_HOME}/toolchains/${RUST_VERSION}-x86_64-unknown-linux-gnu/bin"
  local tool
  for tool in cargo rustc rustdoc rustfmt cargo-fmt cargo-clippy clippy-driver; do
    if [ -x "${tc_bin}/${tool}" ]; then
      ln -sf "${tc_bin}/${tool}" "/usr/local/bin/${tool}"
    fi
  done
  /usr/local/bin/cargo --version | grep -q "^cargo ${RUST_VERSION} "
  "${tc_bin}/rustdoc" --version >/dev/null
  test -d "${RUSTUP_HOME}/toolchains/${RUST_VERSION}-x86_64-unknown-linux-gnu/lib/rustlib/${RUST_TARGET}"
}

install_cli_tools() {
  log "installing just, shellcheck, shfmt, and uv"
  local tmp_just="/tmp/just.tar.gz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://github.com/casey/just/releases/download/${JUST_VERSION}/just-${JUST_VERSION}-x86_64-unknown-linux-musl.tar.gz" \
    -o "${tmp_just}"
  printf '%s  %s\n' "${JUST_SHA256}" "${tmp_just}" | sha256sum -c -
  mkdir -p /tmp/just-extract
  tar -xzf "${tmp_just}" -C /tmp/just-extract just
  install -m 0755 /tmp/just-extract/just /usr/local/bin/just
  rm -rf /tmp/just-extract "${tmp_just}"

  local tmp_sc="/tmp/shellcheck.tar.xz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz" \
    -o "${tmp_sc}"
  printf '%s  %s\n' "${SHELLCHECK_SHA256}" "${tmp_sc}" | sha256sum -c -
  mkdir -p /tmp/sc-extract
  tar -xJf "${tmp_sc}" -C /tmp/sc-extract --strip-components=1 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck"
  install -m 0755 /tmp/sc-extract/shellcheck /usr/local/bin/shellcheck
  rm -rf /tmp/sc-extract "${tmp_sc}"

  local tmp_shfmt="/tmp/shfmt"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://github.com/mvdan/sh/releases/download/v${SHFMT_VERSION}/shfmt_v${SHFMT_VERSION}_linux_amd64" \
    -o "${tmp_shfmt}"
  printf '%s  %s\n' "${SHFMT_SHA256}" "${tmp_shfmt}" | sha256sum -c -
  install -m 0755 "${tmp_shfmt}" /usr/local/bin/shfmt
  rm -f "${tmp_shfmt}"

  local tmp_uv="/tmp/uv.tar.gz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/uv-x86_64-unknown-linux-gnu.tar.gz" \
    -o "${tmp_uv}"
  printf '%s  %s\n' "${UV_SHA256}" "${tmp_uv}" | sha256sum -c -
  mkdir -p /tmp/uv-extract
  tar -xzf "${tmp_uv}" -C /tmp/uv-extract --strip-components=1
  install -m 0755 /tmp/uv-extract/uv /usr/local/bin/uv
  install -m 0755 /tmp/uv-extract/uvx /usr/local/bin/uvx
  rm -rf /tmp/uv-extract "${tmp_uv}"

  cat >/etc/profile.d/ra8-toolchains.sh <<'PROFEOF'
export LANG=en_US.UTF-8
export RUSTUP_HOME=/usr/local/rustup
export CARGO_HOME=/usr/local/cargo
export ZIG_GLOBAL_CACHE_DIR="${ZIG_GLOBAL_CACHE_DIR:-$HOME/.cache/zig}"
export PATH="/opt/arm-gnu-toolchain-15.2/bin:/usr/local/zig:/usr/local/go/bin:/usr/local/cargo/bin:${PATH}"
PROFEOF
  chmod 0644 /etc/profile.d/ra8-toolchains.sh
  install -d -m 0755 /etc/skel/.cache/zig
}

install_gh_runner() {
  log "installing GitHub Actions runner ${GH_RUNNER_VERSION}"
  local tmp_arc="/tmp/actions-runner.tar.gz"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    "https://github.com/actions/runner/releases/download/v${GH_RUNNER_VERSION}/actions-runner-linux-x64-${GH_RUNNER_VERSION}.tar.gz" \
    -o "${tmp_arc}"
  printf '%s  %s\n' "${GH_RUNNER_SHA256}" "${tmp_arc}" | sha256sum -c -
  rm -rf /opt/ra8-ci-runner
  mkdir -p /opt/ra8-ci-runner
  tar -xzf "${tmp_arc}" -C /opt/ra8-ci-runner
  chmod -R a+rX /opt/ra8-ci-runner
  rm -f "${tmp_arc}"
}

install_tailscale() {
  log "installing tailscale client package (service disabled by default)"
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg \
    -o /usr/share/keyrings/tailscale-archive-keyring.gpg
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 5 --retry-delay 2 \
    https://pkgs.tailscale.com/stable/ubuntu/noble.tailscale-keyring.list \
    -o /etc/apt/sources.list.d/tailscale.list
  apt-get -o DPkg::Lock::Timeout=120 update
  apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends tailscale
  systemctl disable --now tailscaled >/dev/null 2>&1 || true
}

assert_version_contains() {
  local label="$1"
  local pattern="$2"
  shift 2
  local output
  output="$("$@")"
  case "${output}" in
    *"${pattern}"*) ;;
    *)
      log "expected ${label} matching '${pattern}', got: ${output}"
      return 1
      ;;
  esac
}

verify_toolchain() {
  log "verifying baked Azure CI toolchain"
  local tc_dir="/usr/local/rustup/toolchains/${RUST_VERSION}-x86_64-unknown-linux-gnu"
  test "$(/usr/local/bin/zig version)" = "${ZIG_VERSION}"
  test -d /opt/ra8/zig-seed-cache
  test -L /opt/arm-gnu-toolchain-13.3
  /opt/arm-gnu-toolchain-15.2/bin/arm-none-eabi-gcc -dumpfullversion >/dev/null
  test "$(/usr/local/bin/go version | awk '{print $3}')" = "go${GO_VERSION}"
  /usr/local/bin/cargo --version | grep -q "^cargo ${RUST_VERSION} "
  "${tc_dir}/bin/rustdoc" --version >/dev/null
  test -d "${tc_dir}/lib/rustlib/${RUST_TARGET}"
  cmake --version >/dev/null
  ninja --version >/dev/null
  ccache --version >/dev/null
  assert_version_contains "clang" "clang version ${LLVM_VERSION}." clang --version
  assert_version_contains "clang++" "clang version ${LLVM_VERSION}." clang++ --version
  assert_version_contains "clang-format-${LLVM_VERSION}" "clang-format version ${LLVM_VERSION}." "clang-format-${LLVM_VERSION}" --version
  assert_version_contains "clang-format" "clang-format version ${LLVM_VERSION}." clang-format --version
  assert_version_contains "ld.lld-${LLVM_VERSION}" "LLD ${LLVM_VERSION}." "ld.lld-${LLVM_VERSION}" --version
  assert_version_contains "ld.lld" "LLD ${LLVM_VERSION}." ld.lld --version
  test -x "/usr/bin/lld-${LLVM_VERSION}"
  test -x /usr/bin/lld
  /usr/local/bin/just --version >/dev/null
  /usr/local/bin/shellcheck --version >/dev/null
  /usr/local/bin/shfmt --version >/dev/null
  python3 --version >/dev/null
  qemu-system-riscv32 --version >/dev/null
  assert_version_contains "uv" "uv ${UV_VERSION}" /usr/local/bin/uv --version
  test "$(/opt/ra8-ci-runner/bin/Runner.Listener --version | head -n1 | tr -d '\r')" = "${GH_RUNNER_VERSION}"
  podman --version >/dev/null
  grep -q "^${GUEST_USER}:" /etc/subuid
  grep -q "^${GUEST_USER}:" /etc/subgid

  print_pinned_versions >/etc/ra8-ci-template-manifest.json
  chmod 0644 /etc/ra8-ci-template-manifest.json
}

generalize_image() {
  log "cleaning caches and deprovisioning guest for Azure Compute Gallery capture"
  apt-get clean
  rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/*
  mkdir -p /etc/systemd/system/ssh.service.d
  cat >/etc/systemd/system/ssh.service.d/10-ensure-hostkeys.conf <<'SSHCONF'
[Service]
ExecStartPre=/bin/sh -c 'test -s /etc/ssh/ssh_host_ed25519_key && /usr/sbin/sshd -t >/dev/null 2>&1 || { rm -f /etc/ssh/ssh_host_* && /usr/bin/ssh-keygen -A; }'
SSHCONF
  chmod 0644 /etc/systemd/system/ssh.service.d/10-ensure-hostkeys.conf
  rm -f /etc/ssh/ssh_host_*
  systemctl enable ssh >/dev/null 2>&1 || true
  truncate -s 0 /etc/machine-id
  rm -f /var/lib/dbus/machine-id
  ln -sf /etc/machine-id /var/lib/dbus/machine-id
  if command -v cloud-init >/dev/null 2>&1; then
    cloud-init clean --logs --seed
  fi
  sync
  waagent -deprovision+user -force </dev/null
}

main() {
  parse_args "$@"
  if [ "${PRINT_VERSIONS}" = "1" ]; then
    print_pinned_versions
    exit 0
  fi

  wait_for_apt_locks
  configure_system_defaults
  install_apt_packages
  configure_rootless_podman
  install_llvm
  install_arm_toolchain
  install_zig
  bake_zig_seed_cache
  install_go
  install_rust
  install_cli_tools
  install_gh_runner
  install_tailscale
  verify_toolchain
  df -h /
  if [ "${SKIP_GENERALIZE}" = "0" ]; then
    generalize_image
  fi
}

main "$@"
