#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Layer-0 Zig VM seed cache manager (RFC 0002 section 5.2):
#   bake: Pre-compile Zig std/compiler-rt for M85, M33, and x86_64-linux-gnu
#         into /opt/ra8/zig-seed-cache during golden VM image builds.
#   seed: Hardlink (cp -al semantics, zero network) /opt/ra8/zig-seed-cache into
#         $ZIG_GLOBAL_CACHE_DIR at runner boot without clobbering existing files.

set -euo pipefail

DEFAULT_SEED_DIR="/opt/ra8/zig-seed-cache"

usage() {
  cat <<'EOF'
Usage:
  zig_seed_cache.sh bake [--seed-dir DIR] [--zig PATH]
  zig_seed_cache.sh seed [--seed-dir DIR] [--cache-dir DIR]
  zig_seed_cache.sh --selftest
EOF
}

log() {
  printf '[zig-seed-cache] %s\n' "$*" >&2
}

bake_seed_cache() {
  local seed_dir="${DEFAULT_SEED_DIR}"
  local zig_bin="${ZIG_BIN:-$(command -v zig || echo /usr/local/bin/zig)}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --seed-dir)
        seed_dir="$2"
        shift 2
        ;;
      --zig)
        zig_bin="$2"
        shift 2
        ;;
      *)
        log "unknown bake flag: $1"
        return 2
        ;;
    esac
  done

  if [[ ! -x "${zig_bin}" ]]; then
    log "zig binary not found or not executable: ${zig_bin}"
    return 1
  fi

  local workdir
  workdir="$(mktemp -d)"
  trap 'rm -rf -- "${workdir:-}"' RETURN

  mkdir -p "${seed_dir}"
  chmod 0755 "${seed_dir}"

  # Minimal host unit to warm x86_64-linux-gnu (baseline) std + compiler-rt.
  cat >"${workdir}/host_seed.zig" <<'ZIGEOF'
const std = @import("std");
pub fn main() void {
    var buf: [32]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "seed-{d}", .{@as(u32, 1)}) catch return;
    std.mem.doNotOptimizeAway(msg.ptr);
}
ZIGEOF

  # Minimal freestanding ARM unit to warm thumb-freestanding-eabihf compiler-rt (M85 & M33).
  cat >"${workdir}/arm_seed.zig" <<'ZIGEOF'
export fn _start() callconv(.c) noreturn {
    var x: u64 = 123456789;
    var y: u64 = 7;
    const z: u64 = x / y;
    const w: f32 = @floatFromInt(z);
    while (w >= 0.0) {}
    unreachable;
}
ZIGEOF

  log "baking Layer-0 Zig seed cache into ${seed_dir} using $("${zig_bin}" version)"
  ZIG_GLOBAL_CACHE_DIR="${seed_dir}" ZIG_LOCAL_CACHE_DIR="${workdir}/local-host" \
    "${zig_bin}" build-exe "${workdir}/host_seed.zig" \
    -target x86_64-linux-gnu -mcpu=baseline -OReleaseSafe \
    -femit-bin="${workdir}/host_seed"

  local cpu
  for cpu in cortex_m85 cortex_m33; do
    ZIG_GLOBAL_CACHE_DIR="${seed_dir}" ZIG_LOCAL_CACHE_DIR="${workdir}/local-${cpu}" \
      "${zig_bin}" build-obj "${workdir}/arm_seed.zig" \
      -target thumb-freestanding-eabihf "-mcpu=${cpu}" -OReleaseSafe \
      -femit-bin="${workdir}/arm_${cpu}.o"
  done

  # Strip transient temp and lock files before sealing the golden VM image.
  rm -rf "${seed_dir}/tmp" "${seed_dir}/.tmp"
  find "${seed_dir}" -type f \( -name '*.lock' -o -name '.tmp*' \) -delete
  chmod -R a+rX "${seed_dir}"
  log "baked Layer-0 Zig seed cache ($(find "${seed_dir}" -type f | wc -l) files)"
}

seed_cache_dir() {
  local seed_dir="${RA8_CI_CACHE_SEED_DIR:-${DEFAULT_SEED_DIR}}"
  local cache_dir="${ZIG_GLOBAL_CACHE_DIR:-${HOME}/.cache/zig}"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --seed-dir)
        seed_dir="$2"
        shift 2
        ;;
      --cache-dir)
        cache_dir="$2"
        shift 2
        ;;
      *)
        log "unknown seed flag: $1"
        return 2
        ;;
    esac
  done

  # Fail-open when no baked seed directory exists on this host.
  if [[ ! -d "${seed_dir}" || -L "${seed_dir}" ]]; then
    return 0
  fi

  mkdir -p "${cache_dir}"

  # Hardlink missing files from seed_dir -> cache_dir (zero copy, zero network).
  # Fall back to regular copy if seed_dir and cache_dir reside on different filesystems.
  local rel src dst dst_dir
  while IFS= read -r -d '' src; do
    rel="${src#"${seed_dir}"/}"
    case "${rel}" in
      tmp/* | .tmp/* | *.lock | */.tmp*)
        continue
        ;;
      *) ;;
    esac
    dst="${cache_dir}/${rel}"
    if [[ -e "${dst}" || -L "${dst}" ]]; then
      continue
    fi
    dst_dir="$(dirname "${dst}")"
    mkdir -p "${dst_dir}"
    if ! ln "${src}" "${dst}" 2>/dev/null; then
      cp -a "${src}" "${dst}"
    fi
  done < <(find "${seed_dir}" -type f -print0)
}

run_selftest() {
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "${tmp:-}"' RETURN

  # 1. Missing seed dir is fail-open (exit 0).
  seed_cache_dir --seed-dir "${tmp}/does-not-exist" --cache-dir "${tmp}/dest0"

  # 2. Seed hardlinks files and preserves pre-existing destination files.
  mkdir -p "${tmp}/seed/o/abc123" "${tmp}/seed/h" "${tmp}/seed/tmp" "${tmp}/dest/o/abc123"
  printf 'stdlib-obj\n' >"${tmp}/seed/o/abc123/compiler_rt.o"
  printf 'manifest-h\n' >"${tmp}/seed/h/entry.txt"
  printf 'ignore-tmp\n' >"${tmp}/seed/tmp/scratch.tmp"
  printf 'ignore-lock\n' >"${tmp}/seed/o/abc123/file.lock"
  printf 'existing-keep\n' >"${tmp}/dest/o/abc123/keep.o"

  seed_cache_dir --seed-dir "${tmp}/seed" --cache-dir "${tmp}/dest"

  [[ -f "${tmp}/dest/o/abc123/compiler_rt.o" ]]
  [[ -f "${tmp}/dest/h/entry.txt" ]]
  [[ ! -e "${tmp}/dest/tmp/scratch.tmp" ]]
  [[ ! -e "${tmp}/dest/o/abc123/file.lock" ]]
  [[ "$(cat "${tmp}/dest/o/abc123/keep.o")" == "existing-keep" ]]

  local src_ino dst_ino
  src_ino="$(stat -c '%i' "${tmp}/seed/o/abc123/compiler_rt.o")"
  dst_ino="$(stat -c '%i' "${tmp}/dest/o/abc123/compiler_rt.o")"
  [[ "${src_ino}" == "${dst_ino}" ]]

  log "selftest PASS"
}

main() {
  if [[ $# -lt 1 ]]; then
    usage >&2
    exit 2
  fi
  local cmd="$1"
  shift
  case "${cmd}" in
    bake)
      bake_seed_cache "$@"
      ;;
    seed)
      seed_cache_dir "$@"
      ;;
    --selftest)
      run_selftest
      ;;
    -h | --help)
      usage
      ;;
    *)
      log "unknown command: ${cmd}"
      usage >&2
      exit 2
      ;;
  esac
}

main "$@"
