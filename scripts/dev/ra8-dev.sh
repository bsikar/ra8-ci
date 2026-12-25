#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# shellcheck shell=bash
#
# ra8-dev.sh -- Local multi-repo Zig 0.17.0 `--fork` wrapper (RFC 0002 Rev 2 §1.4).
#
# Inspects the active repository's build.zig.zon (plus tools/eil_harness/build.zig.zon
# when -Deil=true or the EIL harness build is active) and appends `--fork=<path>`
# ONLY for sibling checkouts referenced by the active build graph, avoiding Zig
# 0.17.0's unmatched-fork error when a sibling is unused or lazy-disabled.

set -euo pipefail

usage() {
  cat <<'EOF'
usage: ra8-dev.sh [--dry-run] [--no-fork] [--work-root DIR] <zig-cmd...>
       ra8-dev.sh --selftest

Automatically appends Zig 0.17.0 `--fork=<sibling>` flags for active DAG
dependencies present under --work-root (default: parent dir of repo, or ~/work).

Examples:
  ra8-dev.sh zig build test
  ra8-dev.sh zig build eil -Deil=true
  ra8-dev.sh --dry-run zig build -Dmcp=true
EOF
}

_dep_to_sibling_dir() {
  case "$1" in
    fw_rpc) printf '%s\n' "fw-rpc" ;;
    ra8_target_model) printf '%s\n' "ra8-target-model" ;;
    zig_mcp) printf '%s\n' "zig-mcp" ;;
    ra8_emulator) printf '%s\n' "ra8-emulator" ;;
    *) return 1 ;;
  esac
}

_zon_has_dep() {
  local zon_file="$1"
  local dep_name="$2"
  [[ -f "$zon_file" ]] || return 1
  grep -Eq "^[[:space:]]*\.${dep_name}[[:space:]]*=[[:space:]]*\.\{" "$zon_file"
}

_resolve_sibling_path() {
  local work_root="$1"
  local sibling_name="$2"
  local candidate="${work_root}/${sibling_name}"
  if [[ -f "${candidate}/build.zig.zon" ]]; then
    printf '%s\n' "$candidate"
    return 0
  fi
  if [[ -n "${HOME:-}" && -f "${HOME}/work/${sibling_name}/build.zig.zon" ]]; then
    printf '%s\n' "${HOME}/work/${sibling_name}"
    return 0
  fi
  return 1
}

_compute_fork_args() {
  local repo_dir="$1"
  local work_root="$2"
  shift 2

  local eil_active=0
  local mcp_active=0
  local explicit_fork_list=""
  local arg
  for arg in "$@"; do
    case "$arg" in
      -Deil=true | eil | eil-* | test-eil* | test-fuzz-regress | fuzz | emu-cli-canary)
        eil_active=1
        ;;
      *tools/eil_harness/build.zig*)
        eil_active=1
        ;;
      -Dmcp=true | -Denable-mcp=true)
        mcp_active=1
        ;;
      --fork=*)
        explicit_fork_list="${explicit_fork_list}|${arg#--fork=}|"
        ;;
    esac
  done

  local root_zon="${repo_dir}/build.zig.zon"
  local harness_zon="${repo_dir}/tools/eil_harness/build.zig.zon"
  local dep sibling_name sibling_path
  local active_deps=()

  for dep in fw_rpc ra8_target_model zig_mcp ra8_emulator; do
    local needed=0
    case "$dep" in
      fw_rpc | ra8_target_model)
        if _zon_has_dep "$root_zon" "$dep"; then
          needed=1
        elif [[ "$eil_active" -eq 1 ]] && _zon_has_dep "$harness_zon" "$dep"; then
          needed=1
        fi
        ;;
      zig_mcp)
        if [[ "$mcp_active" -eq 1 ]] && _zon_has_dep "$root_zon" "zig_mcp"; then
          needed=1
        fi
        ;;
      ra8_emulator)
        if [[ "$eil_active" -eq 1 ]] && _zon_has_dep "$harness_zon" "ra8_emulator"; then
          needed=1
        elif _zon_has_dep "$root_zon" "ra8_emulator"; then
          needed=1
        fi
        ;;
    esac
    if [[ "$needed" -eq 1 ]]; then
      active_deps+=("$dep")
    fi
  done

  for dep in "${active_deps[@]}"; do
    sibling_name="$(_dep_to_sibling_dir "$dep")"
    if sibling_path="$(_resolve_sibling_path "$work_root" "$sibling_name")"; then
      if [[ "$explicit_fork_list" != *"|${sibling_path}|"* ]]; then
        printf '%s\n' "--fork=${sibling_path}"
      fi
    fi
  done
}

_selftest() {
  local tmp
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/ra8-dev-selftest.XXXXXX")"
  trap 'rm -rf "${tmp:-}"' RETURN

  mkdir -p \
    "${tmp}/fw-rpc" \
    "${tmp}/ra8-target-model" \
    "${tmp}/zig-mcp" \
    "${tmp}/ra8-emulator" \
    "${tmp}/ra8-firmware/tools/eil_harness"

  printf '.{ .name = .fw_rpc, .dependencies = .{} }\n' >"${tmp}/fw-rpc/build.zig.zon"
  printf '.{ .name = .ra8_target_model, .dependencies = .{} }\n' >"${tmp}/ra8-target-model/build.zig.zon"
  printf '.{ .name = .zig_mcp, .dependencies = .{} }\n' >"${tmp}/zig-mcp/build.zig.zon"

  cat <<'ZON' >"${tmp}/ra8-emulator/build.zig.zon"
.{
    .name = .ra8_emulator,
    .dependencies = .{
        .fw_rpc = .{ .url = "u", .hash = "h" },
        .ra8_target_model = .{ .url = "u", .hash = "h" },
        .zig_mcp = .{ .url = "u", .hash = "h", .lazy = true },
    },
}
ZON

  cat <<'ZON' >"${tmp}/ra8-firmware/build.zig.zon"
.{
    .name = .ra8_firmware,
    .dependencies = .{
        .fw_rpc = .{ .url = "u", .hash = "h" },
        .ra8_target_model = .{ .url = "u", .hash = "h" },
    },
}
ZON

  cat <<'ZON' >"${tmp}/ra8-firmware/tools/eil_harness/build.zig.zon"
.{
    .name = .eil_harness,
    .dependencies = .{
        .ra8_emulator = .{ .url = "u", .hash = "h" },
    },
}
ZON

  local out
  # Case 1: firmware without -Deil=true forks ONLY fw-rpc + ra8-target-model.
  out="$(_compute_fork_args "${tmp}/ra8-firmware" "$tmp" zig build test | tr '\n' ' ')"
  [[ "$out" == *"--fork=${tmp}/fw-rpc"* ]] || {
    echo "FAIL case1 missing fw-rpc: $out" >&2
    return 1
  }
  [[ "$out" == *"--fork=${tmp}/ra8-target-model"* ]] || {
    echo "FAIL case1 missing ra8-target-model: $out" >&2
    return 1
  }
  [[ "$out" != *"ra8-emulator"* && "$out" != *"zig-mcp"* ]] || {
    echo "FAIL case1 unexpected extra fork: $out" >&2
    return 1
  }

  # Case 2: firmware with -Deil=true ALSO forks ra8-emulator (never zig-mcp).
  out="$(_compute_fork_args "${tmp}/ra8-firmware" "$tmp" zig build eil -Deil=true | tr '\n' ' ')"
  [[ "$out" == *"--fork=${tmp}/ra8-emulator"* ]] || {
    echo "FAIL case2 missing ra8-emulator: $out" >&2
    return 1
  }
  [[ "$out" != *"zig-mcp"* ]] || {
    echo "FAIL case2 must never fork zig-mcp in firmware: $out" >&2
    return 1
  }

  # Case 3: emulator without -Dmcp=true skips lazy zig-mcp.
  out="$(_compute_fork_args "${tmp}/ra8-emulator" "$tmp" zig build test | tr '\n' ' ')"
  [[ "$out" == *"--fork=${tmp}/fw-rpc"* && "$out" != *"zig-mcp"* ]] || {
    echo "FAIL case3 unexpected emulator forks: $out" >&2
    return 1
  }

  # Case 4: emulator with -Dmcp=true includes zig-mcp.
  out="$(_compute_fork_args "${tmp}/ra8-emulator" "$tmp" zig build -Dmcp=true | tr '\n' ' ')"
  [[ "$out" == *"--fork=${tmp}/zig-mcp"* ]] || {
    echo "FAIL case4 missing zig-mcp with -Dmcp=true: $out" >&2
    return 1
  }

  # Case 5: missing sibling checkout is skipped cleanly.
  rm -rf "${tmp}/fw-rpc"
  out="$(_compute_fork_args "${tmp}/ra8-firmware" "$tmp" zig build test | tr '\n' ' ')"
  [[ "$out" != *"fw-rpc"* && "$out" == *"--fork=${tmp}/ra8-target-model"* ]] || {
    echo "FAIL case5 missing sibling handling: $out" >&2
    return 1
  }

  echo "ra8-dev.sh --selftest: all 5 cases pass."
}

main() {
  local dry_run=0
  local no_fork=0
  local work_root=""

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --selftest)
        _selftest
        return $?
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      --no-fork)
        no_fork=1
        shift
        ;;
      --work-root)
        shift
        if [[ $# -eq 0 ]]; then
          echo "ra8-dev.sh: --work-root requires a directory" >&2
          return 2
        fi
        work_root="$1"
        shift
        ;;
      -h | --help)
        usage
        return 0
        ;;
      --)
        shift
        break
        ;;
      *)
        break
        ;;
    esac
  done

  if [[ $# -eq 0 ]]; then
    usage >&2
    return 2
  fi

  local repo_dir="$PWD"
  if [[ -z "$work_root" ]]; then
    work_root="${RA8_DEV_WORK_ROOT:-$(dirname "$repo_dir")}"
  fi

  local final_cmd=("$@")
  if [[ "$no_fork" -eq 0 && "$1" == "zig" && "${2:-}" == "build" ]]; then
    local fork_arg
    while IFS= read -r fork_arg; do
      [[ -n "$fork_arg" ]] && final_cmd+=("$fork_arg")
    done < <(_compute_fork_args "$repo_dir" "$work_root" "$@")
  fi

  if [[ "$dry_run" -eq 1 ]]; then
    printf '%q ' "${final_cmd[@]}"
    printf '\n'
    return 0
  fi

  exec "${final_cmd[@]}"
}

main "$@"
