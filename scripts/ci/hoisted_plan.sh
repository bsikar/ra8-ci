#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Hoisted `plan` job evaluator for GitHub-hosted ubuntu-latest runners
# (RFC 0002 section 5.2 / RA8CI-377).
#
# Computes per-board and per-shard booleans BEFORE any self-hosted ephemeral
# Azure/Proxmox/Hyper-V VM is provisioned, ensuring unaffected boards/shards
# boot zero VMs. Delegates to `ra8_verify affected` when available and provides
# deterministic path classification for bootstrapping and selftest coverage.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  hoisted_plan.sh emit --event EVENT --ref REF [--changed-file PATH ...]
                       [--changed-list FILE] [--ra8-verify BIN]
                       [--emulator-commit SHA] [--force-rebuild-harness BOOL]
                       [--emu-optimize MODE] [--github-output FILE]
  hoisted_plan.sh --selftest
EOF
}

log() {
  printf '[hoisted-plan] %s\n' "$*" >&2
}

classify_paths() {
  local event_name="$1"
  local git_ref="$2"
  local emulator_commit="$3"
  local force_rebuild="$4"
  local emu_optimize="$5"
  shift 5
  local changed_files=("$@")

  local arm_build_dirty="false"
  local eil_harness_dirty="false"
  local run_eil_ek_ra8d2="false"
  local run_eil_fpb_ra8e1="false"
  local run_eil_fpb_ra4t1="false"
  local run_eil_ra8p1="false"
  local run_host_builds="false"
  local run_build_examples_pr="false"
  local run_test_suites="false"
  local run_emu_cli_canary="false"
  local is_test_only_dispatch="false"
  local host_shards='[]'
  local effective_opt="${emu_optimize}"

  if [[ "${event_name}" == "workflow_dispatch" ]]; then
    if [[ -n "${emulator_commit}" ]]; then
      is_test_only_dispatch="true"
      eil_harness_dirty="true"
      run_eil_ek_ra8d2="true"
      run_eil_fpb_ra8e1="true"
      run_eil_fpb_ra4t1="true"
      run_eil_ra8p1="true"
      run_emu_cli_canary="true"
      if [[ -z "${effective_opt}" ]]; then
        effective_opt="ReleaseSafe"
      fi
    else
      # Full manual dispatch on dev/main
      arm_build_dirty="true"
      run_eil_ek_ra8d2="true"
      run_eil_fpb_ra8e1="true"
      run_eil_fpb_ra4t1="true"
      run_eil_ra8p1="true"
      run_host_builds="true"
      run_build_examples_pr="true"
      run_test_suites="true"
      host_shards='[1,2,3,4]'
      if [[ "${git_ref}" == "refs/heads/main" ]]; then
        run_emu_cli_canary="true"
      fi
    fi
  elif [[ "${event_name}" != "pull_request" ]]; then
    # Push to dev or main runs full suite; main also runs emu-cli-canary.
    arm_build_dirty="true"
    run_eil_ek_ra8d2="true"
    run_eil_fpb_ra8e1="true"
    run_eil_fpb_ra4t1="true"
    run_eil_ra8p1="true"
    run_host_builds="true"
    run_build_examples_pr="true"
    run_test_suites="true"
    host_shards='[1,2,3,4]'
    if [[ "${git_ref}" == "refs/heads/main" ]]; then
      run_emu_cli_canary="true"
    fi
  else
    # Pull request: prune unaffected boards and shards before VM provisioning.
    local full_ci="false"
    local p
    for p in "${changed_files[@]}"; do
      [[ -z "${p}" ]] && continue
      case "${p}" in
        docs/* | *.md | .gitignore | LICENSE)
          continue
          ;;
        tools/eil_harness/*)
          # Emulator pin bump or harness edit: zero ARM/host cache invalidation!
          eil_harness_dirty="true"
          run_eil_ek_ra8d2="true"
          run_eil_fpb_ra8e1="true"
          run_eil_fpb_ra4t1="true"
          run_eil_ra8p1="true"
          if [[ "${p}" == "tools/eil_harness/build.zig.zon" ]]; then
            run_emu_cli_canary="true"
          fi
          ;;
        examples/ek_ra8d2/*)
          arm_build_dirty="true"
          run_eil_ek_ra8d2="true"
          run_build_examples_pr="true"
          ;;
        examples/fpb_ra8e1/*)
          arm_build_dirty="true"
          run_eil_fpb_ra8e1="true"
          run_build_examples_pr="true"
          ;;
        examples/fpb_ra4t1/*)
          arm_build_dirty="true"
          run_eil_fpb_ra4t1="true"
          run_build_examples_pr="true"
          ;;
        examples/ra8p1_foundation/*)
          arm_build_dirty="true"
          run_eil_ra8p1="true"
          run_build_examples_pr="true"
          ;;
        tools/ra8_verify/*)
          run_host_builds="true"
          ;;
        *)
          # Fail closed on root build.zig, build.zig.zon, shared libs, scripts/ci, or unknown paths.
          full_ci="true"
          ;;
      esac
    done

    if [[ "${full_ci}" == "true" ]]; then
      arm_build_dirty="true"
      run_eil_ek_ra8d2="true"
      run_eil_fpb_ra8e1="true"
      run_eil_fpb_ra4t1="true"
      run_eil_ra8p1="true"
      run_host_builds="true"
      run_build_examples_pr="true"
      run_test_suites="true"
      host_shards='[1,2,3,4]'
    fi
  fi

  if [[ "${force_rebuild}" == "true" ]]; then
    eil_harness_dirty="true"
  fi
  if [[ -z "${effective_opt}" ]]; then
    effective_opt="ReleaseFast"
  fi

  cat <<EOF
run=true
arm_build_dirty=${arm_build_dirty}
eil_harness_dirty=${eil_harness_dirty}
run_eil_ek_ra8d2=${run_eil_ek_ra8d2}
run_eil_fpb_ra8e1=${run_eil_fpb_ra8e1}
run_eil_fpb_ra4t1=${run_eil_fpb_ra4t1}
run_eil_ra8p1=${run_eil_ra8p1}
run_host_builds=${run_host_builds}
run_build_examples_pr=${run_build_examples_pr}
run_test_suites=${run_test_suites}
host_shards=${host_shards}
run_emu_cli_canary=${run_emu_cli_canary}
is_test_only_dispatch=${is_test_only_dispatch}
emu_optimize=${effective_opt}
EOF
}

emit_plan() {
  local event_name=""
  local git_ref=""
  local emulator_commit=""
  local force_rebuild="false"
  local emu_optimize=""
  local changed_list=""
  local github_output=""
  local ra8_verify_bin=""
  local changed_files=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --event)
        event_name="$2"
        shift 2
        ;;
      --ref)
        git_ref="$2"
        shift 2
        ;;
      --changed-file)
        changed_files+=("$2")
        shift 2
        ;;
      --changed-list)
        changed_list="$2"
        shift 2
        ;;
      --ra8-verify)
        ra8_verify_bin="$2"
        shift 2
        ;;
      --emulator-commit)
        emulator_commit="$2"
        shift 2
        ;;
      --force-rebuild-harness)
        force_rebuild="$2"
        shift 2
        ;;
      --emu-optimize)
        emu_optimize="$2"
        shift 2
        ;;
      --github-output)
        github_output="$2"
        shift 2
        ;;
      *)
        log "unknown emit flag: $1"
        return 2
        ;;
    esac
  done

  if [[ -n "${changed_list}" && -f "${changed_list}" ]]; then
    local line
    while IFS= read -r line; do
      [[ -n "${line}" ]] && changed_files+=("${line}")
    done <"${changed_list}"
  fi

  local out
  if [[ -n "${ra8_verify_bin}" && -x "${ra8_verify_bin}" && "${event_name}" == "pull_request" && ${#changed_files[@]} -gt 0 ]]; then
    local verify_json
    if verify_json="$("${ra8_verify_bin}" affected --changed "${changed_files[@]}" 2>/dev/null)"; then
      out="$(printf '%s' "${verify_json}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
boards = d.get("boards", {})
def b(name):
    return "true" if boards.get(name, {}).get("run") else "false"
arm_dirty = "true" if d.get("arm_build_dirty") else "false"
harness_dirty = "true" if d.get("eil_harness_dirty") else "false"
mode = d.get("mode", "scoped")
full = (mode == "full")
print("run=true")
print(f"arm_build_dirty={arm_dirty}")
print(f"eil_harness_dirty={harness_dirty}")
print(f"run_eil_ek_ra8d2={b(\"ek-ra8d2\")}")
print(f"run_eil_fpb_ra8e1={b(\"fpb-ra8e1\")}")
print(f"run_eil_fpb_ra4t1={b(\"fpb-ra4t1\")}")
print(f"run_eil_ra8p1={b(\"ra8p1\")}")
print(f"run_host_builds={\"true\" if full else \"false\"}")
print(f"run_build_examples_pr={\"true\" if (full or arm_dirty == \"true\") else \"false\"}")
print(f"run_test_suites={\"true\" if full else \"false\"}")
print(f"host_shards={\"[1,2,3,4]\" if full else \"[]\"}")
print(f"run_emu_cli_canary={harness_dirty}")
print("is_test_only_dispatch=false")
print("emu_optimize=ReleaseFast")
')"
    else
      out="$(classify_paths "${event_name}" "${git_ref}" "${emulator_commit}" "${force_rebuild}" "${emu_optimize}" "${changed_files[@]}")"
    fi
  else
    out="$(classify_paths "${event_name}" "${git_ref}" "${emulator_commit}" "${force_rebuild}" "${emu_optimize}" "${changed_files[@]}")"
  fi

  if [[ -n "${github_output}" ]]; then
    printf '%s\n' "${out}" >>"${github_output}"
  else
    printf '%s\n' "${out}"
  fi
}

assert_contains() {
  local haystack="$1"
  local needle="$2"
  local label="$3"
  if ! grep -qxF "${needle}" <<<"${haystack}"; then
    log "selftest FAIL (${label}): expected line '${needle}' in:\n${haystack}"
    return 1
  fi
}

run_selftest() {
  # 1. PR touching only an ek-ra8d2 app boots ZERO VMs for fpb-ra8e1 / fpb-ra4t1 / eil-harness.
  local out1
  out1="$(emit_plan --event pull_request --ref refs/pull/10/merge --changed-file examples/ek_ra8d2/hw_validated/hil/blink/src/main.zig)"
  assert_contains "${out1}" "run_eil_ek_ra8d2=true" "ek-ra8d2-only"
  assert_contains "${out1}" "run_eil_fpb_ra8e1=false" "ek-ra8d2-only"
  assert_contains "${out1}" "run_eil_fpb_ra4t1=false" "ek-ra8d2-only"
  assert_contains "${out1}" "eil_harness_dirty=false" "ek-ra8d2-only"
  assert_contains "${out1}" "run_test_suites=false" "ek-ra8d2-only"
  assert_contains "${out1}" "run_host_builds=false" "ek-ra8d2-only"

  # 2. Bump PR touching only tools/eil_harness/build.zig.zon skips ARM/host/test-suites and runs harness + canary.
  local out2
  out2="$(emit_plan --event pull_request --ref refs/pull/11/merge --changed-file tools/eil_harness/build.zig.zon)"
  assert_contains "${out2}" "arm_build_dirty=false" "bump-pr"
  assert_contains "${out2}" "eil_harness_dirty=true" "bump-pr"
  assert_contains "${out2}" "run_emu_cli_canary=true" "bump-pr"
  assert_contains "${out2}" "run_test_suites=false" "bump-pr"
  assert_contains "${out2}" "run_host_builds=false" "bump-pr"
  assert_contains "${out2}" "run_build_examples_pr=false" "bump-pr"
  assert_contains "${out2}" "run_eil_ek_ra8d2=true" "bump-pr"
  assert_contains "${out2}" "run_eil_fpb_ra8e1=true" "bump-pr"
  assert_contains "${out2}" "run_eil_fpb_ra4t1=true" "bump-pr"

  # 3. --test-only workflow_dispatch with emulator_commit defaults to ReleaseSafe and marks harness dirty.
  local out3
  out3="$(emit_plan --event workflow_dispatch --ref refs/heads/dev --emulator-commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)"
  assert_contains "${out3}" "is_test_only_dispatch=true" "test-only-dispatch"
  assert_contains "${out3}" "eil_harness_dirty=true" "test-only-dispatch"
  assert_contains "${out3}" "emu_optimize=ReleaseSafe" "test-only-dispatch"
  assert_contains "${out3}" "run_emu_cli_canary=true" "test-only-dispatch"

  # 4. Unknown non-doc path fails closed (runs full CI).
  local out4
  out4="$(emit_plan --event pull_request --ref refs/pull/12/merge --changed-file libs/ra8_hal/src/sci.zig)"
  assert_contains "${out4}" "run_test_suites=true" "fail-closed"
  assert_contains "${out4}" "run_host_builds=true" "fail-closed"
  assert_contains "${out4}" "run_eil_ek_ra8d2=true" "fail-closed"
  assert_contains "${out4}" "run_eil_fpb_ra8e1=true" "fail-closed"
  assert_contains "${out4}" "run_eil_fpb_ra4t1=true" "fail-closed"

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
    emit)
      emit_plan "$@"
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
