#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Switch ra8-ci GitHub scale-set controller configurations between explicit
# provider-suffixed files (/etc/ra8-ci/controller-<scale-set>-<provider>.json)
# by updating RA8_CI_CONTROLLER_CONFIG_FILE in controller-<scale-set>.env and
# restarting active systemd units.

set -euo pipefail

CONFIG_DIR="${RA8_CI_CONFIG_DIR:-/etc/ra8-ci}"
TARGET_PROVIDER=""
DRY_RUN=0
NO_RESTART=0
STATUS_ONLY=0
SKIP_SECRET_CHECK=0
SELFTEST=0
CONTROLLERS=()

usage() {
  cat <<'USAGE'
Usage: switch_provider.sh [options]

Options:
  --provider <proxmox|azure|azure-students|gcp|hyperv>
                              Target runner provider to activate
  --controller <name>         Scale-set controller name (repeatable; defaults to
                              discovered controller-*.{env,json} in --config-dir)
  --config-dir <dir>          Controller config directory (default: /etc/ra8-ci)
  --dry-run                   Validate configs and print actions without mutating
  --no-restart                Update env file without restarting systemd units
  --skip-secret-check         Skip Azure SP JSON permission check
  --status                    Show currently active provider for each controller
  --selftest                  Run self-contained tests in a temporary directory
  -h, --help                  Show this help text
USAGE
}

log() {
  printf '[switch_provider] %s\n' "$*" >&2
}

die() {
  log "ERROR: $*"
  exit 1
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --provider)
        [[ $# -ge 2 ]] || die "--provider requires a value"
        TARGET_PROVIDER="$2"
        shift 2
        ;;
      --controller)
        [[ $# -ge 2 ]] || die "--controller requires a value"
        CONTROLLERS+=("$2")
        shift 2
        ;;
      --config-dir)
        [[ $# -ge 2 ]] || die "--config-dir requires a value"
        CONFIG_DIR="$2"
        shift 2
        ;;
      --dry-run)
        DRY_RUN=1
        shift
        ;;
      --no-restart)
        NO_RESTART=1
        shift
        ;;
      --skip-secret-check)
        SKIP_SECRET_CHECK=1
        shift
        ;;
      --status)
        STATUS_ONLY=1
        shift
        ;;
      --selftest)
        SELFTEST=1
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        die "unknown argument: $1"
        ;;
    esac
  done
}

expected_json_provider() {
  case "$1" in
    proxmox) printf 'proxmox\n' ;;
    azure | azure-students) printf 'azure\n' ;;
    gcp) printf 'gcp\n' ;;
    hyperv) printf 'hyperv\n' ;;
    *) return 1 ;;
  esac
}

suffix_from_path() {
  local path="$1"
  local base="${path##*/}"
  case "$base" in
    *-azure-students.json) printf 'azure-students\n' ;;
    *-proxmox.json) printf 'proxmox\n' ;;
    *-azure.json) printf 'azure\n' ;;
    *-gcp.json) printf 'gcp\n' ;;
    *-hyperv.json) printf 'hyperv\n' ;;
    *.azure.json) printf 'legacy-dot-azure\n' ;;
    *.proxmox.json) printf 'legacy-dot-proxmox\n' ;;
    *.json) printf 'legacy-unsuffixed\n' ;;
    *) printf 'unknown\n' ;;
  esac
}

read_env_config_file() {
  local env_path="$1"
  python3 -B -I - "$env_path" <<'PY'
import sys
path = sys.argv[1]
val = ""
with open(path, "r", encoding="utf-8") as fh:
    for raw in fh:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("RA8_CI_CONTROLLER_CONFIG_FILE="):
            val = line.split("=", 1)[1].strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
print(val)
PY
}

read_json_summary() {
  local json_path="$1"
  python3 -B -I - "$json_path" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    raise SystemExit("JSON root must be an object")
provider = data.get("provider", "")
if not isinstance(provider, str) or not provider:
    raise SystemExit("missing provider field")
fallbacks = []
if data.get("fallback_config_file"):
    fallbacks.append(str(data["fallback_config_file"]))
elif isinstance(data.get("fallback_config_files"), list):
    fallbacks.extend(str(p) for p in data["fallback_config_files"] if p)
elif isinstance(data.get("overflow_tiers"), list):
    for tier in data["overflow_tiers"]:
        if isinstance(tier, dict) and tier.get("config_file"):
            fallbacks.append(str(tier["config_file"]))
fallback = ",".join(fallbacks)
pc = data.get("provider_config") or {}
sp_file = ""
if isinstance(pc, dict):
    raw_sp = pc.get("sp_credentials_file", "")
    if isinstance(raw_sp, str):
        sp_file = raw_sp
print(f"{provider}\t{fallback}\t{sp_file}")
PY
}

validate_target_config() {
  local json_path="$1"
  local expected_provider="$2"
  local dry_run="$3"
  python3 -B -I - "$json_path" "$expected_provider" "$dry_run" <<'PY'
import json, os, sys

json_path, expected_provider, dry_run_flag = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
valid_suffixes = (
    "-proxmox.json",
    "-azure.json",
    "-azure-students.json",
    "-gcp.json",
    "-hyperv.json",
)
max_chain_depth = 8


def extract_fallback_paths(src_path, cfg):
    has_single = bool(cfg.get("fallback_config_file"))
    has_list = "fallback_config_files" in cfg and cfg["fallback_config_files"] not in (None, [])
    has_tiers = "overflow_tiers" in cfg and cfg["overflow_tiers"] not in (None, [])
    declared = sum((has_single, has_list, has_tiers))
    if declared > 1:
        raise SystemExit(
            f"{src_path}: may set only one of fallback_config_file, fallback_config_files, or overflow_tiers"
        )
    paths = []
    if has_single:
        fb = cfg["fallback_config_file"]
        if not isinstance(fb, str):
            raise SystemExit(f"{src_path}: fallback_config_file must be a string")
        paths.append(("fallback_config_file", fb))
    elif has_list:
        raw_list = cfg["fallback_config_files"]
        if not isinstance(raw_list, list):
            raise SystemExit(f"{src_path}: fallback_config_files must be a list")
        for idx, fb in enumerate(raw_list):
            if not isinstance(fb, str) or not fb:
                raise SystemExit(f"{src_path}: fallback_config_files[{idx}] must be a non-empty string")
            paths.append((f"fallback_config_files[{idx}]", fb))
    elif has_tiers:
        raw_tiers = cfg["overflow_tiers"]
        if not isinstance(raw_tiers, list):
            raise SystemExit(f"{src_path}: overflow_tiers must be a list")
        for idx, tier in enumerate(raw_tiers):
            if not isinstance(tier, dict) or not isinstance(tier.get("config_file"), str) or not tier["config_file"]:
                raise SystemExit(f"{src_path}: overflow_tiers[{idx}].config_file must be a non-empty string")
            paths.append((f"overflow_tiers[{idx}].config_file", tier["config_file"]))
    return paths


def validate_chain(cur_path, cur_data, stack):
    if len(stack) > max_chain_depth:
        raise SystemExit(f"{cur_path}: fallback chain exceeds maximum depth of {max_chain_depth}")
    seen_targets = set()
    for field, target in extract_fallback_paths(cur_path, cur_data):
        if target.strip() != target or not os.path.isabs(target):
            raise SystemExit(f"{cur_path}: {field} must be a clean absolute path: {target!r}")
        if os.path.normpath(target) != target:
            raise SystemExit(f"{cur_path}: {field} is not normalized: {target!r}")
        if not target.endswith(valid_suffixes):
            raise SystemExit(
                f"{cur_path}: {field} {target!r} must use an explicit provider suffix {valid_suffixes}"
            )
        abs_target = os.path.abspath(target)
        if abs_target in stack:
            raise SystemExit(f"{cur_path}: {field} forms a cycle to {target!r}")
        if abs_target in seen_targets:
            raise SystemExit(f"{cur_path}: duplicate fallback target {target!r}")
        seen_targets.add(abs_target)
        if not os.path.isfile(target):
            if dry_run_flag:
                print(f"[dry-run] warning: {field} missing: {target}", file=sys.stderr)
                continue
            raise SystemExit(f"{cur_path}: {field} missing: {target}")
        with open(target, "r", encoding="utf-8") as fbh:
            fb_data = json.load(fbh)
        if not isinstance(fb_data, dict) or not isinstance(fb_data.get("provider"), str) or not fb_data.get("provider"):
            raise SystemExit(f"{cur_path}: {field} {target} lacks a valid provider field")
        validate_chain(target, fb_data, stack | {abs_target})


with open(json_path, "r", encoding="utf-8") as fh:
    data = json.load(fh)
if not isinstance(data, dict):
    raise SystemExit(f"{json_path}: JSON root must be an object")

provider = data.get("provider", "")
if provider != expected_provider:
    raise SystemExit(f"{json_path}: has provider={provider!r}, want {expected_provider!r}")

validate_chain(json_path, data, {os.path.abspath(json_path)})
PY
}

discover_controllers() {
  local -A seen=()
  local path base name
  shopt -s nullglob
  for path in "${CONFIG_DIR}"/controller-*.env "${CONFIG_DIR}"/controller-*.json; do
    base="${path##*/}"
    case "$base" in
      *.example.json | .*) continue ;;
    esac
    name="${base#controller-}"
    name="${name%.env}"
    name="${name%-azure-students.json}"
    name="${name%-proxmox.json}"
    name="${name%-azure.json}"
    name="${name%-gcp.json}"
    name="${name%.azure-students.json}"
    name="${name%.proxmox.json}"
    name="${name%.azure.json}"
    name="${name%.gcp.json}"
    name="${name%.json}"
    if [[ -n "$name" && -z "${seen[$name]:-}" ]]; then
      seen["$name"]=1
      CONTROLLERS+=("$name")
    fi
  done
  shopt -u nullglob
}

available_providers_for() {
  local name="$1"
  local found=()
  local suffix
  for suffix in proxmox azure azure-students gcp; do
    if [[ -f "${CONFIG_DIR}/controller-${name}-${suffix}.json" ]]; then
      found+=("$suffix")
    fi
  done
  if [[ ${#found[@]} -eq 0 ]]; then
    printf 'none'
  else
    local IFS=,
    printf '%s' "${found[*]}"
  fi
}

print_status() {
  local name env_path active_cfg suffix summary provider fallback avail legacy_path
  for name in "${CONTROLLERS[@]}"; do
    env_path="${CONFIG_DIR}/controller-${name}.env"
    avail="$(available_providers_for "$name")"
    legacy_path="${CONFIG_DIR}/controller-${name}.json"

    if [[ -f "$env_path" ]]; then
      active_cfg="$(read_env_config_file "$env_path")"
      if [[ -z "$active_cfg" ]]; then
        printf '%s: env=present config=unset available=%s\n' "$name" "$avail"
      elif [[ -f "$active_cfg" ]]; then
        suffix="$(suffix_from_path "$active_cfg")"
        summary="$(read_json_summary "$active_cfg" 2>/dev/null || printf 'invalid\t\t')"
        IFS=$'\t' read -r provider fallback _ <<<"$summary"
        printf '%s: config=%s suffix=%s provider=%s' "$name" "$active_cfg" "$suffix" "$provider"
        if [[ -n "$fallback" ]]; then
          printf ' fallback=%s' "$fallback"
        fi
        printf ' available=%s env=present' "$avail"
        if [[ -e "$legacy_path" || -L "$legacy_path" ]]; then
          printf ' legacy_unsuffixed=present'
        fi
        printf '\n'
      else
        printf '%s: config=%s (missing) available=%s env=present\n' "$name" "$active_cfg" "$avail"
      fi
    else
      printf '%s: env=absent available=%s' "$name" "$avail"
      if [[ -e "$legacy_path" || -L "$legacy_path" ]]; then
        printf ' legacy_unsuffixed=present'
      fi
      printf '\n'
    fi
  done
}

check_azure_secret_file() {
  local sp_file="$1"
  local sp_mode=""
  if [[ -z "$sp_file" ]]; then
    sp_file="${CONFIG_DIR}/azure-sp.json"
  fi
  if [[ ! -f "$sp_file" ]]; then
    if [[ $DRY_RUN -eq 1 ]]; then
      log "[dry-run] warning: ${sp_file} not found yet"
      return 0
    fi
    die "missing ${sp_file} (expected 0600 Azure service principal JSON)"
  fi
  sp_mode="$(stat -c '%a' "$sp_file")"
  if [[ "$sp_mode" != "600" ]]; then
    die "${sp_file} has permissions ${sp_mode}, expected 600"
  fi
}

update_env_config_file() {
  local env_file="$1"
  local target_file="$2"
  local tmp_env=""
  local orig_mode=""
  tmp_env="$(umask 077 && mktemp "${CONFIG_DIR}/.controller-env.XXXXXX")"
  orig_mode="$(stat -c '%a' "$env_file")"
  if ! python3 -B -I - "$env_file" "$target_file" "$tmp_env" <<'PY'; then
import sys
env_path, target_file, tmp_path = sys.argv[1], sys.argv[2], sys.argv[3]
desired = f"RA8_CI_CONTROLLER_CONFIG_FILE={target_file}"
with open(env_path, "r", encoding="utf-8") as fh:
    lines = fh.read().splitlines()
replaced = False
out = []
for item in lines:
    if item.startswith("RA8_CI_CONTROLLER_CONFIG_FILE="):
        if not replaced:
            out.append(desired)
            replaced = True
    else:
        out.append(item)
if not replaced:
    out.append(desired)
with open(tmp_path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + "\n")
PY
    rm -f -- "$tmp_env"
    return 1
  fi
  chmod "$orig_mode" "$tmp_env"
  mv -f "$tmp_env" "$env_file"
}

switch_one() {
  local name="$1"
  local target_file="${CONFIG_DIR}/controller-${name}-${TARGET_PROVIDER}.json"
  local env_file="${CONFIG_DIR}/controller-${name}.env"
  local legacy_file="${CONFIG_DIR}/controller-${name}.json"
  local unit="ra8-ci-controller@${name}.service"
  local expected_provider=""
  local summary="" existing_summary="" existing_provider="" sp_file=""
  local backup_file="" current_cfg="" desired_line=""

  expected_provider="$(expected_json_provider "$TARGET_PROVIDER")" || die "unsupported provider: ${TARGET_PROVIDER}"

  # Preserve legacy regular unsuffixed controller-<name>.json if present.
  if [[ -f "$legacy_file" && ! -L "$legacy_file" ]]; then
    existing_summary="$(read_json_summary "$legacy_file")" || die "invalid JSON in ${legacy_file}"
    IFS=$'\t' read -r existing_provider _ _ <<<"$existing_summary"
    backup_file="${CONFIG_DIR}/controller-${name}-${existing_provider}.json"
    if [[ ! -e "$backup_file" ]]; then
      if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] ${name}: would preserve regular ${legacy_file} as ${backup_file}"
      else
        cp -p "$legacy_file" "$backup_file"
        chmod 0600 "$backup_file"
        log "${name}: preserved legacy ${legacy_file} -> ${backup_file}"
      fi
    fi
  fi

  [[ -f "$target_file" ]] || die "target provider config missing: ${target_file}"
  validate_target_config "$target_file" "$expected_provider" "$DRY_RUN"

  summary="$(read_json_summary "$target_file")" || die "invalid JSON in ${target_file}"
  IFS=$'\t' read -r _ _ sp_file <<<"$summary"
  if [[ ("$TARGET_PROVIDER" == "azure" || "$TARGET_PROVIDER" == "azure-students") && $SKIP_SECRET_CHECK -eq 0 ]]; then
    check_azure_secret_file "$sp_file"
  fi

  [[ -f "$env_file" ]] || die "controller env file missing: ${env_file}"
  desired_line="RA8_CI_CONTROLLER_CONFIG_FILE=${target_file}"
  current_cfg="$(read_env_config_file "$env_file")"

  if [[ $DRY_RUN -eq 1 ]]; then
    log "[dry-run] ${name}: would ensure mode 0600 on ${target_file}"
    if [[ "$current_cfg" != "$target_file" ]]; then
      log "[dry-run] ${name}: would set ${desired_line} in ${env_file}"
    else
      log "[dry-run] ${name}: ${env_file} already points to ${target_file}"
    fi
    if [[ -L "$legacy_file" ]]; then
      log "[dry-run] ${name}: would remove obsolete symlink ${legacy_file}"
    fi
  else
    chmod 0600 "$target_file"
    if [[ "$current_cfg" != "$target_file" ]] || ! grep -qxF "$desired_line" "$env_file"; then
      update_env_config_file "$env_file" "$target_file"
      log "${name}: updated RA8_CI_CONTROLLER_CONFIG_FILE -> ${target_file} in ${env_file}"
    else
      log "${name}: ${env_file} already points to ${target_file}"
    fi
    if [[ -L "$legacy_file" ]]; then
      rm -f "$legacy_file"
      log "${name}: removed obsolete symlink ${legacy_file}"
    fi
  fi

  if [[ $NO_RESTART -eq 0 ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      if [[ $DRY_RUN -eq 1 ]]; then
        if systemctl list-unit-files "$unit" >/dev/null 2>&1; then
          log "[dry-run] ${name}: would restart ${unit} (currently $(systemctl is-active "$unit" 2>/dev/null || printf 'inactive'))"
        else
          log "[dry-run] ${name}: systemd unit ${unit} not registered on this host"
        fi
      else
        if systemctl is-active --quiet "$unit" || systemctl is-enabled --quiet "$unit" 2>/dev/null; then
          systemctl restart "$unit"
          log "${name}: restarted ${unit}"
        else
          log "${name}: ${unit} is neither active nor enabled; skipping restart"
        fi
      fi
    else
      log "${name}: systemctl not found; skipping service restart"
    fi
  fi
}

run_selftest() {
  local self="$0"
  local tmp_dir=""
  tmp_dir="$(mktemp -d)"
  # Clean up temporary fixture directory even if an assertion fails.
  trap 'rm -rf "${tmp_dir:-}"' EXIT

  local sp_file="${tmp_dir}/azure-sp.json"
  printf '{"clientId":"test"}\n' >"$sp_file"
  chmod 0600 "$sp_file"

  cat >"${tmp_dir}/controller-ra8-firmware-proxmox.json" <<'JSON'
{"provider":"proxmox"}
JSON
  cat >"${tmp_dir}/controller-ra8-firmware-azure.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"fallback_config_file":"${tmp_dir}/controller-ra8-firmware-proxmox.json"}
JSON
  cat >"${tmp_dir}/controller-ra8-firmware-azure-students.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"fallback_config_file":"${tmp_dir}/controller-ra8-firmware-proxmox.json"}
JSON
  cat >"${tmp_dir}/controller-ra8-firmware-gcp.json" <<JSON
{"provider":"gcp","fallback_config_file":"${tmp_dir}/controller-ra8-firmware-proxmox.json"}
JSON
  chmod 0600 "${tmp_dir}"/controller-ra8-firmware-*.json

  printf 'RA8_CI_CONTROLLER_CONFIG_FILE=%s\n' "${tmp_dir}/controller-ra8-firmware.json" >"${tmp_dir}/controller-ra8-firmware.env"
  chmod 0640 "${tmp_dir}/controller-ra8-firmware.env"
  ln -sfn "controller-ra8-firmware-proxmox.json" "${tmp_dir}/controller-ra8-firmware.json"

  local status_out=""
  status_out="$("$self" --config-dir "$tmp_dir" --status)"
  [[ "$status_out" == *"ra8-firmware:"* ]] || die "selftest: status missing ra8-firmware"
  [[ "$status_out" == *"available=proxmox,azure,azure-students,gcp"* ]] || die "selftest: status missing providers: ${status_out}"

  # Dry-run must not mutate .env or remove symlink.
  "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --dry-run --no-restart >/dev/null 2>&1
  grep -qxF "RA8_CI_CONTROLLER_CONFIG_FILE=${tmp_dir}/controller-ra8-firmware.json" "${tmp_dir}/controller-ra8-firmware.env" ||
    die "selftest: --dry-run mutated .env"
  [[ -L "${tmp_dir}/controller-ra8-firmware.json" ]] || die "selftest: --dry-run removed symlink"

  # Switch through azure, azure-students, gcp, and proxmox.
  local prov=""
  for prov in azure azure-students gcp proxmox; do
    "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider "$prov" --no-restart >/dev/null 2>&1
    grep -qxF "RA8_CI_CONTROLLER_CONFIG_FILE=${tmp_dir}/controller-ra8-firmware-${prov}.json" "${tmp_dir}/controller-ra8-firmware.env" ||
      die "selftest: failed switching to ${prov}"
  done
  [[ ! -e "${tmp_dir}/controller-ra8-firmware.json" && ! -L "${tmp_dir}/controller-ra8-firmware.json" ]] ||
    die "selftest: obsolete symlink was not removed"

  # Legacy regular unsuffixed file preservation.
  printf '{"provider":"proxmox"}\n' >"${tmp_dir}/controller-ra8-emulator.json"
  chmod 0600 "${tmp_dir}/controller-ra8-emulator.json"
  printf '{"provider":"azure","provider_config":{"sp_credentials_file":"%s"}}\n' "$sp_file" >"${tmp_dir}/controller-ra8-emulator-azure.json"
  chmod 0600 "${tmp_dir}/controller-ra8-emulator-azure.json"
  printf 'RA8_CI_CONTROLLER_CONFIG_FILE=%s\n' "${tmp_dir}/controller-ra8-emulator.json" >"${tmp_dir}/controller-ra8-emulator.env"
  "$self" --config-dir "$tmp_dir" --controller ra8-emulator --provider azure --no-restart >/dev/null 2>&1
  [[ -f "${tmp_dir}/controller-ra8-emulator-proxmox.json" ]] || die "selftest: failed to preserve legacy regular file"

  # Reject world-readable SP file.
  chmod 0644 "$sp_file"
  if "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure-students --no-restart >/dev/null 2>&1; then
    die "selftest: accepted 0644 azure-sp.json"
  fi
  chmod 0600 "$sp_file"

  # Allow valid multi-hop fallback_config_file chain (azure -> azure-students -> proxmox).
  cat >"${tmp_dir}/controller-ra8-firmware-azure.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"fallback_config_file":"${tmp_dir}/controller-ra8-firmware-azure-students.json"}
JSON
  "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --no-restart >/dev/null 2>&1 ||
    die "selftest: rejected valid multi-hop fallback_config_file chain"

  # Allow valid fallback_config_files list.
  cat >"${tmp_dir}/controller-ra8-firmware-azure.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"fallback_config_files":["${tmp_dir}/controller-ra8-firmware-azure-students.json","${tmp_dir}/controller-ra8-firmware-proxmox.json"]}
JSON
  "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --no-restart >/dev/null 2>&1 ||
    die "selftest: rejected valid fallback_config_files"

  # Allow valid overflow_tiers list (including chained gcp -> proxmox and hyperv).
  cat >"${tmp_dir}/controller-ra8-firmware-hyperv.json" <<'JSON'
{"provider":"hyperv"}
JSON
  chmod 0600 "${tmp_dir}/controller-ra8-firmware-hyperv.json"
  cat >"${tmp_dir}/controller-ra8-firmware-azure.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"overflow_tiers":[{"config_file":"${tmp_dir}/controller-ra8-firmware-gcp.json","priority":5},{"config_file":"${tmp_dir}/controller-ra8-firmware-proxmox.json","priority":10},{"config_file":"${tmp_dir}/controller-ra8-firmware-hyperv.json","priority":20}]}
JSON
  "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --no-restart >/dev/null 2>&1 ||
    die "selftest: rejected valid overflow_tiers"

  # Reject cyclic fallback chains (azure -> gcp -> azure).
  cat >"${tmp_dir}/controller-ra8-firmware-gcp.json" <<JSON
{"provider":"gcp","fallback_config_file":"${tmp_dir}/controller-ra8-firmware-azure.json"}
JSON
  if "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --no-restart >/dev/null 2>&1; then
    die "selftest: accepted cyclic fallback chain"
  fi
  cat >"${tmp_dir}/controller-ra8-firmware-gcp.json" <<JSON
{"provider":"gcp","fallback_config_file":"${tmp_dir}/controller-ra8-firmware-proxmox.json"}
JSON

  # Reject conflicting fallback_config_file + overflow_tiers.
  cat >"${tmp_dir}/controller-ra8-firmware-azure.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"fallback_config_file":"${tmp_dir}/controller-ra8-firmware-proxmox.json","overflow_tiers":[{"config_file":"${tmp_dir}/controller-ra8-firmware-hyperv.json"}]}
JSON
  if "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --no-restart >/dev/null 2>&1; then
    die "selftest: accepted conflicting fallback_config_file and overflow_tiers"
  fi

  # Reject unsuffixed fallback_config_file.
  cat >"${tmp_dir}/controller-ra8-firmware-azure.json" <<JSON
{"provider":"azure","provider_config":{"sp_credentials_file":"${sp_file}"},"fallback_config_file":"${tmp_dir}/controller-ra8-firmware.json"}
JSON
  if "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider azure --no-restart >/dev/null 2>&1; then
    die "selftest: accepted unsuffixed fallback_config_file"
  fi

  # Allow direct switch to --provider hyperv and verify status output.
  "$self" --config-dir "$tmp_dir" --controller ra8-firmware --provider hyperv --no-restart >/dev/null 2>&1 ||
    die "selftest: rejected --provider hyperv"
  "$self" --config-dir "$tmp_dir" --controller ra8-firmware --status 2>&1 | grep -q 'hyperv' ||
    die "selftest: status did not report active hyperv provider"

  log "selftest passed"
}

main() {
  parse_args "$@"

  if [[ $SELFTEST -eq 1 ]]; then
    command -v python3 >/dev/null 2>&1 || die "python3 is required for selftest"
    run_selftest
    exit 0
  fi

  command -v python3 >/dev/null 2>&1 || die "python3 is required for JSON inspection"

  if [[ ${#CONTROLLERS[@]} -eq 0 ]]; then
    discover_controllers
  fi

  if [[ ${#CONTROLLERS[@]} -eq 0 ]]; then
    die "no controller-*.{env,json} configs found in ${CONFIG_DIR}"
  fi

  if [[ $STATUS_ONLY -eq 1 ]]; then
    print_status
    exit 0
  fi

  case "$TARGET_PROVIDER" in
    proxmox | azure | azure-students | gcp | hyperv) ;;
    *) die "--provider must be 'proxmox', 'azure', 'azure-students', 'gcp', or 'hyperv'" ;;
  esac

  local ctrl=""
  for ctrl in "${CONTROLLERS[@]}"; do
    switch_one "$ctrl"
  done
}

main "$@"
