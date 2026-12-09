#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Switch ra8-ci GitHub scale-set controller configurations between "azure" and
# "proxmox" using atomic symlinks under /etc/ra8-ci and restart active units.

set -euo pipefail

CONFIG_DIR="${RA8_CI_CONFIG_DIR:-/etc/ra8-ci}"
TARGET_PROVIDER=""
DRY_RUN=0
NO_RESTART=0
STATUS_ONLY=0
SKIP_SECRET_CHECK=0
CONTROLLERS=()

usage() {
  cat <<'USAGE'
Usage: switch_provider.sh [options]

Options:
  --provider <azure|proxmox>  Target runner provider to activate
  --controller <name>         Controller instance name (repeatable; defaults to
                              discovered controller-*.json in --config-dir)
  --config-dir <dir>          Controller config directory (default: /etc/ra8-ci)
  --dry-run                   Validate configs and print actions without mutating
  --no-restart                Update symlinks/env without restarting systemd units
  --skip-secret-check         Skip /etc/ra8-ci/azure-sp.json permission check
  --status                    Show currently active provider for each controller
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
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

command -v python3 >/dev/null 2>&1 || die "python3 is required for JSON inspection"

read_json_provider() {
  local json_path="$1"
  python3 - "$json_path" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
provider = data.get("provider", "")
if not isinstance(provider, str) or not provider:
    raise SystemExit("missing provider field")
print(provider)
PY
}

discover_controllers() {
  local -A seen=()
  local path base name
  shopt -s nullglob
  for path in "${CONFIG_DIR}"/controller-*.json; do
    base="${path##*/}"
    name="${base#controller-}"
    name="${name%.azure.json}"
    name="${name%.proxmox.json}"
    name="${name%.json}"
    if [[ -n "$name" && -z "${seen[$name]:-}" ]]; then
      seen["$name"]=1
      CONTROLLERS+=("$name")
    fi
  done
  shopt -u nullglob
}

if [[ ${#CONTROLLERS[@]} -eq 0 ]]; then
  discover_controllers
fi

if [[ ${#CONTROLLERS[@]} -eq 0 ]]; then
  die "no controller-*.json configs found in ${CONFIG_DIR}"
fi

print_status() {
  local name active_path resolved provider env_path
  for name in "${CONTROLLERS[@]}"; do
    active_path="${CONFIG_DIR}/controller-${name}.json"
    env_path="${CONFIG_DIR}/controller-${name}.env"
    if [[ -L "$active_path" ]]; then
      resolved="$(readlink "$active_path")"
      provider="$(read_json_provider "$active_path" 2>/dev/null || printf 'invalid')"
      printf '%s: provider=%s symlink=%s -> %s' "$name" "$provider" "$active_path" "$resolved"
    elif [[ -f "$active_path" ]]; then
      provider="$(read_json_provider "$active_path" 2>/dev/null || printf 'invalid')"
      printf '%s: provider=%s file=%s' "$name" "$provider" "$active_path"
    else
      printf '%s: missing (%s)' "$name" "$active_path"
    fi
    if [[ -f "$env_path" ]]; then
      printf ' env=present\n'
    else
      printf ' env=absent\n'
    fi
  done
}

if [[ $STATUS_ONLY -eq 1 ]]; then
  print_status
  exit 0
fi

case "$TARGET_PROVIDER" in
  azure|proxmox) ;;
  *) die "--provider must be 'azure' or 'proxmox'" ;;
esac

if [[ "$TARGET_PROVIDER" == "azure" && $SKIP_SECRET_CHECK -eq 0 ]]; then
  sp_file="${CONFIG_DIR}/azure-sp.json"
  if [[ ! -f "$sp_file" ]]; then
    if [[ $DRY_RUN -eq 1 ]]; then
      log "[dry-run] warning: ${sp_file} not found yet"
    else
      die "missing ${sp_file} (expected 0600 Azure service principal JSON)"
    fi
  else
    sp_mode="$(stat -c '%a' "$sp_file")"
    if [[ "$sp_mode" != "600" ]]; then
      die "${sp_file} has permissions ${sp_mode}, expected 600"
    fi
  fi
fi

switch_one() {
  local name="$1"
  local active_link="${CONFIG_DIR}/controller-${name}.json"
  local target_file="${CONFIG_DIR}/controller-${name}.${TARGET_PROVIDER}.json"
  local target_rel="controller-${name}.${TARGET_PROVIDER}.json"
  local env_file="${CONFIG_DIR}/controller-${name}.env"
  local existing_provider=""
  local actual_provider=""
  local backup_file=""
  local tmp_link=""
  local unit="ra8-ci-controller@${name}.service"

  # If active config is currently a regular file (first switch from legacy Ansible layout),
  # preserve it under controller-<name>.<provider>.json before symlinking.
  if [[ -f "$active_link" && ! -L "$active_link" ]]; then
    existing_provider="$(read_json_provider "$active_link")" || die "invalid JSON in ${active_link}"
    backup_file="${CONFIG_DIR}/controller-${name}.${existing_provider}.json"
    if [[ ! -e "$backup_file" ]]; then
      if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] would preserve regular ${active_link} as ${backup_file}"
      else
        cp -p "$active_link" "$backup_file"
        chmod 0600 "$backup_file"
        log "preserved existing ${active_link} -> ${backup_file}"
      fi
    fi
  fi

  [[ -f "$target_file" ]] || die "target provider config missing: ${target_file}"
  actual_provider="$(read_json_provider "$target_file")" || die "invalid JSON in ${target_file}"
  [[ "$actual_provider" == "$TARGET_PROVIDER" ]] || die "${target_file} has provider=${actual_provider}, want ${TARGET_PROVIDER}"

  if [[ $DRY_RUN -eq 1 ]]; then
    log "[dry-run] ${name}: would symlink ${active_link} -> ${target_rel}"
  else
    chmod 0600 "$target_file"
    tmp_link="${CONFIG_DIR}/.controller-${name}.json.tmp.$$"
    ln -sfn "$target_rel" "$tmp_link"
    mv -Tf "$tmp_link" "$active_link"
    log "${name}: activated ${active_link} -> ${target_rel}"
  fi

  if [[ -f "$env_file" ]]; then
    local desired_line="RA8_CI_CONTROLLER_CONFIG_FILE=${active_link}"
    if grep -q '^RA8_CI_CONTROLLER_CONFIG_FILE=' "$env_file"; then
      if ! grep -qxF "$desired_line" "$env_file"; then
        if [[ $DRY_RUN -eq 1 ]]; then
          log "[dry-run] ${name}: would update RA8_CI_CONTROLLER_CONFIG_FILE in ${env_file}"
        else
          python3 - "$env_file" "$desired_line" <<'PY'
import sys
path, line = sys.argv[1], sys.argv[2]
with open(path, "r", encoding="utf-8") as fh:
    lines = fh.read().splitlines()
out = [line if item.startswith("RA8_CI_CONTROLLER_CONFIG_FILE=") else item for item in lines]
with open(path, "w", encoding="utf-8") as fh:
    fh.write("\n".join(out) + "\n")
PY
          log "${name}: updated RA8_CI_CONTROLLER_CONFIG_FILE in ${env_file}"
        fi
      fi
    else
      if [[ $DRY_RUN -eq 1 ]]; then
        log "[dry-run] ${name}: would append ${desired_line} to ${env_file}"
      else
        printf '%s\n' "$desired_line" >>"$env_file"
        log "${name}: appended ${desired_line} to ${env_file}"
      fi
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

for ctrl in "${CONTROLLERS[@]}"; do
  switch_one "$ctrl"
done
