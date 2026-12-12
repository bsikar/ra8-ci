#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Idempotently import existing live GCP burst guardrails into local OpenTofu state.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VAR_FILE=""
STATE_FILE=""
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage: import_existing.sh --var-file <path> [--state <path>] [--dry-run]

Options:
  --var-file <path>   Path to .tfvars file (e.g., gcp-burst.tfvars)
  --state <path>      Optional custom local state path passed to tofu import
  --dry-run           Print tofu import commands without modifying state
  -h, --help          Show this help
USAGE
}

while (($# > 0)); do
  case "$1" in
    --var-file)
      VAR_FILE="${2:?missing value for --var-file}"
      shift 2
      ;;
    --state)
      STATE_FILE="${2:?missing value for --state}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$VAR_FILE" ]]; then
  printf 'error: --var-file is required\n' >&2
  usage >&2
  exit 2
fi

if [[ ! -f "$VAR_FILE" ]]; then
  printf 'error: var file not found: %s\n' "$VAR_FILE" >&2
  exit 1
fi

VAR_FILE="$(cd "$(dirname "$VAR_FILE")" && pwd)/$(basename "$VAR_FILE")"
cd "$SCRIPT_DIR"

CONSOLE_ARGS=(-var-file="$VAR_FILE")
if [[ -n "$STATE_FILE" ]]; then
  CONSOLE_ARGS+=(-state="$STATE_FILE")
fi

CFG_JSON="$(
  tofu console "${CONSOLE_ARGS[@]}" <<'HCL'
jsonencode({
  project_id               = var.project_id
  region                   = var.region
  killswitch_topic_name    = var.killswitch_topic_name
  killswitch_function_name = var.killswitch_function_name
  enable_killswitch        = var.enable_killswitch
})
HCL
)"
CFG_JSON="$(python3 -c 'import json,sys; s=sys.stdin.read().strip(); print(json.loads(s) if s.startswith("\"") else s)' <<<"$CFG_JSON")"

PROJECT_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["project_id"])' <<<"$CFG_JSON")"
REGION="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["region"])' <<<"$CFG_JSON")"
TOPIC_NAME="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["killswitch_topic_name"])' <<<"$CFG_JSON")"
FUNC_NAME="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["killswitch_function_name"])' <<<"$CFG_JSON")"
ENABLE_KS="$(python3 -c 'import json,sys; print(str(json.load(sys.stdin)["enable_killswitch"]).lower())' <<<"$CFG_JSON")"

has_state() {
  local addr="$1"
  local args=()
  if [[ -n "$STATE_FILE" ]]; then
    args+=(-state="$STATE_FILE")
  fi
  tofu state show "${args[@]}" "$addr" >/dev/null 2>&1
}

run_import() {
  local addr="$1"
  local id="$2"
  if has_state "$addr"; then
    printf 'skip (in state): %s\n' "$addr"
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf 'DRY-RUN: tofu import -var-file=%s %s %s\n' "$VAR_FILE" "$addr" "$id"
    return 0
  fi
  local args=(-var-file="$VAR_FILE")
  if [[ -n "$STATE_FILE" ]]; then
    args+=(-state="$STATE_FILE")
  fi
  tofu import "${args[@]}" "$addr" "$id"
}

run_import "google_service_account.ci_runner" "projects/${PROJECT_ID}/serviceAccounts/ra8-ci-runner@${PROJECT_ID}.iam.gserviceaccount.com"

if [[ "$ENABLE_KS" == "true" ]]; then
  run_import "google_pubsub_topic.billing_killswitch[0]" "projects/${PROJECT_ID}/topics/${TOPIC_NAME}"
  run_import "google_service_account.billing_killswitch[0]" "projects/${PROJECT_ID}/serviceAccounts/billing-killswitch-sa@${PROJECT_ID}.iam.gserviceaccount.com"
  run_import "google_cloudfunctions2_function.billing_killswitch[0]" "projects/${PROJECT_ID}/locations/${REGION}/functions/${FUNC_NAME}"
fi
