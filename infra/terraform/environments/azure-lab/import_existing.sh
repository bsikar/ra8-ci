#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Idempotently import existing live Azure static infrastructure for an
# azure-lab subscription (Free Trial or Students) into local OpenTofu state.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VAR_FILE=""
STATE_FILE=""
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage: import_existing.sh --var-file <path> [--state <path>] [--dry-run]

Options:
  --var-file <path>   Path to .tfvars file (e.g., free-trial.tfvars)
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

eval_tf_json() {
  local expr="$1"
  printf '%s\n' "$expr" | tofu console -var-file="$VAR_FILE" 2>/dev/null | python3 -c '
import json, re, sys
raw = sys.stdin.read().strip()
# tofu console wraps strings in quotes or HCL; jsonencode(...) outputs a JSON-escaped string
if raw.startswith("\"") and raw.endswith("\""):
    raw = json.loads(raw)
print(raw)
'
}

CONSOLE_ARGS=(-var-file="$VAR_FILE")
if [[ -n "$STATE_FILE" ]]; then
  CONSOLE_ARGS+=(-state="$STATE_FILE")
fi
CFG_JSON="$(
  tofu console "${CONSOLE_ARGS[@]}" <<'HCL'
jsonencode({
  subscription_id                 = var.subscription_id
  image_rg_name                   = var.image_rg_name
  runner_rg_prefix                = var.runner_rg_prefix
  vnet_prefix                     = var.vnet_prefix
  nsg_prefix                      = var.nsg_prefix
  subnet_name                     = var.subnet_name
  enable_gallery                  = var.enable_gallery
  gallery_name                    = var.gallery_name
  create_linux_image_definition   = var.create_linux_image_definition
  create_windows_image_definition = var.create_windows_image_definition
  service_principal_object_id     = var.service_principal_object_id
  grant_cost_management_reader    = var.grant_cost_management_reader
  enable_budget                   = var.enable_budget
  budget_name                     = var.budget_name
  enable_dashboard                = var.enable_dashboard
  dashboard_name                  = var.dashboard_name
  regions                         = keys(var.regions)
})
HCL
)"

PARSED_JSON="$(python3 -c '
import json, sys
s = sys.stdin.read().strip()
if s.startswith("\"") and s.endswith("\""):
    s = json.loads(s)
json.loads(s)
print(s)
' <<<"$CFG_JSON")"

mapfile -t STATE_ITEMS < <(
  if [[ -n "$STATE_FILE" && -f "$STATE_FILE" ]]; then
    tofu state list -state="$STATE_FILE" 2>/dev/null || true
  elif [[ -z "$STATE_FILE" ]]; then
    tofu state list 2>/dev/null || true
  fi
)

in_state() {
  local addr="$1"
  local item
  for item in "${STATE_ITEMS[@]}"; do
    if [[ "$item" == "$addr" ]]; then
      return 0
    fi
  done
  return 1
}

import_one() {
  local addr="$1"
  local id="$2"
  if in_state "$addr"; then
    printf 'skip (already in state): %s\n' "$addr"
    return 0
  fi
  local cmd=(tofu import -var-file="$VAR_FILE")
  if [[ -n "$STATE_FILE" ]]; then
    cmd+=(-state="$STATE_FILE")
  fi
  cmd+=("$addr" "$id")
  if ((DRY_RUN)); then
    printf '[dry-run]'
    printf ' %q' "${cmd[@]}"
    printf '\n'
    return 0
  fi
  printf 'importing: %s\n' "$addr"
  "${cmd[@]}" >/dev/null
  STATE_ITEMS+=("$addr")
}

SUB_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["subscription_id"])' <<<"$PARSED_JSON")"
SP_OBJ_ID="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["service_principal_object_id"])' <<<"$PARSED_JSON")"

ROLES_JSON="[]"
if [[ -n "$SP_OBJ_ID" ]]; then
  ROLES_JSON="$(az role assignment list --subscription "$SUB_ID" --assignee "$SP_OBJ_ID" --all -o json)"
fi

DASHBOARD_EXISTS=0
ENABLE_DASHBOARD="$(python3 -c 'import json,sys; print("1" if json.load(sys.stdin)["enable_dashboard"] else "0")' <<<"$PARSED_JSON")"
if [[ "$ENABLE_DASHBOARD" == "1" ]]; then
  DASH_NAME="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["dashboard_name"])' <<<"$PARSED_JSON")"
  IMG_RG="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["image_rg_name"])' <<<"$PARSED_JSON")"
  if az resource show --subscription "$SUB_ID" --ids "/subscriptions/${SUB_ID}/resourceGroups/${IMG_RG}/providers/Microsoft.Portal/dashboards/${DASH_NAME}" -o none 2>/dev/null; then
    DASHBOARD_EXISTS=1
  fi
fi

while IFS=$'\t' read -r addr rid; do
  [[ -n "$addr" && -n "$rid" ]] || continue
  import_one "$addr" "$rid"
done < <(
  python3 - "$PARSED_JSON" "$ROLES_JSON" "$DASHBOARD_EXISTS" <<'PY'
import json
import sys

cfg = json.loads(sys.argv[1])
roles = json.loads(sys.argv[2])
dashboard_exists = sys.argv[3] == "1"

sub = cfg["subscription_id"]
img_rg = cfg["image_rg_name"]
rg_prefix = cfg["runner_rg_prefix"]
vnet_prefix = cfg["vnet_prefix"]
nsg_prefix = cfg["nsg_prefix"]
subnet_name = cfg["subnet_name"]

print(f"azurerm_resource_group.images\t/subscriptions/{sub}/resourceGroups/{img_rg}")

if cfg["enable_gallery"]:
    g = cfg["gallery_name"]
    gid = f"/subscriptions/{sub}/resourceGroups/{img_rg}/providers/Microsoft.Compute/galleries/{g}"
    print(f"azurerm_shared_image_gallery.runners[0]\t{gid}")
    if cfg["create_linux_image_definition"]:
        print(f"azurerm_shared_image.linux[0]\t{gid}/images/ra8ci-linux-ubuntu2404")
    if cfg["create_windows_image_definition"]:
        print(f"azurerm_shared_image.windows[0]\t{gid}/images/ra8ci-win-2025")

if cfg["enable_budget"]:
    b = cfg["budget_name"]
    print(f"azurerm_consumption_budget_subscription.monthly[0]\t/subscriptions/{sub}/providers/Microsoft.Consumption/budgets/{b}")

if cfg["enable_dashboard"] and dashboard_exists:
    d = cfg["dashboard_name"]
    print(f"azurerm_portal_dashboard.command_center[0]\t/subscriptions/{sub}/resourceGroups/{img_rg}/providers/Microsoft.Portal/dashboards/{d}")

role_map = {}
for item in roles:
    key = (item.get("scope", "").lower(), item.get("roleDefinitionName", ""))
    role_map[key] = item["id"]

if cfg["service_principal_object_id"]:
    img_scope = f"/subscriptions/{sub}/resourceGroups/{img_rg}".lower()
    if (img_scope, "Reader") in role_map:
        print(f"azurerm_role_assignment.images_reader[0]\t{role_map[(img_scope, 'Reader')]}")
    if cfg["grant_cost_management_reader"]:
        sub_scope = f"/subscriptions/{sub}".lower()
        if (sub_scope, "Cost Management Reader") in role_map:
            print(f"azurerm_role_assignment.cost_management_reader[0]\t{role_map[(sub_scope, 'Cost Management Reader')]}")

for region in sorted(cfg["regions"]):
    rg = f"{rg_prefix}{region}"
    vnet = f"{vnet_prefix}{region}"
    nsg = f"{nsg_prefix}{region}"
    rg_id = f"/subscriptions/{sub}/resourceGroups/{rg}"
    nsg_id = f"{rg_id}/providers/Microsoft.Network/networkSecurityGroups/{nsg}"
    vnet_id = f"{rg_id}/providers/Microsoft.Network/virtualNetworks/{vnet}"
    subnet_id = f"{vnet_id}/subnets/{subnet_name}"

    print(f'azurerm_resource_group.runners["{region}"]\t{rg_id}')
    print(f'azurerm_network_security_group.runners["{region}"]\t{nsg_id}')
    print(f'azurerm_network_security_rule.allow_lab_ssh["{region}"]\t{nsg_id}/securityRules/AllowLabSSH')
    print(f'azurerm_network_security_rule.deny_internet_inbound["{region}"]\t{nsg_id}/securityRules/DenyInternetInbound')
    print(f'azurerm_virtual_network.runners["{region}"]\t{vnet_id}')
    print(f'azurerm_subnet.runners["{region}"]\t{subnet_id}')
    print(f'azurerm_subnet_network_security_group_association.runners["{region}"]\t{subnet_id}')

    if cfg["service_principal_object_id"]:
        sc = rg_id.lower()
        if (sc, "Virtual Machine Contributor") in role_map:
            print(f'azurerm_role_assignment.runner_vm_contributor["{region}"]\t{role_map[(sc, "Virtual Machine Contributor")]}')
        if (sc, "Network Contributor") in role_map:
            print(f'azurerm_role_assignment.runner_network_contributor["{region}"]\t{role_map[(sc, "Network Contributor")]}')
PY
)
