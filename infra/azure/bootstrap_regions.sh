#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# infra/azure/bootstrap_regions.sh -- idempotently provision Azure runner
# resource groups, zero-NAT-Gateway VNets/subnets/NSGs, least-privilege SP
# RBAC, and monthly cost-alert budgets across approved US regions.

set -euo pipefail

SUBSCRIPTION_ID="${AZURE_SUBSCRIPTION_ID:-00000000-0000-0000-0000-000000000001}"
REGIONS_CSV="${AZURE_REGIONS:-centralus,eastus2,westus2,northcentralus,southcentralus,eastus,westus,westcentralus}"
IMAGE_REGION="${AZURE_IMAGE_REGION:-centralus}"
IMAGE_RG="${AZURE_IMAGE_RG:-rg-ra8ci-images}"
RUNNER_RG_PREFIX="${AZURE_RUNNER_RG_PREFIX:-rg-ra8ci-runners-}"
VNET_PREFIX="${AZURE_VNET_PREFIX:-vnet-ra8ci-}"
NSG_PREFIX="${AZURE_NSG_PREFIX:-nsg-ra8ci-runners-}"
SUBNET_NAME="${AZURE_SUBNET_NAME:-snet-runners}"
CIDR_PREFIX="${AZURE_CIDR_PREFIX:-10.241}"
CIDR_START_OCTET="${AZURE_CIDR_START_OCTET:-0}"
SSH_SOURCE_CIDRS="${AZURE_SSH_SOURCE_CIDRS:-auto}"
SP_NAME="${AZURE_SP_NAME:-ra8-ci-azure-runner}"
SP_OBJECT_ID="${AZURE_SP_OBJECT_ID:-}"
SP_FILE="${AZURE_SP_FILE:-/etc/ra8-ci/azure-sp.json}"
BUDGET_NAME="${AZURE_BUDGET_NAME:-ra8ci-free-trial-200}"
BUDGET_AMOUNT="${AZURE_BUDGET_AMOUNT:-200}"
BUDGET_START="${AZURE_BUDGET_START:-$(date -u +%Y-%m-01)}"
BUDGET_END="${AZURE_BUDGET_END:-2027-01-31}"
SKIP_SP=0
SKIP_RBAC=0
SKIP_BUDGET=0
DRY_RUN=0

usage() {
  cat <<'USAGE'
Usage: bootstrap_regions.sh [options]

Options:
  --subscription-id <id>     Target Azure subscription UUID
  --regions <csv>            Comma-separated Azure regions
  --image-region <region>    Region for rg-ra8ci-images (default: centralus)
  --cidr-prefix <a.b>        /16 prefix for per-region /24 subnets (default: 10.241)
  --cidr-start-octet <n>     Starting third octet for /24 subnets (default: 0)
  --ssh-source-cidrs <csv>   Comma-separated CIDRs for inbound 22/TCP, 'auto', or 'none'
  --sp-name <name>           Service principal display name (default: ra8-ci-azure-runner)
  --sp-object-id <id>        Existing SP object ID for RBAC assignment (optional with --skip-sp)
  --sp-file <path>           Mode-0600 output path for SP credentials JSON
  --skip-sp                  Reuse existing SP without creating/rotating credentials (still assigns RBAC)
  --skip-rbac                Skip all Azure RBAC role assignments
  --budget-name <name>       Consumption budget resource name
  --budget-amount <dollars>  Monthly budget ceiling in USD (default: 200)
  --budget-start <date>      Budget start date YYYY-MM-DD
  --budget-end <date>        Budget end date YYYY-MM-DD
  --skip-budget              Do not create/update consumption budget
  --dry-run                  Print planned actions without mutating Azure
  -h, --help                 Show this help
USAGE
}

while (($# > 0)); do
  case "$1" in
    --subscription-id)
      SUBSCRIPTION_ID="${2:?missing value for --subscription-id}"
      shift 2
      ;;
    --regions)
      REGIONS_CSV="${2:?missing value for --regions}"
      shift 2
      ;;
    --image-region)
      IMAGE_REGION="${2:?missing value for --image-region}"
      shift 2
      ;;
    --cidr-prefix)
      CIDR_PREFIX="${2:?missing value for --cidr-prefix}"
      shift 2
      ;;
    --cidr-start-octet)
      CIDR_START_OCTET="${2:?missing value for --cidr-start-octet}"
      shift 2
      ;;
    --ssh-source-cidrs)
      SSH_SOURCE_CIDRS="${2:?missing value for --ssh-source-cidrs}"
      shift 2
      ;;
    --sp-name)
      SP_NAME="${2:?missing value for --sp-name}"
      shift 2
      ;;
    --sp-object-id)
      SP_OBJECT_ID="${2:?missing value for --sp-object-id}"
      shift 2
      ;;
    --sp-file)
      SP_FILE="${2:?missing value for --sp-file}"
      shift 2
      ;;
    --skip-sp)
      SKIP_SP=1
      shift
      ;;
    --skip-rbac)
      SKIP_RBAC=1
      shift
      ;;
    --budget-name)
      BUDGET_NAME="${2:?missing value for --budget-name}"
      shift 2
      ;;
    --budget-amount)
      BUDGET_AMOUNT="${2:?missing value for --budget-amount}"
      shift 2
      ;;
    --budget-start)
      BUDGET_START="${2:?missing value for --budget-start}"
      shift 2
      ;;
    --budget-end)
      BUDGET_END="${2:?missing value for --budget-end}"
      shift 2
      ;;
    --skip-budget)
      SKIP_BUDGET=1
      shift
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

run_az() {
  if ((DRY_RUN)); then
    printf '[dry-run] az'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  az "$@"
}

resolve_ssh_cidrs() {
  if [[ "$SSH_SOURCE_CIDRS" == "none" || -z "$SSH_SOURCE_CIDRS" ]]; then
    printf ''
    return 0
  fi
  if [[ "$SSH_SOURCE_CIDRS" == "auto" ]]; then
    if ((DRY_RUN)); then
      printf '192.0.2.1/32'
      return 0
    fi
    local ip
    ip="$(curl -fsS --max-time 8 https://api.ipify.org)"
    printf '%s/32' "$ip"
    return 0
  fi
  printf '%s' "$SSH_SOURCE_CIDRS"
}

ensure_providers() {
  local providers=(
    Microsoft.Compute
    Microsoft.Network
    Microsoft.Storage
    Microsoft.ManagedIdentity
    Microsoft.KeyVault
    Microsoft.Consumption
  )
  local p
  for p in "${providers[@]}"; do
    if ((DRY_RUN)); then
      run_az provider register --namespace "$p"
      continue
    fi
    local state
    state="$(az provider show --namespace "$p" --query registrationState -o tsv 2>/dev/null || echo Unregistered)"
    if [[ "$state" != "Registered" ]]; then
      az provider register --namespace "$p" -o none
    fi
  done
}

ensure_budget() {
  local sub="$1"
  if ((DRY_RUN)); then
    printf '[dry-run] PUT Microsoft.Consumption/budgets/%s amount=%s\n' "$BUDGET_NAME" "$BUDGET_AMOUNT"
    return 0
  fi
  python3 - "$sub" "$BUDGET_NAME" "$BUDGET_AMOUNT" "$BUDGET_START" "$BUDGET_END" <<'PY' |
import json
import sys

sub, name, amount_raw, start_d, end_d = sys.argv[1:6]
body = {
    "properties": {
        "category": "Cost",
        "amount": float(amount_raw),
        "timeGrain": "Monthly",
        "timePeriod": {
            "startDate": f"{start_d}T00:00:00Z",
            "endDate": f"{end_d}T00:00:00Z",
        },
        "notifications": {
            f"Actual_Gt_{pct}_Percent": {
                "enabled": True,
                "operator": "GreaterThan",
                "threshold": pct,
                "thresholdType": "Actual",
                "contactRoles": ["Owner"],
            }
            for pct in (25, 50, 75, 90)
        },
    }
}
print(json.dumps(body))
PY
    az rest --method PUT \
      --uri "https://management.azure.com/subscriptions/${sub}/providers/Microsoft.Consumption/budgets/${BUDGET_NAME}?api-version=2023-11-01" \
      --body @- -o none
}

assign_rbac() {
  local sub="$1"
  local sp_obj_id="$2"
  shift 2
  local runner_rgs=("$@")
  local rg role scope
  for rg in "${runner_rgs[@]}"; do
    scope="/subscriptions/${sub}/resourceGroups/${rg}"
    for role in "Virtual Machine Contributor" "Network Contributor"; do
      az role assignment create \
        --assignee-object-id "$sp_obj_id" \
        --assignee-principal-type ServicePrincipal \
        --role "$role" \
        --scope "$scope" -o none
    done
  done
  az role assignment create \
    --assignee-object-id "$sp_obj_id" \
    --assignee-principal-type ServicePrincipal \
    --role "Reader" \
    --scope "/subscriptions/${sub}/resourceGroups/${IMAGE_RG}" -o none
  az role assignment create \
    --assignee-object-id "$sp_obj_id" \
    --assignee-principal-type ServicePrincipal \
    --role "Cost Management Reader" \
    --scope "/subscriptions/${sub}" -o none
}

resolve_existing_sp_object_id() {
  if [[ -n "$SP_OBJECT_ID" ]]; then
    printf '%s' "$SP_OBJECT_ID"
    return 0
  fi
  local app_id=""
  if [[ -s "$SP_FILE" ]]; then
    app_id="$(
      python3 -B -I - "$SP_FILE" <<'PY' 2>/dev/null || true
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    data = json.load(fh)
for k in ("client_id", "clientId", "appId"):
    val = str(data.get(k, "")).strip()
    if val:
        print(val)
        break
PY
    )"
  fi
  if [[ -z "$app_id" ]]; then
    app_id="$(az ad app list --display-name "$SP_NAME" --query '[0].appId' -o tsv 2>/dev/null || true)"
  fi
  if [[ -n "$app_id" ]]; then
    az ad sp list --filter "appId eq '$app_id'" --query '[0].id' -o tsv 2>/dev/null || true
    return 0
  fi
  az ad sp list --display-name "$SP_NAME" --query '[0].id' -o tsv 2>/dev/null || true
}

ensure_sp_and_rbac() {
  local sub="$1"
  shift
  local runner_rgs=("$@")
  local sp_dir
  sp_dir="$(dirname "$SP_FILE")"
  if ((DRY_RUN)); then
    if ((SKIP_SP)); then
      printf '[dry-run] reuse existing SP %s (no credential rotation)' "${SP_OBJECT_ID:-$SP_NAME}"
    else
      printf '[dry-run] ensure SP %s, write %s (0600)' "$SP_NAME" "$SP_FILE"
    fi
    if ((!SKIP_RBAC)); then
      printf ', assign VM/Network Contributor on %d runner RGs, Reader on %s, and Cost Management Reader on /subscriptions/%s' \
        "${#runner_rgs[@]}" "$IMAGE_RG" "$sub"
    fi
    printf '\n'
    return 0
  fi

  local sp_obj_id=""
  if ((SKIP_SP)); then
    if ((SKIP_RBAC)); then
      return 0
    fi
    sp_obj_id="$(resolve_existing_sp_object_id)"
    if [[ -z "$sp_obj_id" ]]; then
      printf 'error: --skip-sp could not resolve existing service principal (name=%s, sp_file=%s); pass --sp-object-id <id> or --skip-rbac\n' \
        "$SP_NAME" "$SP_FILE" >&2
      exit 1
    fi
  else
    mkdir -p "$sp_dir"
    chmod 700 "$sp_dir"

    local app_id
    app_id="$(az ad app list --display-name "$SP_NAME" --query '[0].appId' -o tsv 2>/dev/null || true)"
    if [[ -z "$app_id" ]]; then
      app_id="$(az ad app create --display-name "$SP_NAME" --query appId -o tsv)"
    fi
    sp_obj_id="$(az ad sp list --filter "appId eq '$app_id'" --query '[0].id' -o tsv 2>/dev/null || true)"
    if [[ -z "$sp_obj_id" ]]; then
      sp_obj_id="$(az ad sp create --id "$app_id" --query id -o tsv)"
    fi

    if [[ ! -s "$SP_FILE" ]]; then
      local tenant_id
      tenant_id="$(az account show --query tenantId -o tsv)"
      (
        umask 077
        tmp_file="$(mktemp "${sp_dir}/.azure-sp.XXXXXX")"
        trap 'rm -f -- "$tmp_file"' EXIT
        secret="$(az ad app credential reset --id "$app_id" --display-name "ra8-ci-controller" --years 2 --query password -o tsv)"
        printf '%s' "$secret" | python3 -B -I -c '
import json
import sys

tenant_id, sub_id, client_id = sys.argv[1:4]
print(
    json.dumps(
        {
            "tenant_id": tenant_id,
            "subscription_id": sub_id,
            "client_id": client_id,
            "client_secret": sys.stdin.read(),
        },
        indent=2,
    )
)
' "$tenant_id" "$sub" "$app_id" >"$tmp_file"
        chmod 600 "$tmp_file"
        mv -f "$tmp_file" "$SP_FILE"
      )
      printf 'Wrote service principal credentials to %s (mode 0600, client_id=%s)\n' "$SP_FILE" "$app_id"
    else
      printf 'Service principal credentials already exist at %s (client_id=%s); skipping secret reset\n' "$SP_FILE" "$app_id"
    fi
  fi

  if ((!SKIP_RBAC)); then
    assign_rbac "$sub" "$sp_obj_id" "${runner_rgs[@]}"
  fi
}

IFS=',' read -r -a REGIONS <<<"$REGIONS_CSV"
if ((${#REGIONS[@]} == 0)); then
  printf 'error: --regions must specify at least one region\n' >&2
  exit 2
fi

run_az account set --subscription "$SUBSCRIPTION_ID"
ensure_providers

run_az group create \
  --name "$IMAGE_RG" \
  --location "$IMAGE_REGION" \
  --tags managed-by=ra8-ci purpose=images -o none

SSH_CIDRS_CSV="$(resolve_ssh_cidrs)"
IFS=',' read -r -a SSH_CIDRS <<<"$SSH_CIDRS_CSV"

RUNNER_RGS=()
for idx in "${!REGIONS[@]}"; do
  region="${REGIONS[$idx]}"
  rg="${RUNNER_RG_PREFIX}${region}"
  vnet="${VNET_PREFIX}${region}"
  nsg="${NSG_PREFIX}${region}"
  octet=$((CIDR_START_OCTET + idx))
  if ((octet < 0 || octet > 255)); then
    printf 'error: computed subnet third octet %d out of range [0,255]\n' "$octet" >&2
    exit 2
  fi
  cidr="${CIDR_PREFIX}.${octet}.0/24"
  RUNNER_RGS+=("$rg")

  run_az group create \
    --name "$rg" \
    --location "$region" \
    --tags managed-by=ra8-ci purpose=runners region="$region" -o none

  run_az network nsg create \
    --resource-group "$rg" \
    --name "$nsg" \
    --location "$region" \
    --tags managed-by=ra8-ci purpose=runners region="$region" -o none

  if [[ -n "$SSH_CIDRS_CSV" ]]; then
    run_az network nsg rule create \
      --resource-group "$rg" \
      --nsg-name "$nsg" \
      --name AllowLabSSH \
      --priority 100 \
      --direction Inbound \
      --access Allow \
      --protocol Tcp \
      --source-address-prefixes "${SSH_CIDRS[@]}" \
      --source-port-ranges '*' \
      --destination-address-prefixes '*' \
      --destination-port-ranges 22 -o none
  fi

  run_az network nsg rule create \
    --resource-group "$rg" \
    --nsg-name "$nsg" \
    --name DenyInternetInbound \
    --priority 4000 \
    --direction Inbound \
    --access Deny \
    --protocol '*' \
    --source-address-prefixes Internet \
    --source-port-ranges '*' \
    --destination-address-prefixes '*' \
    --destination-port-ranges '*' -o none

  run_az network vnet create \
    --resource-group "$rg" \
    --name "$vnet" \
    --location "$region" \
    --address-prefixes "$cidr" \
    --subnet-name "$SUBNET_NAME" \
    --subnet-prefixes "$cidr" \
    --network-security-group "$nsg" \
    --tags managed-by=ra8-ci purpose=runners region="$region" -o none

  if ((!DRY_RUN)); then
    subnet_id="$(az network vnet subnet show --resource-group "$rg" --vnet-name "$vnet" --name "$SUBNET_NAME" --query id -o tsv)"
    printf 'READY region=%s rg=%s subnet_id=%s\n' "$region" "$rg" "$subnet_id"
  fi
done

if ((!SKIP_SP || !SKIP_RBAC)); then
  ensure_sp_and_rbac "$SUBSCRIPTION_ID" "${RUNNER_RGS[@]}"
fi

if ((!SKIP_BUDGET)); then
  ensure_budget "$SUBSCRIPTION_ID"
fi
