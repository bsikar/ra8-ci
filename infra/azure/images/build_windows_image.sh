#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Build and capture the pre-baked RA8 CI Windows Server 2022 Gen2 VM image into
# Azure Compute Gallery (ra8ci_gallery/images/ra8ci-win-2022).
#
# Uses ONLY the free MicrosoftWindowsServer:WindowsServer:2022-datacenter-g2:latest
# Marketplace SKU and guarantees cleanup of all ephemeral builder resources
# (VM, NIC, OS disk, PIP, NSG, VNet) on exit or failure.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SETUP_SCRIPT="${SCRIPT_DIR}/setup_windows_image.ps1"

SUBSCRIPTION_ID="${AZURE_SUBSCRIPTION_ID:-00000000-0000-0000-0000-000000000001}"
RESOURCE_GROUP="${RA8_AZURE_IMAGES_RG:-rg-ra8ci-images}"
LOCATION="${RA8_AZURE_IMAGES_LOCATION:-centralus}"
GALLERY_NAME="${RA8_AZURE_GALLERY_NAME:-ra8ci_gallery}"
IMAGE_DEF="${RA8_AZURE_WINDOWS_IMAGE_DEF:-ra8ci-win-2022}"
IMAGE_VERSION="${RA8_AZURE_IMAGE_VERSION:-0.1.0}"
VM_SIZE="${RA8_AZURE_WINDOWS_BUILDER_SIZE:-Standard_D4ads_v7}"
BASE_IMAGE="${RA8_AZURE_WINDOWS_BASE_IMAGE:-MicrosoftWindowsServer:WindowsServer:2022-datacenter-g2:latest}"
TARGET_REGIONS_CSV="${RA8_AZURE_IMAGE_REGIONS:-centralus,eastus2}"
ADMIN_USER="ra8build"
CANDIDATE_MODE="0"
MANIFEST_CHECK="${SCRIPT_DIR}/../../images/manifest_check.py"

BUILD_ID="ra8ci-imgbld-win-$(date -u +%Y%m%d%H%M%S)-$$"
VM_NAME="${BUILD_ID}-vm"
VNET_NAME="${BUILD_ID}-vnet"
SUBNET_NAME="builder"
NSG_NAME="${BUILD_ID}-nsg"
PIP_NAME="${BUILD_ID}-pip"
NIC_NAME="${BUILD_ID}-nic"
OSDISK_NAME="${BUILD_ID}-osdisk"

TMP_DIR=""
CLEANED_UP=0

log() {
  printf '[build_windows_image] %s\n' "$*" >&2
}

usage() {
  cat <<'USAGE'
Usage: build_windows_image.sh [options]

Options:
  --subscription ID        Azure subscription ID (default: 00000000-0000-0000-0000-000000000001)
  --resource-group NAME    Image resource group (default: rg-ra8ci-images)
  --location REGION        Build region (default: centralus)
  --gallery NAME           Compute Gallery name (default: ra8ci_gallery)
  --image-def NAME         Image definition name (default: ra8ci-win-2022)
  --version SEMVER         Image version to publish (default: 0.1.0)
  --vm-size SIZE           Builder VM SKU (default: Standard_D4ads_v7)
  --regions CSV            Comma-separated replica regions (default: centralus,eastus2)
  --candidate              Publish as unpromoted candidate (--exclude-from-latest true)
  -h, --help               Show this help
USAGE
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --subscription)
        SUBSCRIPTION_ID="$2"
        shift 2
        ;;
      --resource-group)
        RESOURCE_GROUP="$2"
        shift 2
        ;;
      --location)
        LOCATION="$2"
        shift 2
        ;;
      --gallery)
        GALLERY_NAME="$2"
        shift 2
        ;;
      --image-def)
        IMAGE_DEF="$2"
        shift 2
        ;;
      --version)
        IMAGE_VERSION="$2"
        shift 2
        ;;
      --vm-size)
        VM_SIZE="$2"
        shift 2
        ;;
      --regions)
        TARGET_REGIONS_CSV="$2"
        shift 2
        ;;
      --candidate)
        CANDIDATE_MODE="1"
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
}

verify_zero_leftovers() {
  local leftover_vms leftover_disks leftover_nics leftover_pips leftover_nsgs leftover_vnets
  leftover_vms="$(az vm list --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --query "[?starts_with(name, '${BUILD_ID}')].name" -o tsv)"
  leftover_disks="$(az disk list --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --query "[?starts_with(name, '${BUILD_ID}')].name" -o tsv)"
  leftover_nics="$(az network nic list --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --query "[?starts_with(name, '${BUILD_ID}')].name" -o tsv)"
  leftover_pips="$(az network public-ip list --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --query "[?starts_with(name, '${BUILD_ID}')].name" -o tsv)"
  leftover_nsgs="$(az network nsg list --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --query "[?starts_with(name, '${BUILD_ID}')].name" -o tsv)"
  leftover_vnets="$(az network vnet list --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --query "[?starts_with(name, '${BUILD_ID}')].name" -o tsv)"

  if [ -n "${leftover_vms}${leftover_disks}${leftover_nics}${leftover_pips}${leftover_nsgs}${leftover_vnets}" ]; then
    log "ERROR: leftover builder resources detected in ${RESOURCE_GROUP}:"
    log "  VMs=${leftover_vms:-none} Disks=${leftover_disks:-none} NICs=${leftover_nics:-none} PIPs=${leftover_pips:-none} NSGs=${leftover_nsgs:-none} VNets=${leftover_vnets:-none}"
    return 1
  fi
  log "verified zero leftover builder resources for ${BUILD_ID} in ${RESOURCE_GROUP}"
}

cleanup() {
  local rc=$?
  if [ "${CLEANED_UP}" -eq 1 ]; then
    return "${rc}"
  fi
  CLEANED_UP=1
  set +e
  log "cleaning up ephemeral builder resources (${BUILD_ID})"
  az vm delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VM_NAME}" --yes --force-deletion true --only-show-errors >/dev/null 2>&1 || true
  az network nic delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${NIC_NAME}" --only-show-errors >/dev/null 2>&1 || true
  az network public-ip delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${PIP_NAME}" --only-show-errors >/dev/null 2>&1 || true
  az disk delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${OSDISK_NAME}" --yes --only-show-errors >/dev/null 2>&1 || true
  az network vnet delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VNET_NAME}" --only-show-errors >/dev/null 2>&1 || true
  az network nsg delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${NSG_NAME}" --only-show-errors >/dev/null 2>&1 || true
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
  verify_zero_leftovers || rc=1
  return "${rc}"
}

ensure_gallery_and_definition() {
  if ! az sig show --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --gallery-name "${GALLERY_NAME}" >/dev/null 2>&1; then
    log "creating Azure Compute Gallery ${GALLERY_NAME} in ${RESOURCE_GROUP} (${LOCATION})"
    az sig create \
      --subscription "${SUBSCRIPTION_ID}" \
      --resource-group "${RESOURCE_GROUP}" \
      --gallery-name "${GALLERY_NAME}" \
      --location "${LOCATION}" \
      --description "RA8 CI ephemeral runner VM images (Gen2, NVMe, Accelerated Networking)" \
      --tags managed-by=ra8-ci purpose=images >/dev/null
  fi

  if ! az sig image-definition show --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" --gallery-name "${GALLERY_NAME}" --gallery-image-definition "${IMAGE_DEF}" >/dev/null 2>&1; then
    log "creating Windows image definition ${IMAGE_DEF}"
    az sig image-definition create \
      --subscription "${SUBSCRIPTION_ID}" \
      --resource-group "${RESOURCE_GROUP}" \
      --gallery-name "${GALLERY_NAME}" \
      --gallery-image-definition "${IMAGE_DEF}" \
      --location "${LOCATION}" \
      --publisher RA8CI \
      --offer ra8ci-windows \
      --sku win2022-datacenter-g2 \
      --os-type Windows \
      --os-state Generalized \
      --hyper-v-generation V2 \
      --features "SecurityType=TrustedLaunchSupported IsAcceleratedNetworkSupported=true DiskControllerTypes=SCSI,NVMe" \
      --minimum-cpu-core 2 \
      --maximum-cpu-core 16 \
      --minimum-memory 4 \
      --maximum-memory 64 \
      --description "Windows Server 2022 Datacenter Gen2 pre-baked RA8 CI Windows runner image" \
      --tags managed-by=ra8-ci os=windows >/dev/null
  fi
}

generate_ephemeral_password() {
  python3 - <<'PY'
import secrets, string
upper = string.ascii_uppercase
lower = string.ascii_lowercase
digits = string.digits
special = "!@#%^&*-_+="
chars = [secrets.choice(upper), secrets.choice(lower), secrets.choice(digits), secrets.choice(special)]
pool = upper + lower + digits + special
chars.extend(secrets.choice(pool) for _ in range(20))
secrets.SystemRandom().shuffle(chars)
print("".join(chars))
PY
}

wait_for_sysprep_stop() {
  local attempts=0
  while [ "${attempts}" -lt 90 ]; do
    local state
    state="$(az vm get-instance-view --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VM_NAME}" \
      --query "instanceView.statuses[?starts_with(code, 'PowerState/')].code | [0]" -o tsv 2>/dev/null || true)"
    if [ "${state}" = "PowerState/stopped" ] || [ "${state}" = "PowerState/deallocated" ]; then
      log "builder VM reached ${state} after Sysprep"
      return 0
    fi
    attempts=$((attempts + 1))
    sleep 10
  done
  log "timed out waiting for Windows builder VM to stop after Sysprep"
  return 1
}

main() {
  parse_args "$@"
  test -f "${SETUP_SCRIPT}"

  ensure_gallery_and_definition

  TMP_DIR="$(mktemp -d)"
  local sysprep_script="${TMP_DIR}/trigger_sysprep.ps1"
  cat <<'PS1' >"${sysprep_script}"
$ErrorActionPreference = 'Stop'
$inner = @(
  'Start-Sleep -Seconds 5',
  "Unregister-ScheduledTask -TaskName 'RA8CISysprep' -Confirm:`$false -ErrorAction SilentlyContinue",
  "& 'C:\Windows\System32\Sysprep\Sysprep.exe' /generalize /oobe /shutdown /quiet /mode:vm"
) -join "`r`n"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + $encoded)
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'RA8CISysprep' -Action $action -Principal $principal -Force | Out-Null
Start-ScheduledTask -TaskName 'RA8CISysprep'
Write-Output '[build_windows_image] Scheduled asynchronous Sysprep'
PS1

  local admin_password
  admin_password="$(generate_ephemeral_password)"

  trap cleanup EXIT INT TERM

  local tags=("managed-by=ra8-ci" "purpose=image-builder" "build-id=${BUILD_ID}")

  log "creating isolated builder network, NSG, and outbound-only PIP (${BUILD_ID})"
  az network nsg create --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${NSG_NAME}" -l "${LOCATION}" --tags "${tags[@]}" >/dev/null
  az network vnet create --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VNET_NAME}" -l "${LOCATION}" \
    --address-prefixes 10.241.0.0/24 --subnet-name "${SUBNET_NAME}" --subnet-prefixes 10.241.0.0/24 \
    --nsg "${NSG_NAME}" --tags "${tags[@]}" >/dev/null
  az network public-ip create --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${PIP_NAME}" -l "${LOCATION}" \
    --sku Standard --allocation-method Static --tags "${tags[@]}" >/dev/null
  az network nic create --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${NIC_NAME}" -l "${LOCATION}" \
    --vnet-name "${VNET_NAME}" --subnet "${SUBNET_NAME}" --network-security-group "${NSG_NAME}" \
    --public-ip-address "${PIP_NAME}" --accelerated-networking true --tags "${tags[@]}" >/dev/null

  log "creating builder VM ${VM_NAME} (${VM_SIZE}, ${BASE_IMAGE})"
  az vm create \
    --subscription "${SUBSCRIPTION_ID}" \
    --resource-group "${RESOURCE_GROUP}" \
    --name "${VM_NAME}" \
    --computer-name "ra8winbld" \
    --location "${LOCATION}" \
    --size "${VM_SIZE}" \
    --image "${BASE_IMAGE}" \
    --security-type Standard \
    --ephemeral-os-disk false \
    --os-disk-name "${OSDISK_NAME}" \
    --storage-sku StandardSSD_LRS \
    --os-disk-delete-option Delete \
    --nics "${NIC_NAME}" \
    --nic-delete-option Delete \
    --admin-username "${ADMIN_USER}" \
    --admin-password "${admin_password}" \
    --tags "${tags[@]}" >/dev/null
  unset admin_password

  log "Step 1: running setup_windows_image.ps1 inside builder VM via Azure RunCommand"
  local rc_out
  rc_out="$(az vm run-command invoke \
    --subscription "${SUBSCRIPTION_ID}" \
    --resource-group "${RESOURCE_GROUP}" \
    --name "${VM_NAME}" \
    --command-id RunPowerShellScript \
    --scripts @"${SETUP_SCRIPT}" \
    --query "value[].message" -o tsv)"
  printf '%s\n' "${rc_out}" >&2
  if ! printf '%s\n' "${rc_out}" | grep -q '\[setup_windows_image\] COMPLETED'; then
    log "ERROR: setup_windows_image.ps1 did not emit COMPLETED sentinel"
    return 1
  fi

  log "Step 2: triggering asynchronous Sysprep generalization and shutdown via Azure RunCommand"
  local sysprep_out
  sysprep_out="$(az vm run-command invoke \
    --subscription "${SUBSCRIPTION_ID}" \
    --resource-group "${RESOURCE_GROUP}" \
    --name "${VM_NAME}" \
    --command-id RunPowerShellScript \
    --scripts @"${sysprep_script}" \
    --query "value[].message" -o tsv)"
  printf '%s\n' "${sysprep_out}" >&2
  if ! printf '%s\n' "${sysprep_out}" | grep -q '\[build_windows_image\] Scheduled asynchronous Sysprep'; then
    log "ERROR: asynchronous Sysprep scheduling failed"
    return 1
  fi

  log "waiting for Sysprep shutdown"
  wait_for_sysprep_stop

  log "deallocating and generalizing builder VM ${VM_NAME}"
  az vm deallocate --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VM_NAME}" >/dev/null
  az vm generalize --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VM_NAME}" >/dev/null

  local -a region_args=()
  IFS=',' read -r -a raw_regions <<<"${TARGET_REGIONS_CSV}"
  for region in "${raw_regions[@]}"; do
    region="${region// /}"
    if [ -n "${region}" ]; then
      region_args+=("${region}=1=Standard_LRS")
    fi
  done

  local vm_id
  vm_id="$(az vm show --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VM_NAME}" --query id -o tsv)"

  local manifest_digest="untracked"
  if [ -f "${MANIFEST_CHECK}" ] && command -v python3 >/dev/null 2>&1; then
    manifest_digest="$(python3 -B "${MANIFEST_CHECK}" --digest)"
  fi
  local channel="promoted"
  local -a cap_extra=()
  if [ "${CANDIDATE_MODE}" = "1" ]; then
    channel="candidate"
    cap_extra+=("--exclude-from-latest" "true")
  fi
  log "capturing gallery image version ${IMAGE_DEF}/${IMAGE_VERSION} (channel=${channel}, digest=${manifest_digest}) to regions: ${region_args[*]}"
  local version_json
  version_json="$(az sig image-version create \
    --subscription "${SUBSCRIPTION_ID}" \
    --resource-group "${RESOURCE_GROUP}" \
    --gallery-name "${GALLERY_NAME}" \
    --gallery-image-definition "${IMAGE_DEF}" \
    --gallery-image-version "${IMAGE_VERSION}" \
    --virtual-machine "${vm_id}" \
    --target-regions "${region_args[@]}" \
    "${cap_extra[@]}" \
    --tags managed-by=ra8-ci os=windows "channel=${channel}" "manifest_digest=${manifest_digest}" \
    -o json)"

  cleanup
  trap - EXIT INT TERM

  printf '%s\n' "${version_json}"
}

main "$@"
