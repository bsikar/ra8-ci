#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Build and capture the pre-baked RA8 CI Ubuntu 24.04 LTS Gen2 VM image into
# Azure Compute Gallery (ra8ci_gallery/images/ra8ci-linux-ubuntu2404).
#
# Guarantees cleanup of all ephemeral builder resources (VM, NIC, OS disk, PIP,
# NSG, VNet) on success, error, or signal via an EXIT/INT/TERM trap.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SETUP_SCRIPT="${SCRIPT_DIR}/setup_linux_image.sh"

SUBSCRIPTION_ID="${AZURE_SUBSCRIPTION_ID:-00000000-0000-0000-0000-000000000001}"
RESOURCE_GROUP="${RA8_AZURE_IMAGES_RG:-${AZURE_IMAGE_RG:-rg-ra8ci-images}}"
LOCATION="${RA8_AZURE_IMAGES_LOCATION:-${AZURE_IMAGE_REGION:-centralus}}"
GALLERY_NAME="${RA8_AZURE_GALLERY_NAME:-ra8ci_gallery}"
IMAGE_DEF="${RA8_AZURE_LINUX_IMAGE_DEF:-ra8ci-linux-ubuntu2404}"
IMAGE_VERSION="${RA8_AZURE_IMAGE_VERSION:-0.1.0}"
VM_SIZE="${RA8_AZURE_LINUX_BUILDER_SIZE:-${AZURE_BUILD_VM_SIZE:-Standard_D4alds_v7}}"
BASE_IMAGE="${RA8_AZURE_LINUX_BASE_IMAGE:-Canonical:ubuntu-24_04-lts:server:latest}"
OS_DISK_SIZE_GB="${RA8_AZURE_LINUX_DISK_GB:-32}"
TARGET_REGIONS_CSV="${RA8_AZURE_IMAGE_REGIONS:-${AZURE_REPLICA_REGIONS:-centralus,eastus2}}"
SSH_SOURCE_CIDR="${RA8_AZURE_BUILDER_SSH_CIDR:-}"
ADMIN_USER="ra8build"
CANDIDATE_MODE="0"
MANIFEST_CHECK="${SCRIPT_DIR}/../../images/manifest_check.py"

BUILD_ID="ra8ci-imgbld-lin-$(date -u +%Y%m%d%H%M%S)-$$"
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
  printf '[build_linux_image] %s\n' "$*" >&2
}

usage() {
  cat <<'USAGE'
Usage: build_linux_image.sh [options]

Options:
  --subscription ID        Azure subscription ID (default: 00000000-0000-0000-0000-000000000001)
  --resource-group NAME    Image resource group (default: rg-ra8ci-images)
  --location REGION        Build region (default: centralus)
  --gallery NAME           Compute Gallery name (default: ra8ci_gallery)
  --image-def NAME         Image definition name (default: ra8ci-linux-ubuntu2404)
  --version SEMVER         Image version to publish (default: 0.1.0)
  --vm-size SIZE           Builder VM SKU (default: Standard_D4alds_v7)
  --regions CSV            Comma-separated replica regions (default: centralus,eastus2)
  --ssh-source-cidr CIDR   Allowed SSH source CIDR for builder NSG (default: auto-detected public IP/32)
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
      --ssh-source-cidr)
        SSH_SOURCE_CIDR="$2"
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

is_valid_ipv4() {
  local ip="$1"
  local IFS='.'
  local -a octets=()
  local octet
  [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  read -r -a octets <<<"${ip}"
  for octet in "${octets[@]}"; do
    if [ "${#octet}" -gt 1 ] && [[ "${octet}" == 0* ]]; then
      return 1
    fi
    if ((10#${octet} > 255)); then
      return 1
    fi
  done
  return 0
}

detect_ssh_cidr() {
  if [ -n "${SSH_SOURCE_CIDR}" ]; then
    return 0
  fi
  local ip=""
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://checkip.amazonaws.com"; do
    ip="$(curl -4 --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 --connect-timeout 5 --max-time 8 -fsS "${url}" 2>/dev/null | tr -d '[:space:]' || true)"
    if is_valid_ipv4 "${ip}"; then
      SSH_SOURCE_CIDR="${ip}/32"
      log "detected builder SSH source allowlist CIDR: ${SSH_SOURCE_CIDR}"
      return 0
    fi
  done
  log "failed to auto-detect public IP for NSG SSH rule; pass --ssh-source-cidr"
  exit 1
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
  az disk delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${OSDISK_NAME}" --yes --only-show-errors >/dev/null 2>&1 || true
  az network public-ip delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${PIP_NAME}" --only-show-errors >/dev/null 2>&1 || true
  az network vnet delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${VNET_NAME}" --only-show-errors >/dev/null 2>&1 || true
  az network nsg delete --subscription "${SUBSCRIPTION_ID}" -g "${RESOURCE_GROUP}" -n "${NSG_NAME}" --only-show-errors >/dev/null 2>&1 || true
  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
  verify_zero_leftovers || rc=1
  return "${rc}"
}

ensure_gallery_and_definition() {
  if ! az sig show -g "${RESOURCE_GROUP}" --gallery-name "${GALLERY_NAME}" >/dev/null 2>&1; then
    log "creating Azure Compute Gallery ${GALLERY_NAME} in ${RESOURCE_GROUP} (${LOCATION})"
    az sig create \
      --resource-group "${RESOURCE_GROUP}" \
      --gallery-name "${GALLERY_NAME}" \
      --location "${LOCATION}" \
      --description "RA8 CI ephemeral runner VM images (Gen2, NVMe, Accelerated Networking)" \
      --tags managed-by=ra8-ci purpose=images >/dev/null
  fi

  if ! az sig image-definition show -g "${RESOURCE_GROUP}" --gallery-name "${GALLERY_NAME}" --gallery-image-definition "${IMAGE_DEF}" >/dev/null 2>&1; then
    log "creating Linux image definition ${IMAGE_DEF}"
    az sig image-definition create \
      --resource-group "${RESOURCE_GROUP}" \
      --gallery-name "${GALLERY_NAME}" \
      --gallery-image-definition "${IMAGE_DEF}" \
      --location "${LOCATION}" \
      --publisher RA8CI \
      --offer ra8ci-linux \
      --sku ubuntu-2404-gen2 \
      --os-type Linux \
      --os-state Generalized \
      --hyper-v-generation V2 \
      --features "SecurityType=TrustedLaunchSupported IsAcceleratedNetworkSupported=true DiskControllerTypes=SCSI,NVMe" \
      --minimum-cpu-core 2 \
      --maximum-cpu-core 16 \
      --minimum-memory 4 \
      --maximum-memory 64 \
      --description "Ubuntu 24.04 LTS Gen2 pre-baked RA8 CI Linux runner image" \
      --tags managed-by=ra8-ci os=linux >/dev/null
  fi
}

wait_for_ssh() {
  local host="$1"
  local key_file="$2"
  local known_hosts="$3"
  local attempts=0
  while [ "${attempts}" -lt 60 ]; do
    if ssh -i "${key_file}" -o BatchMode=yes -o ConnectTimeout=5 \
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${known_hosts}" \
      "${ADMIN_USER}@${host}" "true" >/dev/null 2>&1; then
      return 0
    fi
    attempts=$((attempts + 1))
    sleep 5
  done
  log "timed out waiting for SSH on ${host}"
  return 1
}

main() {
  parse_args "$@"
  test -f "${SETUP_SCRIPT}"
  detect_ssh_cidr

  az account set --subscription "${SUBSCRIPTION_ID}"
  ensure_gallery_and_definition

  TMP_DIR="$(mktemp -d)"
  chmod 0700 "${TMP_DIR}"
  local ssh_key="${TMP_DIR}/builder_ed25519"
  local known_hosts="${TMP_DIR}/known_hosts"
  ssh-keygen -t ed25519 -N "" -f "${ssh_key}" -q

  trap cleanup EXIT INT TERM

  local tags=("managed-by=ra8-ci" "purpose=image-builder" "build-id=${BUILD_ID}")

  log "creating isolated builder network and NSG (${BUILD_ID})"
  az network nsg create -g "${RESOURCE_GROUP}" -n "${NSG_NAME}" -l "${LOCATION}" --tags "${tags[@]}" >/dev/null
  az network nsg rule create -g "${RESOURCE_GROUP}" --nsg-name "${NSG_NAME}" -n allow-builder-ssh \
    --priority 100 --direction Inbound --access Allow --protocol Tcp \
    --source-address-prefixes "${SSH_SOURCE_CIDR}" --destination-port-ranges 22 >/dev/null
  az network vnet create -g "${RESOURCE_GROUP}" -n "${VNET_NAME}" -l "${LOCATION}" \
    --address-prefixes 10.240.0.0/24 --subnet-name "${SUBNET_NAME}" --subnet-prefixes 10.240.0.0/24 \
    --nsg "${NSG_NAME}" --tags "${tags[@]}" >/dev/null
  az network public-ip create -g "${RESOURCE_GROUP}" -n "${PIP_NAME}" -l "${LOCATION}" \
    --sku Standard --allocation-method Static --tags "${tags[@]}" >/dev/null
  az network nic create -g "${RESOURCE_GROUP}" -n "${NIC_NAME}" -l "${LOCATION}" \
    --vnet-name "${VNET_NAME}" --subnet "${SUBNET_NAME}" --network-security-group "${NSG_NAME}" \
    --public-ip-address "${PIP_NAME}" --accelerated-networking true --tags "${tags[@]}" >/dev/null

  log "creating builder VM ${VM_NAME} (${VM_SIZE}, ${BASE_IMAGE})"
  az vm create \
    --resource-group "${RESOURCE_GROUP}" \
    --name "${VM_NAME}" \
    --location "${LOCATION}" \
    --size "${VM_SIZE}" \
    --image "${BASE_IMAGE}" \
    --security-type Standard \
    --ephemeral-os-disk false \
    --os-disk-name "${OSDISK_NAME}" \
    --os-disk-size-gb "${OS_DISK_SIZE_GB}" \
    --storage-sku StandardSSD_LRS \
    --os-disk-delete-option Delete \
    --nics "${NIC_NAME}" \
    --nic-delete-option Detach \
    --admin-username "${ADMIN_USER}" \
    --authentication-type ssh \
    --ssh-key-values "${ssh_key}.pub" \
    --tags "${tags[@]}" >/dev/null

  local pip_ip vm_id
  pip_ip="$(az network public-ip show -g "${RESOURCE_GROUP}" -n "${PIP_NAME}" --query ipAddress -o tsv)"
  vm_id="$(az vm show -g "${RESOURCE_GROUP}" -n "${VM_NAME}" --query id -o tsv)"
  log "builder VM ready at ${pip_ip}; waiting for SSH"
  wait_for_ssh "${pip_ip}" "${ssh_key}" "${known_hosts}"

  local -a manifest_env=()
  local manifest_digest="untracked"
  if [ -f "${MANIFEST_CHECK}" ] && command -v python3 >/dev/null 2>&1; then
    while IFS= read -r kv; do
      [ -n "${kv}" ] || continue
      manifest_env+=("${kv}")
      case "${kv}" in
        RA8_MANIFEST_DIGEST=*) manifest_digest="${kv#RA8_MANIFEST_DIGEST=}" ;;
      esac
    done < <(python3 -B "${MANIFEST_CHECK}" --print-env --bare)
  fi

  log "running setup_linux_image.sh inside builder VM (manifest_digest=${manifest_digest})"
  ssh -i "${ssh_key}" -o BatchMode=yes -o ConnectTimeout=10 \
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${known_hosts}" \
    "${ADMIN_USER}@${pip_ip}" "sudo env ${manifest_env[*]} bash -s" <"${SETUP_SCRIPT}"

  log "deallocating and generalizing builder VM ${VM_NAME}"
  az vm deallocate -g "${RESOURCE_GROUP}" -n "${VM_NAME}" >/dev/null
  az vm generalize -g "${RESOURCE_GROUP}" -n "${VM_NAME}" >/dev/null

  local -a region_args=()
  local normalized_regions="${TARGET_REGIONS_CSV//,/ }"
  local region
  for region in ${normalized_regions}; do
    if [ -n "${region}" ]; then
      if [[ "${region}" == *=* ]]; then
        region_args+=("${region}")
      else
        region_args+=("${region}=1=Standard_LRS")
      fi
    fi
  done

  local channel="promoted"
  local -a cap_extra=()
  if [ "${CANDIDATE_MODE}" = "1" ]; then
    channel="candidate"
    cap_extra+=("--exclude-from-latest" "true")
  fi
  log "capturing gallery image version ${IMAGE_DEF}/${IMAGE_VERSION} (channel=${channel}) to regions: ${region_args[*]}"
  local version_json
  version_json="$(az sig image-version create \
    --resource-group "${RESOURCE_GROUP}" \
    --gallery-name "${GALLERY_NAME}" \
    --gallery-image-definition "${IMAGE_DEF}" \
    --gallery-image-version "${IMAGE_VERSION}" \
    --virtual-machine "${vm_id}" \
    --target-regions "${region_args[@]}" \
    "${cap_extra[@]}" \
    --tags managed-by=ra8-ci os=linux "channel=${channel}" "manifest_digest=${manifest_digest}" \
    -o json)"

  cleanup
  trap - EXIT INT TERM

  printf '%s\n' "${version_json}"
}

main "$@"
