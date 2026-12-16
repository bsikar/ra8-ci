#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
#
# Build and capture the pre-baked RA8 CI Ubuntu 24.04 LTS GCE runner image
# (ra8ci-linux-ubuntu2404-vYYYYMMDD in family ra8ci-linux-ubuntu2404) using an
# ephemeral Spot builder VM in us-central1.
#
# Guarantees deletion of the ephemeral builder VM and its boot disk on success,
# error, or signal via an EXIT/INT/TERM trap.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SETUP_SCRIPT="${SCRIPT_DIR}/setup_linux_image.sh"

PROJECT_ID="${RA8_GCP_PROJECT_ID:-}"
REGION="${RA8_GCP_REGION:-us-central1}"
ZONE="${RA8_GCP_ZONE:-us-central1-a}"
MACHINE_TYPE="${RA8_GCP_BUILDER_MACHINE_TYPE:-c3d-standard-4}"
BASE_IMAGE_FAMILY="${RA8_GCP_BASE_IMAGE_FAMILY:-ubuntu-2404-lts-amd64}"
BASE_IMAGE_PROJECT="${RA8_GCP_BASE_IMAGE_PROJECT:-ubuntu-os-cloud}"
IMAGE_FAMILY="${RA8_GCP_LINUX_IMAGE_FAMILY:-ra8ci-linux-ubuntu2404}"
IMAGE_NAME="${RA8_GCP_LINUX_IMAGE_NAME:-ra8ci-linux-ubuntu2404-v$(date -u +%Y%m%d)}"
DISK_SIZE_GB="${RA8_GCP_BUILDER_DISK_GB:-40}"
DISK_TYPE="${RA8_GCP_BUILDER_DISK_TYPE:-pd-balanced}"
NETWORK="${RA8_GCP_NETWORK:-}"
SUBNETWORK="${RA8_GCP_SUBNETWORK:-}"
SERVICE_ACCOUNT="${RA8_GCP_SERVICE_ACCOUNT:-}"
USE_IAP="0"
NO_ADDRESS="0"
ADMIN_USER="ra8build"
CANDIDATE_MODE="0"
MANIFEST_CHECK="${SCRIPT_DIR}/../../images/manifest_check.py"

BUILD_ID="ra8ci-imgbld-lin-$(date -u +%Y%m%d%H%M%S)-$$"
VM_NAME="${BUILD_ID}-vm"

TMP_DIR=""
CLEANED_UP=0

log() {
  printf '[build_linux_image] %s\n' "$*" >&2
}

usage() {
  cat <<'USAGE'
Usage: build_linux_image.sh --project ID [options]

Options:
  --project ID                 Target GCP project ID (or RA8_GCP_PROJECT_ID)
  --region REGION              Build & image storage region (default: us-central1)
  --zone ZONE                  Spot builder VM zone (default: us-central1-a)
  --machine-type TYPE          Builder Spot machine type (default: c3d-standard-4)
  --disk-size-gb GB            Builder boot disk size in GB (default: 40)
  --disk-type TYPE             Builder boot disk type (default: pd-balanced)
  --base-image-family FAMILY   Base OS image family (default: ubuntu-2404-lts-amd64)
  --base-image-project PROJ    Base OS image project (default: ubuntu-os-cloud)
  --image-family FAMILY        Output GCE image family (default: ra8ci-linux-ubuntu2404)
  --image-name NAME            Output GCE image name (default: ra8ci-linux-ubuntu2404-vYYYYMMDD)
  --network NAME               Optional VPC network name or self-link
  --subnetwork NAME            Optional VPC subnetwork name or self-link
  --service-account EMAIL      Optional builder VM service account email
  --no-address                 Create builder VM without external IP (implies IAP SSH)
  --tunnel-through-iap         Connect via gcloud compute ssh --tunnel-through-iap
  --candidate                  Capture without --family (channel=candidate)
  -h, --help                   Show this help
USAGE
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --project)
        PROJECT_ID="$2"
        shift 2
        ;;
      --region)
        REGION="$2"
        shift 2
        ;;
      --zone)
        ZONE="$2"
        shift 2
        ;;
      --machine-type)
        MACHINE_TYPE="$2"
        shift 2
        ;;
      --disk-size-gb)
        DISK_SIZE_GB="$2"
        shift 2
        ;;
      --disk-type)
        DISK_TYPE="$2"
        shift 2
        ;;
      --base-image-family)
        BASE_IMAGE_FAMILY="$2"
        shift 2
        ;;
      --base-image-project)
        BASE_IMAGE_PROJECT="$2"
        shift 2
        ;;
      --image-family)
        IMAGE_FAMILY="$2"
        shift 2
        ;;
      --image-name)
        IMAGE_NAME="$2"
        shift 2
        ;;
      --network)
        NETWORK="$2"
        shift 2
        ;;
      --subnetwork)
        SUBNETWORK="$2"
        shift 2
        ;;
      --service-account)
        SERVICE_ACCOUNT="$2"
        shift 2
        ;;
      --no-address)
        NO_ADDRESS="1"
        USE_IAP="1"
        shift
        ;;
      --tunnel-through-iap)
        USE_IAP="1"
        shift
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

  if [ -z "${PROJECT_ID}" ]; then
    log "ERROR: --project or RA8_GCP_PROJECT_ID is required"
    usage >&2
    exit 2
  fi
}

check_billing_enabled() {
  local billing_enabled
  billing_enabled="$(gcloud billing projects describe "${PROJECT_ID}" --format='value(billingEnabled)' 2>/dev/null || true)"
  if [ "${billing_enabled}" != "True" ]; then
    log "ERROR: billingEnabled is '${billing_enabled:-unset}' for project ${PROJECT_ID}; refusing to launch Spot builder VM"
    exit 1
  fi
  log "verified billingEnabled=True for project ${PROJECT_ID}"
}

verify_zero_leftovers() {
  local leftover_vms leftover_disks
  leftover_vms="$(gcloud compute instances list \
    --project="${PROJECT_ID}" \
    --filter="name=${VM_NAME} OR labels.build-id=${BUILD_ID}" \
    --format='value(name)' 2>/dev/null || true)"
  leftover_disks="$(gcloud compute disks list \
    --project="${PROJECT_ID}" \
    --filter="name=${VM_NAME} OR labels.build-id=${BUILD_ID}" \
    --format='value(name)' 2>/dev/null || true)"

  if [ -n "${leftover_vms}${leftover_disks}" ]; then
    log "ERROR: leftover builder resources detected in ${PROJECT_ID}:"
    log "  VMs=${leftover_vms:-none} Disks=${leftover_disks:-none}"
    return 1
  fi
  log "verified zero leftover builder resources for ${BUILD_ID} in ${PROJECT_ID}"
}

cleanup() {
  local rc=$?
  if [ "${CLEANED_UP}" -eq 1 ]; then
    return "${rc}"
  fi
  CLEANED_UP=1
  set +e
  log "cleaning up ephemeral builder VM and disk (${BUILD_ID})"
  gcloud compute instances delete "${VM_NAME}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --delete-disks=all \
    --quiet >/dev/null 2>&1 || true

  local disk
  while IFS= read -r disk; do
    if [ -n "${disk}" ]; then
      gcloud compute disks delete "${disk}" \
        --project="${PROJECT_ID}" \
        --zone="${ZONE}" \
        --quiet >/dev/null 2>&1 || true
    fi
  done < <(gcloud compute disks list \
    --project="${PROJECT_ID}" \
    --zones="${ZONE}" \
    --filter="name=${VM_NAME} OR labels.build-id=${BUILD_ID}" \
    --format='value(name)' 2>/dev/null || true)

  if [ -n "${TMP_DIR}" ] && [ -d "${TMP_DIR}" ]; then
    rm -rf "${TMP_DIR}"
  fi
  verify_zero_leftovers
  local vrc=$?
  if [ "${vrc}" -ne 0 ]; then
    rc=1
  fi
  return "${rc}"
}

wait_for_ssh() {
  local host="$1"
  local key_file="$2"
  local known_hosts="$3"
  local attempts=0
  while [ "${attempts}" -lt 60 ]; do
    if [ "${USE_IAP}" = "1" ]; then
      if gcloud compute ssh "${ADMIN_USER}@${VM_NAME}" \
        --project="${PROJECT_ID}" \
        --zone="${ZONE}" \
        --tunnel-through-iap \
        --ssh-key-file="${key_file}" \
        --quiet \
        -- -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${known_hosts}" \
        "true" >/dev/null 2>&1; then
        return 0
      fi
    else
      if ssh -i "${key_file}" -o BatchMode=yes -o ConnectTimeout=5 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${known_hosts}" \
        "${ADMIN_USER}@${host}" "true" >/dev/null 2>&1; then
        return 0
      fi
    fi
    attempts=$((attempts + 1))
    sleep 5
  done
  log "timed out waiting for SSH on ${VM_NAME} (${host:-iap})"
  return 1
}

run_remote_setup() {
  local host="$1"
  local key_file="$2"
  local known_hosts="$3"
  local -a manifest_env=()
  if [ -f "${MANIFEST_CHECK}" ] && command -v python3 >/dev/null 2>&1; then
    while IFS= read -r kv; do
      [ -n "${kv}" ] || continue
      manifest_env+=("${kv}")
    done < <(python3 -B "${MANIFEST_CHECK}" --print-env --bare)
  fi
  local env_str=""
  if [ "${#manifest_env[@]}" -gt 0 ]; then
    env_str="$(printf '%q ' "${manifest_env[@]}")"
  fi
  local remote_cmd="sudo env ${env_str}bash -s"
  if [ "${USE_IAP}" = "1" ]; then
    gcloud compute ssh "${ADMIN_USER}@${VM_NAME}" \
      --project="${PROJECT_ID}" \
      --zone="${ZONE}" \
      --tunnel-through-iap \
      --ssh-key-file="${key_file}" \
      --quiet \
      -- -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${known_hosts}" \
      "${remote_cmd}" <"${SETUP_SCRIPT}"
  else
    ssh -i "${key_file}" -o BatchMode=yes -o ConnectTimeout=10 \
      -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${known_hosts}" \
      "${ADMIN_USER}@${host}" "${remote_cmd}" <"${SETUP_SCRIPT}"
  fi
}

main() {
  parse_args "$@"
  test -f "${SETUP_SCRIPT}"
  check_billing_enabled

  TMP_DIR="$(mktemp -d)"
  chmod 0700 "${TMP_DIR}"
  local ssh_key="${TMP_DIR}/builder_ed25519"
  local known_hosts="${TMP_DIR}/known_hosts"
  local ssh_keys_file="${TMP_DIR}/ssh-keys"
  ssh-keygen -t ed25519 -N "" -f "${ssh_key}" -q
  printf '%s:%s\n' "${ADMIN_USER}" "$(cat "${ssh_key}.pub")" >"${ssh_keys_file}"

  trap cleanup EXIT INT TERM

  local -a create_args=(
    "--project=${PROJECT_ID}"
    "--zone=${ZONE}"
    "--machine-type=${MACHINE_TYPE}"
    "--provisioning-model=SPOT"
    "--instance-termination-action=DELETE"
    "--max-run-duration=90m"
    "--boot-disk-auto-delete"
    "--boot-disk-size=${DISK_SIZE_GB}GB"
    "--boot-disk-type=${DISK_TYPE}"
    "--boot-disk-device-name=${VM_NAME}"
    "--image-family=${BASE_IMAGE_FAMILY}"
    "--image-project=${BASE_IMAGE_PROJECT}"
    "--labels=managed-by=ra8-ci,purpose=image-builder,build-id=${BUILD_ID}"
    "--metadata=enable-oslogin=FALSE"
    "--metadata-from-file=ssh-keys=${ssh_keys_file}"
  )
  if [ -n "${NETWORK}" ]; then
    create_args+=("--network=${NETWORK}")
  fi
  if [ -n "${SUBNETWORK}" ]; then
    create_args+=("--subnet=${SUBNETWORK}")
  fi
  if [ -n "${SERVICE_ACCOUNT}" ]; then
    create_args+=("--service-account=${SERVICE_ACCOUNT}")
  fi
  if [ "${NO_ADDRESS}" = "1" ]; then
    create_args+=("--no-address")
  fi

  log "creating Spot builder VM ${VM_NAME} (${MACHINE_TYPE} in ${ZONE})"
  gcloud compute instances create "${VM_NAME}" "${create_args[@]}" >/dev/null

  local nat_ip=""
  if [ "${USE_IAP}" = "0" ]; then
    nat_ip="$(gcloud compute instances describe "${VM_NAME}" \
      --project="${PROJECT_ID}" \
      --zone="${ZONE}" \
      --format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
    if [ -z "${nat_ip}" ]; then
      log "ERROR: builder VM ${VM_NAME} has no external IP; pass --tunnel-through-iap or --no-address"
      exit 1
    fi
  fi

  log "waiting for SSH on ${VM_NAME}"
  wait_for_ssh "${nat_ip}" "${ssh_key}" "${known_hosts}"

  log "running setup_linux_image.sh inside Spot builder VM ${VM_NAME}"
  run_remote_setup "${nat_ip}" "${ssh_key}" "${known_hosts}"

  log "stopping Spot builder VM ${VM_NAME} before image capture"
  gcloud compute instances stop "${VM_NAME}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --quiet >/dev/null

  local boot_disk_source boot_disk_name
  boot_disk_source="$(gcloud compute instances describe "${VM_NAME}" \
    --project="${PROJECT_ID}" \
    --zone="${ZONE}" \
    --format='value(disks[0].source)')"
  boot_disk_name="${boot_disk_source##*/}"
  if [ -z "${boot_disk_name}" ]; then
    boot_disk_name="${VM_NAME}"
  fi

  local manifest_digest="untracked"
  if [ -f "${MANIFEST_CHECK}" ] && command -v python3 >/dev/null 2>&1; then
    manifest_digest="$(python3 -B "${MANIFEST_CHECK}" --digest)"
  fi
  local channel="promoted"
  local -a family_args=("--family=${IMAGE_FAMILY}")
  if [ "${CANDIDATE_MODE}" = "1" ]; then
    channel="candidate"
    family_args=()
  fi
  log "capturing GCE image ${IMAGE_NAME} (channel=${channel}, digest=${manifest_digest}) from disk ${boot_disk_name}"
  local image_json
  image_json="$(gcloud compute images create "${IMAGE_NAME}" \
    --project="${PROJECT_ID}" \
    --source-disk="${boot_disk_name}" \
    --source-disk-zone="${ZONE}" \
    "${family_args[@]}" \
    --storage-location="${REGION}" \
    --labels="managed-by=ra8-ci,os=linux,family=${IMAGE_FAMILY},channel=${channel},manifest-digest=${manifest_digest}" \
    --description="Ubuntu 24.04 LTS pre-baked RA8 CI Linux runner image" \
    --format=json)"

  cleanup
  trap - EXIT INT TERM

  printf '%s\n' "${image_json}"
}

main "$@"
