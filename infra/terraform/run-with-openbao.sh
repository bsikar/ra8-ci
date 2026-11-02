#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# Load the OpenTofu/OpenBao runtime context without putting secret values in
# the repository, command arguments, or shell history.

# The real body is reachable only after the protected shebang has taken
# effect. An explicit ordinary-Bash caller may already have run arbitrary
# BASH_ENV code, so it fails through shell grammar instead of attempting an
# in-process repair. Raw exported-function rows are removed before any later
# ordinary Bash descendant can import them.
if [[ "$-" == *p* ]]; then
  [[ "${RA8_TOFU_ENV:-lab}" != ra8ci-service || "$-" != *[xv]* ]] || exit 1
  unset -v BASH_ENV ENV
  declare -a ra8_startup_env_unset=()
  _ra8_startup_refuse() {
    printf 'error: privileged startup %s\n' "$1" >&2
    exit 1
  }
  ra8_startup_env_done_count=0
  while IFS= read -r -d '' ra8_startup_env_row; do
    ra8_startup_env_name="${ra8_startup_env_row%%=*}"
    case "$ra8_startup_env_name" in
      RA8_STARTUP_ENV_DONE)
        ra8_startup_env_done_count=$((ra8_startup_env_done_count + 1))
        ;;
      BASH_FUNC_*%% | BASH_FUNC_*'()') ra8_startup_env_unset+=(-u "$ra8_startup_env_name") ;;
    esac
  done < <(
    /usr/bin/env -u RA8_STARTUP_ENV_DONE -0 &&
      /usr/bin/printf 'RA8_STARTUP_ENV_DONE=1\0'
  )
  ((ra8_startup_env_done_count == 1)) && [[ "$ra8_startup_env_name" == RA8_STARTUP_ENV_DONE ]] || _ra8_startup_refuse 'environment enumeration was incomplete'
  if ((${#ra8_startup_env_unset[@]})); then
    [[ -z "${RA8_STARTUP_ENV_SCRUBBED-}" ]] || _ra8_startup_refuse 'scrub did not converge'
    ra8_startup_reentry="$0"
    [[ "$ra8_startup_reentry" == */* ]] || _ra8_startup_refuse 'requires a script path'
    if [[ "$ra8_startup_reentry" != /* ]]; then
      ra8_startup_reentry="$PWD/$ra8_startup_reentry"
    fi
    ra8_startup_check="$ra8_startup_reentry"
    while [[ "$ra8_startup_check" != "/" ]]; do
      [[ ! -L "$ra8_startup_check" ]] || _ra8_startup_refuse 'refuses a symlinked path'
      ra8_startup_parent="${ra8_startup_check%/*}"
      [[ -n "$ra8_startup_parent" ]] || ra8_startup_parent="/"
      [[ "$ra8_startup_parent" != "$ra8_startup_check" ]] ||
        _ra8_startup_refuse 'cannot validate its script path'
      ra8_startup_check="$ra8_startup_parent"
    done
    [[ -f "$ra8_startup_reentry" ]] || _ra8_startup_refuse 'refuses a non-regular path'
    if ! exec /usr/bin/env "${ra8_startup_env_unset[@]}" -u BASH_ENV -u ENV \
      -u RA8_STARTUP_ENV_DONE RA8_STARTUP_ENV_SCRUBBED=1 \
      /bin/bash -p -- "$ra8_startup_reentry" "$@"; then
      _ra8_startup_refuse 'could not enter sanitized process'
    fi
  fi
  unset -v ra8_startup_check ra8_startup_env_done_count
  unset -v ra8_startup_env_name ra8_startup_env_row
  unset -v ra8_startup_env_unset ra8_startup_parent ra8_startup_reentry
  unset -v RA8_STARTUP_ENV_DONE
  unset -v RA8_STARTUP_ENV_SCRUBBED
  unset -f _ra8_startup_refuse

set -euo pipefail
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/../.." && pwd -P)"
# Service inputs never enter the shared lab/runner credential path.
if [[ "${RA8_TOFU_ENV:-lab}" == ra8ci-service ]]; then
  set +x +v
  exec /usr/bin/python3 -B -I "$script_dir/service_runtime.py" "$@"
fi
operator_home="${HOME:?HOME is required}"
host_os="$(/usr/bin/uname -s)"
linux_credentials="${RA8_TERRAFORM_CREDENTIALS:-$operator_home/.config/ra8ci/openbao-terraform.env}"
case "$host_os" in
  Darwin) bao_env_file="${RA8_OPENBAO_ENV:-$operator_home/.config/hil/openbao.env}" ;;
  Linux) bao_env_file="${RA8_OPENBAO_ENV:-$linux_credentials}" ;;
  *)
    printf '%s\n' 'error: unsupported host OS for OpenBao credentials.' >&2
    exit 1
    ;;
esac
terraform_environment="${RA8_TOFU_ENV:-lab}"
case "$terraform_environment" in
  lab | lab-guest | ra8ci-runner) ;;
  *)
    printf '%s\n' 'error: unsupported OpenTofu environment.' >&2
    exit 1
    ;;
esac
terraform_root="$repo_root/infra/terraform/environments/$terraform_environment"
[[ -d "$terraform_root" ]] || {
  printf '%s\n' 'error: selected OpenTofu environment is unavailable.' >&2
  exit 1
}

if [[ -r "$bao_env_file" ]]; then
  bao_address="$(awk -F= '$1 == "BAO_ADDR" {sub(/^[^=]*=/, ""); print; exit}' "$bao_env_file")"
else
  bao_address="${BAO_ADDR:-}"
fi

case "$bao_address" in
  http://* | https://*) ;;
  *)
    printf '%s\n' 'error: OpenBao address is missing or is not HTTP(S).' >&2
    exit 1
    ;;
esac

if [[ "$host_os" == Darwin ]]; then
  terraform_role_id="$(security find-generic-password \
    -s 'ra8-firmware/openbao/terraform-proxmox-role' \
    -a 'terraform-proxmox' -w)"
  terraform_secret_id="$(security find-generic-password \
    -s 'ra8-firmware/openbao/terraform-proxmox-secret' \
    -a 'terraform-proxmox' -w)"
  terraform_state_key="$(security find-generic-password \
    -s "ra8-firmware/opentofu/state-encryption/$terraform_environment" \
    -a 'terraform-proxmox' -w)"
else
  # Linux keeps the same three values in one owner-only file instead of a
  # keychain: a regular file (not a symlink) owned by the caller, mode 0600 or 0400.
  if [[ ! -f "$linux_credentials" || -L "$linux_credentials" || ! -O "$linux_credentials" ]]; then
    printf '%s\n' 'error: OpenBao credentials file is missing, not owned by the caller, or a symlink.' >&2
    exit 1
  fi
  case "$(/usr/bin/stat -c %a "$linux_credentials")" in
    600 | 400) ;;
    *)
      printf '%s\n' 'error: OpenBao credentials file must be mode 0600 or 0400.' >&2
      exit 1
      ;;
  esac
  read_credential() {
    awk -F= -v key="$1" '$1 == key {sub(/^[^=]*=/, ""); print; exit}' "$linux_credentials"
  }
  state_key_name="STATE_KEY_$(printf '%s' "$terraform_environment" | tr 'a-z-' 'A-Z_')"
  terraform_role_id="$(read_credential TERRAFORM_ROLE_ID)"
  terraform_secret_id="$(read_credential TERRAFORM_SECRET_ID)"
  terraform_state_key="$(read_credential "$state_key_name")"
  unset -f read_credential
fi

if [[ -z "$terraform_role_id" || -z "$terraform_secret_id" || -z "$terraform_state_key" ]]; then
  printf '%s\n' 'error: protected OpenBao credentials or the lab state key are unavailable.' >&2
  exit 1
fi

export TF_VAR_openbao_address="$bao_address"
export TF_VAR_openbao_role_id="$terraform_role_id"
export TF_VAR_openbao_secret_id="$terraform_secret_id"
export TF_VAR_state_encryption_passphrase="$terraform_state_key"
unset TF_VAR_proxmox_api_token
unset terraform_role_id terraform_secret_id terraform_state_key

exec tofu -chdir="$terraform_root" "$@"
else
  [[ "$-" == *p* ]]
fi
