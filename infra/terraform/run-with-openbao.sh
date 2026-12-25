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

if [[ "${1:-}" == --check-openbao-health && $# -eq 1 ]]; then
  if ! status="$(curl --disable --silent --output /dev/null --write-out '%{http_code}' \
    --connect-timeout 5 --max-time 10 -- "${bao_address%/}/v1/sys/health")"; then
    printf '%s\n' 'error: configured OpenBao health endpoint is unreachable.' >&2
    exit 1
  fi
  if [[ "$status" != 200 ]]; then
    printf 'error: configured OpenBao is not ready (HTTP %s).\n' "$status" >&2
    exit 1
  fi
  exit 0
fi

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

# Owner uid and permission bits of a path, from BSD stat on macOS and GNU stat on Linux.
owner_and_mode() {
  if [[ "$host_os" == Darwin ]]; then
    stat -f '%u %Lp' "$1"
  else
    /usr/bin/stat -c '%u %a' "$1"
  fi
}

# The Go lifecycle observer needs the same pool-scoped API token that the
# OpenTofu provider reads ephemerally. The live lifecycle test asks this
# wrapper to place that token in a new owner-only file inside its private
# temporary directory; the value is never written to stdout or argv.
if [[ "${1:-}" == "--write-proxmox-token" ]]; then
  [[ $# -eq 2 && "$terraform_environment" == "ra8ci-runner" ]] || {
    printf '%s\n' 'error: token-file mode is limited to the ra8ci-runner environment.' >&2
    exit 1
  }
  token_file="$2"
  [[ "$token_file" == /* && "$token_file" != *$'\n'* ]] || {
    printf '%s\n' 'error: token destination must be an absolute file path.' >&2
    exit 1
  }
  token_directory="${token_file%/*}"
  [[ -n "$token_directory" && -d "$token_directory" && ! -L "$token_directory" ]] || {
    printf '%s\n' 'error: token destination directory must already exist.' >&2
    exit 1
  }
  directory_identity="$(owner_and_mode "$token_directory" 2>/dev/null || true)"
  [[ "$directory_identity" == "$(id -u) 700" && ! -e "$token_file" && ! -L "$token_file" ]] || {
    printf '%s\n' 'error: token destination must be new in an owner-only directory.' >&2
    exit 1
  }
  if ! command -v curl >/dev/null || ! command -v jq >/dev/null; then
    printf '%s\n' 'error: curl and jq are required for protected token retrieval.' >&2
    exit 1
  fi

  [[ -n "$terraform_role_id" && -n "$terraform_secret_id" ]] || {
    printf '%s\n' 'error: protected OpenBao credentials are unavailable.' >&2
    exit 1
  }

  bao_api_root="${bao_address%/}/v1"
  # Match curl's transport to the configured OpenBao scheme, the same scheme
  # the OpenTofu vault provider already uses. An https address may name a
  # private CA through BAO_CACERT in the OpenBao env file or the environment.
  case "$bao_address" in
    https://*)
      curl_transport=(--proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 0 --connect-timeout 10 --max-time 30)
      bao_cacert=""
      if [[ -r "$bao_env_file" ]]; then
        bao_cacert="$(awk -F= '$1 == "BAO_CACERT" {sub(/^[^=]*=/, ""); print; exit}' "$bao_env_file")"
      fi
      bao_cacert="${bao_cacert:-${BAO_CACERT:-}}"
      if [[ -n "$bao_cacert" ]]; then
        [[ -f "$bao_cacert" && -r "$bao_cacert" ]] || {
          printf '%s\n' 'error: BAO_CACERT does not name a readable file.' >&2
          exit 1
        }
        curl_transport+=(--cacert "$bao_cacert")
      fi
      ;;
    http://*)
      curl_transport=(--proto '=http' --proto-redir '=http' --max-redirs 0 --connect-timeout 10 --max-time 30)
      ;;
  esac
  login_payload="$(printf '%s\n%s' "$terraform_role_id" "$terraform_secret_id" |
    jq -R -s 'split("\n") | {role_id: .[0], secret_id: .[1]}')"
  login_response="$(printf '%s' "$login_payload" | curl --silent --show-error --fail \
    "${curl_transport[@]}" --header 'Content-Type: application/json' \
    --data-binary @- "$bao_api_root/auth/approle/login" 2>/dev/null)" || {
    printf 'error: OpenBao AppRole login failed (curl exit %s).\n' "$?" >&2
    exit 1
  }
  bao_token="$(printf '%s' "$login_response" | jq -er \
    '.auth.client_token | select(type == "string" and test("^[A-Za-z0-9._-]{16,1000}$"))')" || {
    printf '%s\n' 'error: OpenBao returned an invalid AppRole token.' >&2
    exit 1
  }
  temporary_token_file=""
  # shellcheck disable=SC2329  # invoked via cleanup_token_export in EXIT trap.
  revoke_openbao_token() {
    [[ -n "${bao_token:-}" ]] || return 0
    printf 'header = "X-Vault-Token: %s"\n' "$bao_token" |
      curl --config - --silent --show-error --fail "${curl_transport[@]}" \
        --request POST --data '{}' "$bao_api_root/auth/token/revoke-self" >/dev/null 2>&1 || true
    bao_token=""
  }
  # shellcheck disable=SC2329  # registered via `trap cleanup_token_export EXIT`.
  cleanup_token_export() {
    [[ -z "${temporary_token_file:-}" || ! -e "$temporary_token_file" ]] ||
      rm -f -- "$temporary_token_file"
    revoke_openbao_token
  }
  trap cleanup_token_export EXIT
  secret_response="$(printf 'header = "X-Vault-Token: %s"\n' "$bao_token" |
    curl --config - --silent --show-error --fail "${curl_transport[@]}" \
      "$bao_api_root/secret/data/terraform/proxmox-lab" 2>/dev/null)" || {
    printf 'error: OpenBao Proxmox token read failed (curl exit %s).\n' "$?" >&2
    exit 1
  }
  proxmox_api_token="$(printf '%s' "$secret_response" | jq -er \
    '.data.data.api_token | select(type == "string" and test("^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+=[A-Za-z0-9_-]+$"))')" || {
    printf '%s\n' 'error: OpenBao returned an invalid Proxmox API token.' >&2
    exit 1
  }
  temporary_token_file="$(mktemp "$token_directory/.proxmox-api-token.XXXXXX")" || {
    printf '%s\n' 'error: could not create a private token file.' >&2
    exit 1
  }
  chmod 600 "$temporary_token_file"
  printf '%s' "$proxmox_api_token" > "$temporary_token_file"
  mv -n "$temporary_token_file" "$token_file"
  [[ ! -e "$temporary_token_file" ]] || {
    rm -f -- "$temporary_token_file"
    printf '%s\n' 'error: token destination was created concurrently.' >&2
    exit 1
  }
  [[ -f "$token_file" && ! -L "$token_file" &&
    "$(owner_and_mode "$token_file")" == "$(id -u) 600" ]] || {
    rm -f -- "$token_file"
    printf '%s\n' 'error: token file did not meet the private-file policy.' >&2
    exit 1
  }

  if ! printf 'header = "X-Vault-Token: %s"\n' "$bao_token" |
    curl --config - --silent --show-error --fail "${curl_transport[@]}" \
      --request POST --data '{}' "$bao_api_root/auth/token/revoke-self" >/dev/null 2>&1; then
    rm -f -- "$token_file"
    printf '%s\n' 'error: OpenBao token revocation failed.' >&2
    exit 1
  fi
  bao_token=""
  trap - EXIT
  unset terraform_role_id terraform_secret_id login_payload login_response bao_token secret_response proxmox_api_token
  printf '%s\n' 'Proxmox token written to an owner-only temporary file.'
  exit 0
fi

if [[ -z "$terraform_role_id" || -z "$terraform_secret_id" || -z "$terraform_state_key" ]]; then
  printf '%s\n' 'error: protected OpenBao credentials or the lab state key are unavailable.' >&2
  exit 1
fi

if [[ "$bao_address" == https://* ]]; then
  bao_cacert=""
  if [[ -r "$bao_env_file" ]]; then
    bao_cacert="$(awk -F= '$1 == "BAO_CACERT" {sub(/^[^=]*=/, ""); print; exit}' "$bao_env_file")"
  fi
  bao_cacert="${bao_cacert:-${BAO_CACERT:-}}"
  if [[ -n "$bao_cacert" ]]; then
    export VAULT_CACERT="$bao_cacert"
  fi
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
