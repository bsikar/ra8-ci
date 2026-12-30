#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# infra/bootstrap.sh -- one-command setup for a fresh clone.
#
# Walks you from "git clone" to a deployable rig: checks prerequisites, writes
# your (git-ignored) inventory and installs the fleet's ssh aliases. At the end
# it prints the converge command for every declared host.
#
#   /bin/bash -p infra/bootstrap.sh    # or:  just infra::setup
#

if [[ "$-" == *p* ]]; then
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

  export BASH_ENV=/dev/null ENV=/dev/null PYTHONNOUSERSITE=1
  unset PYTHONHOME PYTHONPATH RA8_TOOL_VENV
  HOST_OS="$(/usr/bin/uname -s)"
  if [[ "$HOST_OS" == "Linux" ]]; then
    SAFE_BASE_PATH="/usr/bin:/bin"
  else
    SAFE_BASE_PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
  fi
  PATH="${SAFE_BASE_PATH}"
  export PATH

  if [[ "${1:-}" == "--selftest-boundary" ]]; then
    [[ "$PATH" == "$SAFE_BASE_PATH" && -z "${PYTHONHOME:-}" &&
      -z "${PYTHONPATH:-}" && -z "${RA8_TOOL_VENV:-}" ]] || exit 1
    exit 0
  fi

  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  ANSIBLE_DIR="${ROOT}/infra/ansible"
  PRIVATE_DIR="${ANSIBLE_DIR}/private"
  INVENTORY="${ANSIBLE_DIR}/inventory/hosts.ini"
  FLEET_FILE="${RA8_FLEET_FILE:-${HOME}/.config/ra8ci/fleet.yml}"

  say() { printf '\n== %s ==\n' "$1"; }

  is_supported_python() {
    local candidate="$1"
    [[ -n "$candidate" && -x "$candidate" ]] || return 1
    "$candidate" -I -S -c 'import sys; raise SystemExit(0 if (3, 11) <= sys.version_info[:2] <= (3, 14) else 1)' >/dev/null 2>&1
  }

  detect_python() {
    local candidate=""
    if [[ -n "${RA8_PYTHON:-}" ]]; then
      if is_supported_python "$RA8_PYTHON"; then
        printf '%s\n' "$RA8_PYTHON"
        return 0
      fi
      echo "  RA8_PYTHON=${RA8_PYTHON} is not an executable Python 3.11 through 3.14 interpreter." >&2
      return 1
    fi
    for candidate in \
      /opt/homebrew/bin/python3 \
      /opt/homebrew/bin/python3.14 \
      /opt/homebrew/bin/python3.13 \
      /opt/homebrew/bin/python3.12 \
      /opt/homebrew/bin/python3.11 \
      /usr/local/bin/python3 \
      /usr/local/bin/python3.14 \
      /usr/local/bin/python3.13 \
      /usr/local/bin/python3.12 \
      /usr/local/bin/python3.11 \
      /usr/bin/python3.14 \
      /usr/bin/python3.13 \
      /usr/bin/python3.12 \
      /usr/bin/python3.11 \
      /usr/bin/python3; do
      if is_supported_python "$candidate"; then
        printf '%s\n' "$candidate"
        return 0
      fi
    done
    return 1
  }

  say "ra8ci rig bootstrap"

  # 1. Prerequisites -----------------------------------------------------------
  BOOTSTRAP_PYTHON="$(detect_python)" || {
    echo "  Python 3.11 through 3.14 is required to bootstrap pinned uv (set RA8_PYTHON to override)." >&2
    exit 1
  }
  command -v ssh >/dev/null 2>&1 || {
    echo "  OpenSSH is required to reach the declared fleet." >&2
    exit 1
  }
  echo "  synchronizing uv-locked control-host dependencies (using ${BOOTSTRAP_PYTHON})..."
  if [[ "$HOST_OS" == "Linux" ]]; then
    UV_PROJECT_ENVIRONMENT="${ROOT}/.venv" UV_PYTHON_DOWNLOADS=never \
      UV_CACHE_DIR="${ROOT}/.tools/uv" \
      "${BOOTSTRAP_PYTHON}" -I -S "${ROOT}/scripts/dev/bootstrap_uv.py" \
      --ensure-and-run --no-config sync --locked --no-install-project \
      --python "${BOOTSTRAP_PYTHON}"
  else
    UV_PROJECT_ENVIRONMENT="${ROOT}/.venv" \
      UV_CACHE_DIR="${ROOT}/.tools/uv" \
      "${BOOTSTRAP_PYTHON}" -I -S "${ROOT}/scripts/dev/bootstrap_uv.py" \
      --ensure-and-run --no-config sync --locked --no-install-project \
      --python "${BOOTSTRAP_PYTHON}"
  fi
  PATH="${ROOT}/.venv/bin:${PATH}"
  export PATH
  for cmd in ansible ansible-playbook ansible-galaxy; do
    command -v "${cmd}" >/dev/null 2>&1 || {
      echo "  Locked environment is missing ${cmd}; uv synchronization is incomplete." >&2
      exit 1
    }
  done
  echo "  installing exact Ansible Galaxy collection versions..."
  /bin/bash -p "${ROOT}/scripts/dev/setup_ansible.sh"
  export ANSIBLE_COLLECTIONS_PATH="${ROOT}/.ansible/collections"

  mkdir -p "${PRIVATE_DIR}"

  # 2. Inventory (git-ignored, GENERATED) --------------------------------------
  #
  # Live fleet inventory lives outside Git in RA8_FLEET_FILE (default
  # ~/.config/ra8ci/fleet.yml); tracked infra/fleet.yml is only a non-routable
  # sample template.
  say "Inventory"
  if [[ ! -f "${FLEET_FILE}" ]]; then
    echo "  Note: ${FLEET_FILE} does not exist yet."
    echo "  Copy the sample template outside Git before editing your real hosts:"
    echo "    mkdir -p \"\$(dirname \"${FLEET_FILE}\")\" && cp \"${ROOT}/infra/fleet.yml\" \"${FLEET_FILE}\""
  fi
  "${BOOTSTRAP_PYTHON}" "${ROOT}/scripts/dev/fleet.py" inventory
  echo "  generated from ${FLEET_FILE}; edit that file (never tracked infra/fleet.yml), not ${INVENTORY#"${ROOT}"/}"

  # 3. SSH aliases (generated, outside the repo) -------------------------------
  #
  # The declaration carries every machine's real address, so nothing here NEEDS
  # an alias -- but the docs, the runbooks and everyone's fingers say `ssh dev`
  # and `ssh k3s-pve`, and those names used to exist on exactly one laptop. This
  # generates them from the same declaration, so a fresh control node has them
  # too.
  say "SSH aliases"
  "${BOOTSTRAP_PYTHON}" "${ROOT}/scripts/dev/fleet.py" ssh-config --install

  # 4. Converge through the declared fleet path --------------------------------
  say "Ready"
  # fleet.py derives the play order, inventory group, role variables and
  # transport for each host from RA8_FLEET_FILE; nothing here assembles them.
  echo "  Converge a declared host with:"
  "${BOOTSTRAP_PYTHON}" "${ROOT}/scripts/dev/fleet.py" list | awk 'NR > 1 && NF >= 3 && $1 != "just" && $1 != "docs/CI_FLEET.md" { print "    just infra::apply " $1 }'
else
  [[ "$-" == *p* ]]
fi
