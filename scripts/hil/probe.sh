#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# hil_probe.sh -- Quick J-Link + board diagnostic over SSH to the Pi.
# Reports: Pi reachability, J-Link USB device presence, VTref, SWD
# connect, core halt state.  No firmware is written.
#
# Usage:
#   /bin/bash -p scripts/hil/probe.sh
#
# Exit codes:
#   0  -- probe fully connected and core halted OK
#   1  -- partial failure (see output)
#   2  -- Pi unreachable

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

  # Rig config (PI_HOST, JLINK_SN) comes from the gitignored .env, not the tree.
  _hil_dir="$(dirname "${BASH_SOURCE[0]}")"
  _hil_dir="$(cd "$_hil_dir" && pwd)"
  # shellcheck source=scripts/hil/lib/rig_env.sh
  source "$_hil_dir/lib/rig_env.sh"
  rig_require PI_HOST JLINK_SN

  # ---- bench mutual exclusion --------------------------------------------------
  # One actor at a time on the physical bench. The hold lives exactly as long as
  # this script does -- it is a live process on a kernel flock, not a lease -- so
  # nothing here can leave the bench stale. See scripts/hil/bench.sh.
  # shellcheck source=scripts/hil/lib/bench_lock.sh
  source "$_hil_dir/lib/bench_lock.sh"
  ra8_bench_require "J-Link + board diagnostic" || exit $?

  GREEN='\033[0;32m'
  RED='\033[0;31m'
  CYAN='\033[0;36m'
  NC='\033[0m'

  tag() { printf "${CYAN}[hil_probe]${NC} %s\n" "$*"; }
  ok() { printf "${GREEN}[OK]${NC}  %s\n" "$*"; }
  err() { printf "${RED}[FAIL]${NC} %s\n" "$*"; }

  # ---- 1. Pi reachable? --------------------------------------------------------
  tag "checking Pi ${PI_HOST}..."
  if ! ssh -o ConnectTimeout=5 -o BatchMode=yes "$PI_HOST" true 2>/dev/null; then
    err "cannot reach ${PI_HOST}"
    exit 2
  fi
  ok "Pi reachable"

  # ---- 2. Debug probe USB device visible on Pi? --------------------------------
  tag "checking USB devices on Pi..."
  USB_INFO=$(ssh "$PI_HOST" "lsusb 2>/dev/null | grep -iE 'segger|j-link|1366:|cmsis-dap|daplink|0d28:|2e8a:' || echo 'NOT_FOUND'")
  echo "    lsusb : ${USB_INFO}"
  if [[ "$USB_INFO" == "NOT_FOUND" ]]; then
    err "Debug probe USB device not found on Pi -- recheck USB cable or replug the board"
    exit 1
  fi
  ok "Debug probe USB device visible"

  # ---- 3. Select probe backend on Pi (prefer ra8_probe; jlink fallback) --------
  PROBE_BACKEND="${RA8_PROBE_BACKEND:-}"
  if [[ "$PROBE_BACKEND" != "jlink" ]] && ssh "$PI_HOST" "command -v ra8_probe >/dev/null 2>&1"; then
    PROBE_BACKEND="ra8_probe"
    ok "ra8_probe found"
  elif [[ "$PROBE_BACKEND" != "ra8_probe" ]] && ssh "$PI_HOST" "command -v JLinkExe >/dev/null 2>&1"; then
    PROBE_BACKEND="jlink"
    ok "JLinkExe found (legacy fallback)"
  else
    err "Neither ra8_probe nor JLinkExe found in PATH on ${PI_HOST} (RA8_PROBE_BACKEND=${RA8_PROBE_BACKEND:-auto})"
    exit 1
  fi

  # ---- 4. Run probe check on Pi (all parsing done remotely) --------------------
  tag "connecting via ${PROBE_BACKEND} SN=${JLINK_SN}, device=${JLINK_DEVICE}..."

  if [[ "$PROBE_BACKEND" == "ra8_probe" ]]; then
    # shellcheck disable=SC2087  # client-side substitution of JLINK_SN/JLINK_DEVICE is intentional
    ssh "$PI_HOST" /bin/bash -p <<REMOTE
set -euo pipefail
LOG=\$(mktemp)
trap 'rm -f "\$LOG"' EXIT
if ra8_probe info --target '${JLINK_DEVICE}' --serial '${JLINK_SN}' --speed 4000 >"\$LOG" 2>&1; then
  echo ""
  echo "---- ra8_probe info ----"
  cat "\$LOG"
  echo "------------------------"
  echo ""
  echo "OK   probe healthy -- ready to flash"
  exit 0
else
  echo ""
  echo "---- ra8_probe info (FAILED) ----"
  cat "\$LOG"
  echo "---------------------------------"
  echo ""
  echo "FAIL probe issues detected -- see above"
  exit 1
fi
REMOTE
    exit $?
  fi

  # shellcheck disable=SC2087  # client-side substitution of JLINK_SN/JLINK_DEVICE is intentional
  ssh "$PI_HOST" /bin/bash -p <<REMOTE
set -euo pipefail
TMP=\$(mktemp)
LOG=\$(mktemp)
trap 'rm -f "\$TMP" "\$LOG"' EXIT

cat > "\$TMP" <<JLINK
device ${JLINK_DEVICE}
si SWD
speed 4000
connect
ShowHWStatus
q
JLINK

JLinkExe -nogui 1 -SelectEmuBySN ${JLINK_SN} -commanderscript "\$TMP" > "\$LOG" 2>&1 || true

echo ""
echo "---- J-Link output ----"
grep -iE "O\.K\.|FAILED|Error|Warning|VTref|Cortex|DAP|AP\[|could not|halt|SWD|S/N:|uptime|Firmware" "\$LOG" || cat "\$LOG"
echo "-----------------------"
echo ""

VTREF=\$(grep -oE 'VTref=[0-9.]+V' "\$LOG" | head -1 | sed 's/VTref=//' || echo "unknown")
SN_OK=\$(grep -c "S/N: ${JLINK_SN}" "\$LOG" || true)
CONNECT_OK=\$(grep -c "Cortex-M85 identified" "\$LOG" || true)
HALT_WARN=\$(grep -c "CPU could not be halted" "\$LOG" || true)
DAP_FAIL=\$(grep -c "Failed to power up DAP" "\$LOG" || true)
AP_FAIL=\$(grep -c "Failed to configure AP" "\$LOG" || true)
USB_FAIL=\$(grep -c "Cannot connect to the probe" "\$LOG" || true)

echo "--- summary ---"
[[ "\$SN_OK"      -gt 0 ]] && echo "OK   J-Link probe found (SN ${JLINK_SN})" \
                           || echo "FAIL J-Link probe NOT found -- USB issue?"
[[ "\$USB_FAIL"   -gt 0 ]] && echo "FAIL Cannot connect to probe -- replug USB or reboot Pi"
echo "     VTref : \${VTREF}"
[[ "\$VTREF" != "0.000V" && "\$VTREF" != "unknown" ]] \
    && echo "OK   VTref=\${VTREF} (board powered)" \
    || echo "FAIL VTref=\${VTREF} -- board not powered?"
[[ "\$CONNECT_OK" -gt 0 ]] && echo "OK   Cortex-M85 identified" \
                           || echo "FAIL could not identify Cortex-M85"
[[ "\$DAP_FAIL" -gt 0 && "\$CONNECT_OK" -eq 0 ]] && echo "FAIL DAP power-up failed -- TrustZone/SSD or board state" || \
[[ "\$DAP_FAIL" -gt 0 && "\$CONNECT_OK" -gt 0 ]] && echo "WARN DAP first-attempt retry (normal for RA8D2) -- recovered OK" || true
[[ "\$AP_FAIL"    -gt 0 ]] && echo "FAIL AP configuration failed -- try hil_erase.sh then reflash"
[[ "\$HALT_WARN"  -gt 0 ]] && echo "FAIL CPU could not be halted -- firmware blocking debug" \
                           || echo "OK   no halt warnings"

if [[ "\$CONNECT_OK" -gt 0 && "\$HALT_WARN" -eq 0 && "\$AP_FAIL" -eq 0 ]]; then
    echo ""
    echo "OK   probe healthy -- ready to flash"
    exit 0
else
    echo ""
    echo "FAIL probe issues detected -- see above"
    exit 1
fi
REMOTE
else
  [[ "$-" == *p* ]]
fi
