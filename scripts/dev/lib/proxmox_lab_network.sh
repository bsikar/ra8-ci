#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# proxmox_lab_network.sh -- the isolated lab bridge and its firewall for
# scripts/dev/proxmox_lab_ci.sh: create, check, roll back and clean up.
#
# Sourced only, by proxmox_lab_ci.sh. It uses that script's globals
# (SSH_ALIAS, LINUX_BRIDGE, LINUX_SUBNET, LINUX_GATEWAY, ...) and helpers
# (die, remote_root, ...), so it must not be run or sourced on its own.
# shellcheck disable=SC2154  # LINUX_*/LAB_*/run_id/network_ip_forward_before come from proxmox_lab_ci.sh.

check_lab_bridge_absent() {
  local bridge="${1:-$LAB_BRIDGE}"
  [[ -n "$bridge" ]] || bridge="$LINUX_BRIDGE"
  if [[ "$bridge" == "$LINUX_BRIDGE" ]]; then
    remote_root "$bridge" "$LINUX_GATEWAY" "$LINUX_SUBNET" <<'REMOTE'
set -euo pipefail
bridge="$1"
gateway="$2"
subnet="$3"
state_dir="/run/ra8-lab-ci"
state="$state_dir/${bridge}.state"
exec 9>"/run/lock/ra8-lab-ci-${bridge}.lock"
flock -x 9
if ! ip link show "$bridge" >/dev/null 2>&1; then
  [[ ! -e "$state" && ! -L "$state" ]] || { printf 'stale managed %s state exists without its bridge\n' "$bridge"; exit 1; }
  exit 0
fi
[[ -d "$state_dir" && ! -L "$state_dir" && "$(stat -c %u "$state_dir")" == 0 && "$(stat -c %a "$state_dir")" == 700 ]] || {
  printf '%s lifecycle directory is not root-owned mode 0700\n' "$bridge"; exit 1;
}
[[ -f "$state" && ! -L "$state" && "$(stat -c %u "$state")" == 0 && "$(stat -c %a "$state")" == 600 ]] || {
  printf '%s exists without a valid root-owned lab lifecycle marker\n' "$bridge"; exit 1;
}
read -r old_forward saved_gateway saved_subnet <"$state"
[[ "$old_forward" == 0 || "$old_forward" == 1 ]] || { printf '%s\n' 'invalid saved ip_forward state'; exit 1; }
[[ "$saved_gateway" == "$gateway" && "$saved_subnet" == "$subnet" ]] || {
  printf 'managed %s marker does not match the requested lab network\n' "$bridge"; exit 1;
}
[[ "$(ip -o -4 addr show dev "$bridge" | awk 'NR == 1 {print $4}')" == "$gateway/24" ]] || {
  printf 'managed %s has an unexpected address\n' "$bridge"; exit 1;
}
ip -d link show dev "$bridge" | grep -q 'bridge' || {
  printf 'managed %s is not a bridge\n' "$bridge"; exit 1;
}
nft list tables | awk '$1 == "table" && $2 == "ip" && $3 ~ /^ra8_lab_ci_[0-9a-f]{16}$/ {found=1} END {exit !found}' || {
  printf 'managed %s has no active per-run lab firewall table\n' "$bridge"; exit 1;
}
REMOTE
    return
  fi
  remote_root "$bridge" <<'REMOTE'
set -euo pipefail
bridge="$1"
if ip link show "$bridge" >/dev/null 2>&1; then
  if qm list 2>/dev/null | awk '$3 == "running" && $1 == "9021" {found=1} END {exit !found}'; then
    printf 'note: an active CI run is currently using the %s lab bridge. (Run `just infra::lab::list` to view running lab guests).\n' "$bridge" >&2
    exit 1
  else
    printf 'the reserved %s lab bridge already exists; refusing to reuse unknown host network state\n' "$bridge" >&2
    exit 1
  fi
fi
REMOTE
}

setup_lab_network() {
  NFT_TABLE="ra8_lab_ci_${run_id}"
  if [[ "$LAB_BRIDGE" == "$LINUX_BRIDGE" ]]; then
    remote_root "$NFT_TABLE" "$LAB_GATEWAY" "$LAB_SUBNET" "$LAB_BRIDGE" "$LAB_VM_ID" <<'REMOTE'
set -euo pipefail
table="$1"
gateway="$2"
subnet="$3"
bridge="$4"
vmid="$5"
state_dir="/run/ra8-lab-ci"
state="$state_dir/${bridge}.state"
lock="/run/lock/ra8-lab-ci-${bridge}.lock"
exec 9>"$lock"
flock -x 9

derive_uplink_from_route() {
  local route="$1" interface="" found=0 index
  local -a fields=()
  read -r -a fields <<<"$route"
  for ((index = 0; index < ${#fields[@]}; index++)); do
    if [[ "${fields[index]}" == dev ]]; then
      ((found == 0 && index + 1 < ${#fields[@]})) || return 1
      interface="${fields[index + 1]}"
      found=1
    fi
  done
  [[ "$interface" =~ ^[[:alnum:]_.:-]{1,15}$ ]] || return 1
  printf '%s\n' "$interface"
}

route="$(ip -o route get 1.1.1.1)" || { printf '%s\n' 'could not determine the Proxmox uplink route' >&2; exit 1; }
uplink="$(derive_uplink_from_route "$route")" || {
  printf 'could not derive a safe uplink interface from route output: %s\n' "$route" >&2
  exit 1
}
if nft list table ip "$table" >/dev/null 2>&1; then
  printf '%s\n' 'the run-specific nft table already exists; refusing to reuse it' >&2
  exit 1
fi

created_bridge=0
marker_created=0
old_forward=""
rollback_shared_network() {
  local rc=$?
  trap - ERR
  set +e
  nft delete table ip "$table" >/dev/null 2>&1
  if ((created_bridge)); then
    ip addr flush dev "$bridge" scope global >/dev/null 2>&1
    ip link delete "$bridge" type bridge >/dev/null 2>&1
    [[ -z "$old_forward" ]] || sysctl -w "net.ipv4.ip_forward=$old_forward" >/dev/null 2>&1
  fi
  if ((marker_created)); then
    rm -f -- "$state"
  fi
  exit "$rc"
}
trap rollback_shared_network ERR

if ip link show "$bridge" >/dev/null 2>&1; then
  [[ -d "$state_dir" && ! -L "$state_dir" && "$(stat -c %u "$state_dir")" == 0 && "$(stat -c %a "$state_dir")" == 700 ]] || {
    printf '%s lifecycle directory is not root-owned mode 0700\n' "$bridge" >&2; exit 1;
  }
  [[ -f "$state" && ! -L "$state" && "$(stat -c %u "$state")" == 0 && "$(stat -c %a "$state")" == 600 ]] || {
    printf '%s exists without a valid root-owned lab lifecycle marker\n' "$bridge" >&2; exit 1;
  }
  read -r old_forward saved_gateway saved_subnet <"$state"
  [[ "$old_forward" == 0 || "$old_forward" == 1 ]] || { printf '%s\n' 'invalid saved ip_forward state' >&2; exit 1; }
  [[ "$saved_gateway" == "$gateway" && "$saved_subnet" == "$subnet" ]] || {
    printf 'managed %s marker does not match the requested lab network\n' "$bridge" >&2; exit 1;
  }
  [[ "$(ip -o -4 addr show dev "$bridge" | awk 'NR == 1 {print $4}')" == "$gateway/24" ]] || {
    printf 'managed %s has an unexpected address\n' "$bridge" >&2; exit 1;
  }
  [[ "$(ip -d link show dev "$bridge" | grep -c bridge)" -gt 0 ]] || {
    printf 'managed %s is not a bridge\n' "$bridge" >&2; exit 1;
  }
  [[ "$(sysctl -n net.ipv4.ip_forward)" == 1 ]] || {
    printf 'managed %s exists while IPv4 forwarding is disabled\n' "$bridge" >&2; exit 1;
  }
else
  [[ ! -e "$state" && ! -L "$state" ]] || { printf 'stale managed %s state exists without its bridge\n' "$bridge" >&2; exit 1; }
  if [[ -e "$state_dir" || -L "$state_dir" ]]; then
    [[ -d "$state_dir" && ! -L "$state_dir" && "$(stat -c %u "$state_dir")" == 0 && "$(stat -c %a "$state_dir")" == 700 ]] || {
      printf 'existing %s lifecycle directory is unsafe\n' "$bridge" >&2; exit 1;
    }
    [[ -z "$(find "$state_dir" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {
      printf 'unexpected contents exist in the %s lifecycle directory\n' "$bridge" >&2; exit 1;
    }
  else
    install -d -m 700 "$state_dir"
  fi
  old_forward="$(sysctl -n net.ipv4.ip_forward)"
  [[ "$old_forward" == 0 || "$old_forward" == 1 ]] || { printf '%s\n' 'unexpected ip_forward value' >&2; exit 1; }
  temp_state="$(mktemp "$state_dir/${bridge}.state.XXXXXX")"
  printf '%s %s %s\n' "$old_forward" "$gateway" "$subnet" >"$temp_state"
  chmod 600 "$temp_state"
  mv -- "$temp_state" "$state"
  marker_created=1
  ip link add "$bridge" type bridge
  created_bridge=1
  ip addr add "${gateway}/24" dev "$bridge"
  ip link set "$bridge" up
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
fi

plane_hil_upload_rule=""
plane_env="/etc/ra8-ci/plane-network.env"
if [[ -f "$plane_env" && ! -L "$plane_env" && "$(stat -c %u "$plane_env")" == 0 && "$(stat -c %a "$plane_env")" == 600 ]]; then
  plane_bridge="$(awk -F= '$1=="PLANE_BRIDGE"{print $2; exit}' "$plane_env" | tr -d '"' | tr -d '[:space:]')"
  plane_ip="$(awk -F= '$1=="PLANE_IP"{print $2; exit}' "$plane_env" | tr -d '"' | tr -d '[:space:]')"
  plane_hil_port="$(awk -F= '$1=="PLANE_HIL_UPLOAD_PORT"{print $2; exit}' "$plane_env" | tr -d '"' | tr -d '[:space:]')"
  if [[ "$plane_bridge" =~ ^[[:alnum:]_.:-]{1,15}$ && "$plane_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ && "$plane_hil_port" =~ ^[0-9]{1,5}$ ]] && ((plane_hil_port >= 1 && plane_hil_port <= 65535)); then
    plane_hil_upload_rule="    iifname @lab_ingress oifname \"${plane_bridge}\" ip daddr ${plane_ip} tcp dport ${plane_hil_port} accept"$'\n'
  fi
fi

nft -f - <<EOF
table ip $table {
  set lab_ingress {
    type ifname
    elements = { "$bridge", "fwbr${vmid}i0", "fwln${vmid}i0", "fwpr${vmid}p0" }
  }

  chain input {
    type filter hook input priority -100; policy accept;
    ct state established,related accept
    iifname @lab_ingress tcp dport { 3142, 8080 } accept
    iifname @lab_ingress drop
  }

  chain forward {
    type filter hook forward priority -100; policy accept;
    ct state established,related accept
    iifname != @lab_ingress accept
${plane_hil_upload_rule}    iifname @lab_ingress ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 } drop
    iifname @lab_ingress oifname "$uplink" udp dport 53 accept
    iifname @lab_ingress oifname "$uplink" tcp dport 53 accept
    iifname @lab_ingress oifname "$uplink" tcp dport { 80, 443 } accept
    iifname @lab_ingress drop
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$uplink" ip saddr $subnet masquerade
  }
}
EOF
trap - ERR
REMOTE
    network_ready=1
    return 0
  fi
network_ip_forward_before="$(remote_root "$NFT_TABLE" "$LAB_GATEWAY" "$LAB_SUBNET" "$LAB_BRIDGE" "$LAB_VM_ID" <<'REMOTE'
set -euo pipefail
table="$1"
gateway="$2"
subnet="$3"
bridge="$4"
vmid="$5"
derive_uplink_from_route() {
  local route="$1" interface="" found=0 index
  local -a fields=()
  read -r -a fields <<<"$route"
  for ((index = 0; index < ${#fields[@]}; index++)); do
    if [[ "${fields[index]}" == dev ]]; then
      ((found == 0 && index + 1 < ${#fields[@]})) || return 1
      interface="${fields[index + 1]}"
      found=1
    fi
  done
  [[ "$interface" =~ ^[[:alnum:]_.:-]{1,15}$ ]] || return 1
  printf '%s\n' "$interface"
}
route="$(ip -o route get 1.1.1.1)" || {
  printf '%s\n' 'could not determine the Proxmox uplink route' >&2
  exit 1
}
uplink="$(derive_uplink_from_route "$route")" || {
  printf 'could not derive a safe uplink interface from route output: %s\n' "$route" >&2
  exit 1
}

[[ ! -e /sys/class/net/"$bridge" ]] || {
  printf '%s appeared after preflight; refusing to touch it\n' "$bridge" >&2
  exit 1
}
if nft list table ip "$table" >/dev/null 2>&1; then
  printf '%s\n' 'the run-specific nft table already exists; refusing to reuse it' >&2
  exit 1
fi

old_forward="$(sysctl -n net.ipv4.ip_forward)"
rollback() {
  set +e
  nft delete table ip "$table" >/dev/null 2>&1
  ip addr flush dev "$bridge" scope global >/dev/null 2>&1
  ip link delete "$bridge" type bridge >/dev/null 2>&1
  sysctl -w "net.ipv4.ip_forward=$old_forward" >/dev/null 2>&1
}
trap rollback ERR

ip link add "$bridge" type bridge
ip addr add "${gateway}/24" dev "$bridge"
ip link set "$bridge" up
sysctl -w net.ipv4.ip_forward=1 >/dev/null
nft -f - <<EOF
table ip $table {
  set lab_ingress {
    type ifname
    elements = { "$bridge", "fwbr${vmid}i0", "fwln${vmid}i0", "fwpr${vmid}p0" }
  }

  chain input {
    type filter hook input priority -100; policy accept;
    ct state established,related accept
    iifname @lab_ingress tcp dport { 3142, 8080 } accept
    iifname @lab_ingress drop
  }

  chain forward {
    type filter hook forward priority -100; policy accept;
    ct state established,related accept
    iifname != @lab_ingress accept
    iifname @lab_ingress ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 } drop
    iifname @lab_ingress oifname "$uplink" udp dport 53 accept
    iifname @lab_ingress oifname "$uplink" tcp dport 53 accept
    iifname @lab_ingress oifname "$uplink" tcp dport { 80, 443 } accept
    iifname @lab_ingress drop
  }

  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "$uplink" ip saddr $subnet masquerade
  }
}
EOF
trap - ERR
printf '%s\n' "$old_forward"
REMOTE
)"
  network_ready=1
}

cleanup_lab_network() {
  ((network_ready)) || return 0
  local teardown_log
  if [[ "$LAB_BRIDGE" == "$LINUX_BRIDGE" ]]; then
    teardown_log="$(remote_root "$NFT_TABLE" "$LAB_BRIDGE" "$LAB_GATEWAY" "$LAB_SUBNET" 2>&1 <<'REMOTE'
set -euo pipefail
set -o errtrace
trap 'printf "lab network teardown failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
table="$1"
bridge="$2"
gateway="$3"
subnet="$4"
state_dir="/run/ra8-lab-ci"
state="$state_dir/${bridge}.state"
lock="/run/lock/ra8-lab-ci-${bridge}.lock"
exec 9>"$lock"
flock -x 9

[[ -f "$state" && ! -L "$state" && "$(stat -c %u "$state")" == 0 && "$(stat -c %a "$state")" == 600 ]] || {
  printf '%s\n' 'refusing shared network cleanup without its root-owned lifecycle marker' >&2; exit 1;
}
[[ -d "$state_dir" && ! -L "$state_dir" && "$(stat -c %u "$state_dir")" == 0 && "$(stat -c %a "$state_dir")" == 700 ]] || {
  printf '%s\n' 'refusing shared network cleanup with an unsafe lifecycle directory' >&2; exit 1;
}
read -r old_forward saved_gateway saved_subnet <"$state" || {
  printf '%s\n' 'the lab lifecycle marker is missing its fields' >&2
  exit 1
}
[[ "$old_forward" == 0 || "$old_forward" == 1 ]] || { printf '%s\n' 'invalid saved ip_forward state' >&2; exit 1; }
[[ "$saved_gateway" == "$gateway" && "$saved_subnet" == "$subnet" ]] || {
  printf '%s\n' 'shared network marker does not match the active lab network' >&2; exit 1;
}
ip link show "$bridge" >/dev/null 2>&1 || { printf '%s\n' 'managed lab bridge disappeared before cleanup' >&2; exit 1; }

if nft list table ip "$table" >/dev/null 2>&1; then
  nft delete table ip "$table"
fi
remaining_tables="$(nft list tables | awk -v current="$table" '$1 == "table" && $2 == "ip" && $3 ~ /^ra8_lab_ci_[0-9a-f]{16}$/ && $3 != current {print $3}')"
children="$(ip -o link show master "$bridge" 2>/dev/null | awk -F': ' '{print $2}')"
if [[ -n "$remaining_tables" || -n "$children" ]]; then
  printf 'preserving shared %s; other lab firewall tables or bridge ports remain\n' "$bridge"
  exit 0
fi

ip addr flush dev "$bridge" scope global
ip link set "$bridge" down
ip link delete "$bridge" type bridge
sysctl -w "net.ipv4.ip_forward=$old_forward" >/dev/null
rm -f -- "$state"
REMOTE
)" || {
    printf 'the lab network teardown script failed; its output follows\n%s\n' "$teardown_log" >&2
    return 1
  }
  [[ -n "$teardown_log" ]] && printf '%s\n' "$teardown_log" >&2
    network_ready=0
    return 0
  fi
  teardown_log="$(remote_root "$NFT_TABLE" "$network_ip_forward_before" "$LAB_BRIDGE" 2>&1 <<'REMOTE'
set -euo pipefail
set -o errtrace
trap 'printf "lab network teardown failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
table="$1"
old_forward="$2"
bridge="$3"

children="$(ip -o link show master "$bridge" 2>/dev/null | awk -F': ' '{print $2}')"
[[ -z "$children" ]] || {
  printf 'refusing network cleanup; unexpected %s ports remain: %s\n' "$bridge" "$children" >&2
  exit 1
}

if nft list table ip "$table" >/dev/null 2>&1; then
  nft delete table ip "$table"
fi
ip addr flush dev "$bridge" scope global
ip link set "$bridge" down
ip link delete "$bridge" type bridge
[[ "$old_forward" == "0" || "$old_forward" == "1" ]] || {
  printf '%s\n' 'refusing to restore an unexpected ip_forward value' >&2
  exit 1
}
sysctl -w "net.ipv4.ip_forward=$old_forward" >/dev/null
REMOTE
)" || {
  printf 'the lab network teardown script failed; its output follows\n%s\n' "$teardown_log" >&2
  return 1
}
[[ -n "$teardown_log" ]] && printf '%s\n' "$teardown_log" >&2
  network_ready=0
  return 0
}
