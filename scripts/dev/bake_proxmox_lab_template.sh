#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# Bake pinned CI toolchains directly into the Debian golden template (VM 9001).
# Once baked, all disposable lab CI runs start in ~5 seconds with zero toolchain-install overhead.

# The real body is reachable only after the protected shebang has taken
# effect. An explicit ordinary-Bash caller may already have run arbitrary
# BASH_ENV code, so it fails through shell grammar instead of attempting an
# in-process repair. Raw exported-function rows are removed before any later
# ordinary Bash descendant can import them.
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
  umask 077

  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

  # shellcheck source=scripts/dev/lib/lab_ci_network.sh
  source "$REPO_ROOT/scripts/dev/lib/lab_ci_network.sh"

  SSH_ALIAS="${SSH_ALIAS:-${RA8_PROXMOX_SSH_ALIAS:-pve}}"
  ORIGINAL_TEMPLATE_ID=9001
  TARGET_TEMPLATE_ID="$ORIGINAL_TEMPLATE_ID"
  STAGING_BACKUP_VM_ID=9099
  MANIFEST_DIGEST=""
  SELFTEST=0
  BAKER_VM_ID=9020
  STORAGE_ID="ra8-tf-lab"
  POOL_ID="ra8-tf-lab"
  BRIDGE="$RA8_LAB_CI_BRIDGE"
  GATEWAY="$RA8_LAB_CI_GATEWAY"
  GUEST_IP="${RA8_LAB_CI_ADDRESS_PREFIX}30"
  GUEST_USER="terraform-lab"

  info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
  success() { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
  warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
  die() {
    printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2
    exit 1
  }

  usage() {
    printf 'usage: %s [--candidate-vmid <9091>] [--manifest-digest <12-hex>] [--selftest]\n' "$0" >&2
    exit 2
  }

  validate_candidate_vmid() {
    local v="$1"
    [[ "$v" =~ ^909[0-8]$ ]] || die "candidate VMID must be in 9090..9098 (refusing to target live template 9001): $v"
  }

  validate_manifest_digest() {
    local d="$1"
    [[ "$d" =~ ^[0-9a-f]{12}$ ]] || die "manifest digest must be 12 lowercase hex chars: $d"
  }

  parse_args() {
    while [[ $# -gt 0 ]]; do
      case "$1" in
        --candidate-vmid)
          [[ $# -ge 2 ]] || die "--candidate-vmid requires a value"
          validate_candidate_vmid "$2"
          TARGET_TEMPLATE_ID="$2"
          shift 2
          ;;
        --manifest-digest)
          [[ $# -ge 2 ]] || die "--manifest-digest requires a value"
          validate_manifest_digest "$2"
          MANIFEST_DIGEST="$2"
          shift 2
          ;;
        --selftest)
          SELFTEST=1
          shift
          ;;
        -h | --help)
          usage
          ;;
        *)
          die "unknown argument: $1"
          ;;
      esac
    done
  }

  run_selftest() {
    validate_candidate_vmid 9091
    for bad in 9001 9012 9099 bad ""; do
      if (validate_candidate_vmid "$bad") >/dev/null 2>&1; then
        die "selftest accepted invalid candidate VMID: $bad"
      fi
    done
    validate_manifest_digest "0123456789ab"
    for bad_d in "short" "ZZZZZZZZZZZZ" "0123456789ab;id"; do
      if (validate_manifest_digest "$bad_d") >/dev/null 2>&1; then
        die "selftest accepted invalid manifest digest: $bad_d"
      fi
    done
    if (parse_args --unknown-flag) >/dev/null 2>&1; then
      die "selftest accepted unknown flag"
    fi
    (
      parse_args --candidate-vmid 9091 --manifest-digest 0123456789ab
      [[ "$TARGET_TEMPLATE_ID" == "9091" && "$ORIGINAL_TEMPLATE_ID" == "9001" ]] || exit 1
    ) || die "selftest candidate-vmid parse failed"
    printf '%s\n' 'bake_proxmox_lab_template.sh --selftest: PASS'
  }

  parse_args "$@"
  if ((SELFTEST)); then
    run_selftest
    exit 0
  fi

  remote_root() {
    ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n /bin/bash -s -- "$@"
  }

  network_up=0
  bake_run_id=""
  KEY_FILE=""
  proxy_pid=""
  proxy_log=""

  cleanup() {
    local rc=$?
    if ((rc != 0)); then
      warn "Cleaning up temporary baker VM $BAKER_VM_ID on failure..."
      remote_root "$BAKER_VM_ID" <<'REMOTE' || true
qm stop "$1" --timeout 10 >/dev/null 2>&1 || true
qm set "$1" --protection 0 >/dev/null 2>&1 || true
qm destroy "$1" --purge 1 >/dev/null 2>&1 || true
REMOTE
    fi
    if [[ -n "$proxy_pid" ]] && kill -0 "$proxy_pid" 2>/dev/null; then
      kill "$proxy_pid" 2>/dev/null || true
      wait "$proxy_pid" 2>/dev/null || true
    fi
    if ((network_up)) && [[ -n "$bake_run_id" ]]; then
      RA8_LAB_NODE=pve1 RA8_LAB_NETWORK_APPROVED=1 RA8_LAB_EGRESS_APPROVED=1 \
        RA8_TOFU_GUEST_PROFILE=linux RA8_TOFU_GUEST_VM_ID=9020 \
        /bin/bash -p "$REPO_ROOT/infra/terraform/lab-guest.sh" network down "$bake_run_id" >/dev/null 2>&1 || true
      network_up=0
    fi
    [[ -z "$KEY_FILE" ]] || rm -f "$KEY_FILE" "$KEY_FILE.pub"
    [[ -z "$proxy_log" ]] || rm -f "$proxy_log"
    exit "$rc"
  }
  trap cleanup EXIT INT TERM

  info "Checking SSH connection to Proxmox host '$SSH_ALIAS'..."
  if ! ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" /bin/true >/dev/null 2>&1; then
    die "Cannot connect to '$SSH_ALIAS' via SSH."
  fi

  # Ensure cache server is up
  "$SCRIPT_DIR/setup_lab_cache.sh"

  info "Bringing up temporary lab bridge $BRIDGE for baking..."
  bake_run_id="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  RA8_LAB_NODE=pve1 RA8_LAB_NETWORK_APPROVED=1 RA8_LAB_EGRESS_APPROVED=1 \
    RA8_TOFU_GUEST_PROFILE=linux RA8_TOFU_GUEST_VM_ID=9020 \
    /bin/bash -p "$REPO_ROOT/infra/terraform/lab-guest.sh" network up "$bake_run_id"
  network_up=1

  info "Preparing temporary baker VM $BAKER_VM_ID from template $ORIGINAL_TEMPLATE_ID..."
  run_id="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  KEY_FILE="/tmp/ra8_bake_$run_id"
  rm -f "$KEY_FILE" "$KEY_FILE.pub"
  ssh-keygen -q -t ed25519 -N '' -C "ra8-bake-$run_id" -f "$KEY_FILE"
  scp -q "$KEY_FILE.pub" "$SSH_ALIAS:/tmp/ra8_bake.pub"

  remote_root "$ORIGINAL_TEMPLATE_ID" "$BAKER_VM_ID" "$POOL_ID" "$STORAGE_ID" "$BRIDGE" "$GUEST_IP" "$GATEWAY" "$GUEST_USER" <<'REMOTE'
set -euo pipefail
orig="$1"; baker="$2"; pool="$3"; storage="$4"; bridge="$5"; ip="$6"; gw="$7"; user="$8"

if qm status "$baker" >/dev/null 2>&1; then
  qm stop "$baker" --timeout 10 >/dev/null 2>&1 || true
  qm set "$baker" --protection 0 >/dev/null 2>&1 || true
  qm destroy "$baker" --purge 1 >/dev/null 2>&1 || true
fi

# Clone template to temporary baker VM
qm clone "$orig" "$baker" --name "ra8-lab-baker" --pool "$pool" --storage "$storage" --full 1
qm set "$baker" --protection 0
qm set "$baker" --cpu host
qm set "$baker" --description "Temporary builder VM for baking pinned CI toolchains"
qm set "$baker" --net0 "virtio,bridge=$bridge,firewall=1,rate=10"
qm set "$baker" --ide2 "$storage:cloudinit"
qm set "$baker" --ipconfig0 "ip=$ip/24,gw=$gw"
qm set "$baker" --nameserver "1.1.1.1"
qm set "$baker" --ciuser "$user"
qm set "$baker" --sshkeys /tmp/ra8_bake.pub
rm -f /tmp/ra8_bake.pub

# Start baker VM
qm start "$baker"
REMOTE

  proxy_log="/tmp/ra8_bake_proxy_${run_id}.log"
  proxy_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
  python3 "$REPO_ROOT/scripts/dev/ssh_loopback_proxy.py" --port "$proxy_port" --target guest --vmid "$BAKER_VM_ID" >"$proxy_log" 2>&1 &
  proxy_pid=$!

  proxy_ready=0
  for _ in {1..30}; do
    if ! kill -0 "$proxy_pid" 2>/dev/null; then
      proxy_err=""
      if [[ -s "$proxy_log" ]]; then
        proxy_err="$(cat "$proxy_log")"
      fi
      die "Guest SSH loopback proxy exited early: $proxy_err"
    fi
    if (echo >/dev/tcp/127.0.0.1/"$proxy_port") >/dev/null 2>&1; then
      proxy_ready=1
      break
    fi
    sleep 1
  done
  if ((!proxy_ready)); then
    die "Localhost guest SSH proxy did not accept connections on port $proxy_port"
  fi

  SSH_OPTS=(-i "$KEY_FILE" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3)

  info "Waiting for baker VM SSH to come online..."
  ready=0
  last_ssh_err=""
  for _ in {1..120}; do
    if ssh_err="$(ssh "${SSH_OPTS[@]}" -p "$proxy_port" "$GUEST_USER@127.0.0.1" true 2>&1)"; then
      ready=1
      break
    fi
    last_ssh_err="$ssh_err"
    sleep 2
  done
  if ((!ready)); then
    set +e
    qm_status_out="$(ssh -n -o BatchMode=yes "$SSH_ALIAS" sudo -n qm status "$BAKER_VM_ID" 2>&1)"
    nc_out="$(ssh -n -o BatchMode=yes "$SSH_ALIAS" /usr/bin/nc -vz -w 2 "$GUEST_IP" 22 2>&1)"
    proxy_out="$(cat "$proxy_log" 2>/dev/null)"
    set -e
    warn "qm status: $qm_status_out"
    warn "pve nc check: $nc_out"
    warn "last ssh stderr: $last_ssh_err"
    warn "proxy log: $proxy_out"
    die "Timed out waiting for baker VM SSH."
  fi
  success "Baker VM is online."

  info "Packaging repository context for template bake..."
  temp_tar="$(mktemp "${TMPDIR:-/tmp}/ra8_bake_src.XXXXXX.tar")"
  python3 -B -I -c '
import subprocess, sys
subprocess.run(["git", "-C", sys.argv[1], "archive", "--format=tar", "-o", sys.argv[2], "HEAD"], check=True)
' "$REPO_ROOT" "$temp_tar"

  if ! scp "${SSH_OPTS[@]}" -P "$proxy_port" "$temp_tar" "$GUEST_USER@127.0.0.1:/tmp/source.tar"; then
    rm -f -- "$temp_tar"
    exit 1
  fi
  rm -f -- "$temp_tar"

  info "Baking pinned CI toolchains inside baker VM (using local apt and artifact caches)..."
  ssh "${SSH_OPTS[@]}" -p "$proxy_port" "$GUEST_USER@127.0.0.1" bash -s -- "$GATEWAY" <<'GUEST_BAKE'
set -euo pipefail
gateway="${1:-198.51.100.1}"
BAKE_STAGE="$(mktemp -d)"
trap 'rm -rf -- "${BAKE_STAGE:-}"' EXIT

# Use local apt-cacher-ng proxy
if curl -s --connect-timeout 2 "http://$gateway:3142" >/dev/null 2>&1; then
  echo "Acquire::http::Proxy \"http://$gateway:3142\";" | sudo tee /etc/apt/apt.conf.d/01proxy >/dev/null
fi

# Expand partition
root_dev="$(findmnt -n -o SOURCE / 2>/dev/null || echo /dev/sda1)"
disk_name="$(lsblk -no PKNAME "$root_dev" 2>/dev/null || echo sda)"
sudo growpart "/dev/$disk_name" 1 2>/dev/null || true
sudo resize2fs "$root_dev" 2>/dev/null || true

# Subordinate IDs for rootless Podman
if ! grep -q "^$USER:" /etc/subuid 2>/dev/null; then
  sudo usermod --add-subuids 100000-165535 --add-subgids 100000-165535 "$USER"
fi

# Stop and kill first-boot apt automation BEFORE enabling DNS so locks are free
sudo systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
sudo systemctl stop apt-daily.service apt-daily-upgrade.service unattended-upgrades.service >/dev/null 2>&1 || true
attempts=0
while sudo fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock >/dev/null 2>&1; do
  attempts=$((attempts + 1))
  if ((attempts == 1)); then
    sudo pkill -TERM -x apt-get >/dev/null 2>&1 || true
    sudo pkill -TERM -x apt.systemd.dai >/dev/null 2>&1 || true
    sudo pkill -TERM -x unattended-upgr >/dev/null 2>&1 || true
    sleep 5
    continue
  fi
  if ((attempts >= 12)); then
    sudo pkill -KILL -x apt-get >/dev/null 2>&1 || true
    sudo pkill -KILL -x apt.systemd.dai >/dev/null 2>&1 || true
    sudo pkill -KILL -x unattended-upgr >/dev/null 2>&1 || true
    sleep 2
    break
  fi
  sleep 5
done
sudo dpkg --configure -a

# Ensure DNS resolves 1.1.1.1 (allowed by host firewall)
sudo mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=1.1.1.1\n' | sudo tee /etc/systemd/resolved.conf.d/lab-dns.conf >/dev/null
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  sudo systemctl restart systemd-resolved
else
  printf 'nameserver 1.1.1.1\n' | sudo tee /etc/resolv.conf >/dev/null
fi

# Install substrate
sudo apt-get -o DPkg::Lock::Timeout=300 update -qq
sudo apt-get -o DPkg::Lock::Timeout=300 install -y -qq \
  podman git git-lfs python3 python3-venv curl ca-certificates fuse-overlayfs \
  gdb-multiarch libicu72 libfribidi0 libharfbuzz0b jq cmake ninja-build pkg-config build-essential ccache \
  gnupg xz-utils poppler-utils qemu-system-misc

# LLVM 22 toolchain (matches host C23 + clang-format-22 gate expectations)
llvm_gpg_sha="8b2a587ffd672c4687e7581dad4b2f6c1bb2ad6b480cd9771ba2ff48e0b8c75d"
llvm_gpg_fpr="6084F3CF814B57C1CF12EFD515CF4D18AF4F7421"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
  --connect-timeout 15 --max-time 60 -fsSL \
  https://apt.llvm.org/llvm-snapshot.gpg.key -o "${BAKE_STAGE}/llvm-snapshot.gpg.key"
printf '%s  %s\n' "$llvm_gpg_sha" "${BAKE_STAGE}/llvm-snapshot.gpg.key" | sha256sum -c -
gpg --show-keys --with-colons "${BAKE_STAGE}/llvm-snapshot.gpg.key" |
  awk -F: '$1 == "fpr" {print $10}' | grep -qx "$llvm_gpg_fpr"
sudo rm -f /usr/share/keyrings/llvm-snapshot.gpg
sudo gpg --batch --dearmor -o /usr/share/keyrings/llvm-snapshot.gpg "${BAKE_STAGE}/llvm-snapshot.gpg.key"
rm -f "${BAKE_STAGE}/llvm-snapshot.gpg.key"
echo "deb [signed-by=/usr/share/keyrings/llvm-snapshot.gpg] http://apt.llvm.org/bookworm/ llvm-toolchain-bookworm-22 main" |
  sudo tee /etc/apt/sources.list.d/llvm-toolchain-bookworm-22.list >/dev/null
sudo apt-get -o DPkg::Lock::Timeout=300 update -qq
sudo apt-get -o DPkg::Lock::Timeout=300 install -y -qq clang-22 clang-format-22 lld-22
[ -e /usr/bin/clang ] || sudo ln -sfn /usr/bin/clang-22 /usr/bin/clang
[ -e /usr/bin/clang++ ] || sudo ln -sfn /usr/bin/clang++-22 /usr/bin/clang++
[ -e /usr/bin/clang-format ] || sudo ln -sfn /usr/bin/clang-format-22 /usr/bin/clang-format
[ -e /usr/bin/ld.lld ] || sudo ln -sfn /usr/bin/ld.lld-22 /usr/bin/ld.lld
[ -e /usr/bin/lld ] || sudo ln -sfn /usr/bin/lld-22 /usr/bin/lld
sudo git lfs install --system >/dev/null 2>&1 || true

# Configure container runtime
mkdir -p ~/.config/containers
cat > ~/.config/containers/containers.conf <<'EOF'
[containers]
[engine]
cgroup_manager = "cgroupfs"
events_logger = "file"
EOF

cat > ~/.config/containers/storage.conf <<'EOF'
[storage]
driver = "overlay"
[storage.options.overlay]
mount_program = "/usr/bin/fuse-overlayfs"
EOF

# Unpack context
mkdir -p ~/ra8-bake
tar -xf /tmp/source.tar -C ~/ra8-bake
rm -f /tmp/source.tar

# Install pinned native host & cross toolchains (single source of truth: infra/images/manifest.json)
manifest_pin() {
  local path="$1"
  python3 -B -I -c '
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    cur = json.load(fh)
for part in sys.argv[2].split("."):
    cur = cur[part]
print(cur)
' ~/ra8-bake/infra/images/manifest.json "$path"
}
zig_version="$(manifest_pin toolchains.zig.version)"
zig_sha="$(manifest_pin toolchains.zig.sha256.linux_x86_64)"
just_version="$(manifest_pin toolchains.just.version)"
just_sha="$(manifest_pin toolchains.just.sha256.linux_x86_64_musl)"
arm_release="$(manifest_pin toolchains.arm_gnu_toolchain.version)"
arm_sha="$(manifest_pin toolchains.arm_gnu_toolchain.sha256.linux_x86_64)"
[[ -n "$zig_version" && -n "$zig_sha" && -n "$just_version" && -n "$just_sha" && -n "$arm_release" && -n "$arm_sha" ]]

curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 -fsSL -o "${BAKE_STAGE}/zig.tar.xz" \
  "https://ziglang.org/download/${zig_version}/zig-x86_64-linux-${zig_version}.tar.xz"
printf '%s  %s\n' "$zig_sha" "${BAKE_STAGE}/zig.tar.xz" | sha256sum -c -
sudo rm -rf /usr/local/zig
sudo mkdir -p /usr/local/zig
sudo tar -xf "${BAKE_STAGE}/zig.tar.xz" --strip-components=1 -C /usr/local/zig
rm -f "${BAKE_STAGE}/zig.tar.xz"
sudo ln -sfn /usr/local/zig/zig /usr/local/bin/zig
[ "$(/usr/local/bin/zig version)" = "$zig_version" ]

curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 180 -fsSL -o "${BAKE_STAGE}/just.tar.gz" \
  "https://github.com/casey/just/releases/download/${just_version}/just-${just_version}-x86_64-unknown-linux-musl.tar.gz"
printf '%s  %s\n' "$just_sha" "${BAKE_STAGE}/just.tar.gz" | sha256sum -c -
rm -rf "${BAKE_STAGE}/just"
mkdir -p "${BAKE_STAGE}/just"
tar -xzf "${BAKE_STAGE}/just.tar.gz" -C "${BAKE_STAGE}/just" just
sudo install -m 0755 "${BAKE_STAGE}/just/just" /usr/local/bin/just
rm -rf "${BAKE_STAGE}/just" "${BAKE_STAGE}/just.tar.gz"
/usr/local/bin/just --version

curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 600 -fsSL --retry 5 --retry-delay 2 -o "${BAKE_STAGE}/armgcc.tar.xz" \
  "https://developer.arm.com/-/media/Files/downloads/gnu/${arm_release}/binrel/arm-gnu-toolchain-${arm_release}-x86_64-arm-none-eabi.tar.xz"
printf '%s  %s\n' "$arm_sha" "${BAKE_STAGE}/armgcc.tar.xz" | sha256sum -c -
sudo rm -rf /opt/arm-gnu-toolchain-15.2
sudo mkdir -p /opt/arm-gnu-toolchain-15.2
sudo tar -xf "${BAKE_STAGE}/armgcc.tar.xz" --strip-components=1 -C /opt/arm-gnu-toolchain-15.2
rm -f "${BAKE_STAGE}/armgcc.tar.xz"
# Compatibility path from infra/images/manifest.json (same as the Azure/GCP/Hyper-V builders).
sudo rm -rf /opt/arm-gnu-toolchain-13.3
sudo ln -sfn /opt/arm-gnu-toolchain-15.2 /opt/arm-gnu-toolchain-13.3
for bin in /opt/arm-gnu-toolchain-15.2/bin/arm-none-eabi-*; do
  sudo ln -sfn "$bin" "/usr/local/bin/$(basename "$bin")"
done
arm-none-eabi-gcc --version | head -n 1
clang-22 --version | head -n 1

# Shared build cache: sccache 0.21.0 + WebDAV config + CMake ccache launcher shim
sccache_version="0.21.0"
sccache_sha="178e37c0b0d48f8f95f72b6ea9e1f2c1327be93822dc98de36d25c851dc65c80"
sccache_tar="sccache-v${sccache_version}-x86_64-unknown-linux-musl.tar.gz"
if ! curl --connect-timeout 2 --max-time 120 -fsSL -o "${BAKE_STAGE}/sccache.tar.gz" "http://${gateway}:8080/${sccache_tar}"; then
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 -fsSL -o "${BAKE_STAGE}/sccache.tar.gz" \
    "https://github.com/mozilla/sccache/releases/download/v${sccache_version}/${sccache_tar}"
fi
printf '%s  %s\n' "$sccache_sha" "${BAKE_STAGE}/sccache.tar.gz" | sha256sum -c -
rm -rf "${BAKE_STAGE}/sccache"
mkdir -p "${BAKE_STAGE}/sccache"
tar -xzf "${BAKE_STAGE}/sccache.tar.gz" --strip-components=1 -C "${BAKE_STAGE}/sccache"
sudo install -m 0755 "${BAKE_STAGE}/sccache/sccache" /usr/local/bin/sccache
rm -rf "${BAKE_STAGE}/sccache" "${BAKE_STAGE}/sccache.tar.gz"
/usr/local/bin/sccache --version

sudo mkdir -p /etc/sccache /etc/skel/.config/sccache
cat <<EOF | sudo tee /etc/sccache/config /etc/skel/.config/sccache/config >/dev/null
[cache.webdav]
endpoint = "http://${gateway}:8080/sccache/"
EOF
sudo chmod 0644 /etc/sccache/config /etc/skel/.config/sccache/config

cat <<EOF | sudo tee /usr/local/bin/ccache >/dev/null
#!/bin/sh
set -eu
GATEWAY="${gateway}"
CONF_FILE="/etc/sccache/config"
probe_mode() {
  uid="\$(id -u)"
  marker="/tmp/.ra8-sccache-mode-\${uid}"
  if [ -r "\$marker" ]; then
    cat "\$marker"
    return 0
  fi
  mode="ccache"
  if [ -r "\$CONF_FILE" ] && curl -fsS --connect-timeout 1 --max-time 2 "http://\${GATEWAY}:8080/health" >/dev/null 2>&1; then
    if SCCACHE_CONF="\$CONF_FILE" /usr/local/bin/sccache --start-server >/dev/null 2>&1; then
      mode="sccache"
    fi
  fi
  tmp_marker="\${marker}.\$\$"
  printf '%s\n' "\$mode" > "\$tmp_marker" 2>/dev/null && mv -f "\$tmp_marker" "\$marker" 2>/dev/null || rm -f "\$tmp_marker"
  printf '%s\n' "\$mode"
}
if [ "\$#" -eq 0 ]; then
  exec /usr/bin/ccache
fi
case "\$1" in
  -V|--version|-p|--get-config|-c|-C|--cleanup|--clear|-h|--help|-z|--zero-stats)
    exec /usr/bin/ccache "\$@"
    ;;
  -s|--show-stats)
    if [ "\$(probe_mode)" = "sccache" ]; then
      export SCCACHE_CONF="\${SCCACHE_CONF:-\$CONF_FILE}"
      exec /usr/local/bin/sccache --show-stats
    fi
    exec /usr/bin/ccache "\$@"
    ;;
esac
if [ "\$(probe_mode)" = "sccache" ]; then
  export SCCACHE_CONF="\${SCCACHE_CONF:-\$CONF_FILE}"
  exec /usr/local/bin/sccache "\$@"
fi
exec /usr/bin/ccache "\$@"
EOF
sudo chmod 0755 /usr/local/bin/ccache

# Shared Zig global cache: pre-warm std / compiler_rt / ubsan_rt only
# (Zig 0.17 p/<hash>.tar.gz pre-seeding breaks zig build on .lazy=true GitHub archives in the ra8-emulator EIL)
zig_global_cache="/var/cache/ra8-zig-global"
sudo rm -rf "$zig_global_cache"
sudo mkdir -p "$zig_global_cache"
sudo chmod 0777 "$zig_global_cache"

# Pre-warm Zig std / compiler_rt / ubsan_rt cache for host and Cortex-M targets
mkdir -p /tmp/ra8-zig-warmup
cat > /tmp/ra8-zig-warmup/lib.zig <<'ZIGEOF'
const std = @import("std");
pub export fn ra8_warmup(x: u32) u32 { return x +% 1; }
test "warmup" { try std.testing.expectEqual(@as(u32, 2), ra8_warmup(1)); }
ZIGEOF
(
  cd /tmp/ra8-zig-warmup
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build-lib -OReleaseSafe lib.zig
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build-lib -ODebug lib.zig
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig test lib.zig
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build-lib -target thumb-freestanding -mcpu=cortex_m85 -OReleaseSmall lib.zig
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build-lib -target thumb-freestanding -mcpu=cortex_m85 -OReleaseSafe lib.zig
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build-lib -target thumb-freestanding -mcpu=cortex_m33 -OReleaseSmall lib.zig
)

# Pre-seed pinned Zig packages (Codeberg aro/translate_c + emulator build.zig.zon
# deps ra8_firmware/zlinter) from the lab mirror when present so ephemeral
# runners avoid upstream network fetches. Zig 0.17 requires zig fetch to register
# p/<hash> and p/<hash>.tar.gz together.
seed_zig_mirror_pkg() {
  local expected_hash="$1"
  local expected_sha="$2"
  local fallback_url="$3"
  local mirror_name="${4:-${expected_hash}.tar.gz}"
  local tmp_tgz="/tmp/zig-${expected_hash}.tar.gz"
  local stage_dir="/tmp/ra8-zig-stage-${expected_hash}"
  local pkg_root=""
  local got=""
  rm -rf "$stage_dir"
  mkdir -p "$stage_dir"
  if curl --connect-timeout 5 -fsSL -o "$tmp_tgz" "http://${gateway}:8080/zig-p/${mirror_name}"; then
    printf '%s  %s\n' "$expected_sha" "$tmp_tgz" | sha256sum -c -
    tar -xzf "$tmp_tgz" -C "$stage_dir"
    rm -f "$tmp_tgz"
    pkg_root="$(find "$stage_dir" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
    test -n "$pkg_root"
    got="$(ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig fetch "$pkg_root")"
    rm -rf "$stage_dir"
  else
    rm -rf "$stage_dir"
    got="$(ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig fetch "$fallback_url")"
  fi
  if [[ "$got" != "$expected_hash" ]]; then
    echo "error: zig fetch returned ${got} (expected ${expected_hash})" >&2
    return 1
  fi
  test -f "${zig_global_cache}/p/${expected_hash}.tar.gz"
}
seed_zig_mirror_pkg \
  "aro-0.0.0-JSD1QtuBNwCASyBtNF3pqTl_W3oAJQGEVyFAtrBSE_Pa" \
  "cbe70387fdec7ba9bdaea4c28f1ea4a09a771eec03fd8165bff1f9ae9f604daa" \
  "git+https://codeberg.org/ziglang/arocc#d0c8c4d9c55daa7ef6e40cf0f630a5b5e900989b"
seed_zig_mirror_pkg \
  "translate_c-0.0.0-Q_BUWoFOBwAhz77Zd15HCVuhTKzdUKc94kezmCeJ7IC_" \
  "fa558558330f8c900c27c6b2c22da0ef6d481374536f1447de57eaad416b25f5" \
  "git+https://codeberg.org/ziglang/translate-c#875969d3493e245e01bf5d7860f792d8f3eb9ef5"
seed_zig_mirror_pkg \
  "ra8_firmware-0.1.0-HagwjcH1QQpZgdU_hm60Ab2TqAPOde9mjwTWzF0GQAIl" \
  "a1e9e9dfe4a74e135c3df3885af8b8818f5e8c27597d852763e9be33c72d6abd" \
  "https://github.com/bsikar/ra8-firmware/archive/4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz" \
  "ra8-firmware-4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz"
seed_zig_mirror_pkg \
  "zlinter-0.0.1-OjQ08ftpFgDQ3g8eA9mvbFIp_JMCkR91eyYGKXEGCiJc" \
  "86c931340ee53705fd2ab3a0341d79748337b21630f735507781b1cc375f276c" \
  "https://github.com/KurtWagner/zlinter/archive/625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz" \
  "zlinter-625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz"
sudo chmod -R a+rwX "$zig_global_cache"
rm -rf /tmp/ra8-zig-verify-src /tmp/ra8-zig-verify-cache
mkdir -p /tmp/ra8-zig-verify-src
tar -xzf "${zig_global_cache}/p/translate_c-0.0.0-Q_BUWoFOBwAhz77Zd15HCVuhTKzdUKc94kezmCeJ7IC_.tar.gz" -C /tmp/ra8-zig-verify-src
(
  cd /tmp/ra8-zig-verify-src/translate_c-0.0.0-Q_BUWoFOBwAhz77Zd15HCVuhTKzdUKc94kezmCeJ7IC_
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build --cache-dir /tmp/ra8-zig-verify-cache --help >/dev/null
)
tar -xzf "${zig_global_cache}/p/zlinter-0.0.1-OjQ08ftpFgDQ3g8eA9mvbFIp_JMCkR91eyYGKXEGCiJc.tar.gz" -C /tmp/ra8-zig-verify-src
(
  cd /tmp/ra8-zig-verify-src/zlinter-0.0.1-OjQ08ftpFgDQ3g8eA9mvbFIp_JMCkR91eyYGKXEGCiJc
  ZIG_GLOBAL_CACHE_DIR="$zig_global_cache" /usr/local/bin/zig build --cache-dir /tmp/ra8-zig-verify-cache --help >/dev/null
)

rm -rf /tmp/ra8-zig-verify-src /tmp/ra8-zig-verify-cache /tmp/ra8-zig-warmup "$zig_global_cache/tmp"
sudo bash ~/ra8-bake/scripts/ci/zig_seed_cache.sh bake --seed-dir /opt/ra8/zig-seed-cache --zig /usr/local/bin/zig
sudo chmod -R a+rwX "$zig_global_cache"

if ! grep -q '^ZIG_GLOBAL_CACHE_DIR=' /etc/environment 2>/dev/null; then
  printf 'ZIG_GLOBAL_CACHE_DIR=%s\n' "$zig_global_cache" | sudo tee -a /etc/environment >/dev/null
fi
if ! grep -q '^RA8_LAB_CACHE_URL=' /etc/environment 2>/dev/null; then
  printf 'RA8_LAB_CACHE_URL=http://%s:8080\n' "$gateway" | sudo tee -a /etc/environment >/dev/null
fi
cat <<EOF | sudo tee /etc/profile.d/ra8-lab-cache.sh >/dev/null
export ZIG_GLOBAL_CACHE_DIR=${zig_global_cache}
export RA8_LAB_CACHE_URL=http://${gateway}:8080
EOF
sudo chmod 0644 /etc/profile.d/ra8-lab-cache.sh
sudo mkdir -p /etc/systemd/system/ra8-ci-jit-runner.service.d
cat <<EOF | sudo tee /etc/systemd/system/ra8-ci-jit-runner.service.d/10-lab-cache.conf >/dev/null
[Service]
Environment=ZIG_GLOBAL_CACHE_DIR=${zig_global_cache}
Environment=RA8_LAB_CACHE_URL=http://${gateway}:8080
EOF
sudo chmod 0644 /etc/systemd/system/ra8-ci-jit-runner.service.d/10-lab-cache.conf

# Pinned uv binary (single source of truth: scripts/dev/uv_release.json)
uv_bin="$(sudo /usr/bin/python3 -B -I -S ~/ra8-bake/scripts/dev/bootstrap_uv.py \
  --manifest ~/ra8-bake/scripts/dev/uv_release.json \
  --cache-root /opt/ra8-uv-cache --ensure)"
sudo ln -sfn "$uv_bin" /usr/local/bin/uv
/usr/local/bin/uv --version

# Pinned Rust toolchain + thumbv8m target via SHA-256-verified official archives (no curl | sh)
rust_version="$(manifest_pin toolchains.rust.version)"
rust_sha="$(manifest_pin toolchains.rust.sha256.linux_x86_64)"
rust_std_target="$(manifest_pin toolchains.rust.target)"
rust_std_sha="$(manifest_pin toolchains.rust.sha256.thumbv8m_main_none_eabihf)"
[[ -n "$rust_version" && "$rust_sha" =~ ^[0-9a-f]{64}$ && "$rust_std_sha" =~ ^[0-9a-f]{64}$ ]]
curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 600 \
  -fsSL --retry 5 --retry-delay 2 -o "${BAKE_STAGE}/rust.tar.xz" \
  "https://static.rust-lang.org/dist/rust-${rust_version}-x86_64-unknown-linux-gnu.tar.xz"
printf '%s  %s\n' "$rust_sha" "${BAKE_STAGE}/rust.tar.xz" | sha256sum -c -
rm -rf "${BAKE_STAGE}/rust-extract"
mkdir -p "${BAKE_STAGE}/rust-extract"
tar -xf "${BAKE_STAGE}/rust.tar.xz" --strip-components=1 -C "${BAKE_STAGE}/rust-extract"
sudo "${BAKE_STAGE}/rust-extract/install.sh" --prefix=/usr/local --disable-ldconfig \
  --components="rustc,cargo,rust-std-x86_64-unknown-linux-gnu,rust-docs,rustfmt-preview,clippy-preview"
rm -rf "${BAKE_STAGE}/rust-extract" "${BAKE_STAGE}/rust.tar.xz"

curl --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 \
  -fsSL --retry 5 --retry-delay 2 -o "${BAKE_STAGE}/rust-std-target.tar.xz" \
  "https://static.rust-lang.org/dist/rust-std-${rust_version}-${rust_std_target}.tar.xz"
printf '%s  %s\n' "$rust_std_sha" "${BAKE_STAGE}/rust-std-target.tar.xz" | sha256sum -c -
rm -rf "${BAKE_STAGE}/rust-std-extract"
mkdir -p "${BAKE_STAGE}/rust-std-extract"
tar -xf "${BAKE_STAGE}/rust-std-target.tar.xz" --strip-components=1 -C "${BAKE_STAGE}/rust-std-extract"
sudo "${BAKE_STAGE}/rust-std-extract/install.sh" --prefix=/usr/local --disable-ldconfig
rm -rf "${BAKE_STAGE}/rust-std-extract" "${BAKE_STAGE}/rust-std-target.tar.xz"

/usr/local/bin/cargo --version | grep -q "^cargo ${rust_version} "
/usr/local/bin/rustc --version | grep -q "^rustc ${rust_version} "
/usr/local/bin/rustdoc --version >/dev/null
test -d "/usr/local/lib/rustlib/${rust_std_target}"

# Stamp template manifest for canary gate verification
python3 -B -I -c '
import hashlib, json, sys
data = json.loads(open(sys.argv[1], encoding="utf-8").read())
canon = json.dumps(data["toolchains"], sort_keys=True, separators=(",", ":")).encode()
digest = hashlib.sha256(canon).hexdigest()[:12]
print(json.dumps({"schema": 1, "manifest_digest": digest, "tier": "proxmox", "os": "linux"}, indent=2))
' ~/ra8-bake/infra/images/manifest.json | sudo tee /etc/ra8-ci-template-manifest.json >/dev/null
sudo chmod 0644 /etc/ra8-ci-template-manifest.json
/usr/bin/ld.lld --version | head -n 1
qemu-system-riscv32 --version | head -n 1

df -h /

# Cleanup
rm -rf ~/ra8-bake /tmp/source.tar
sudo apt-get clean
sudo cloud-init clean --logs 2>/dev/null || true
sudo truncate -s 0 /etc/machine-id
sudo sync
GUEST_BAKE

  success "Pinned CI toolchains baked successfully inside baker VM."

  info "Gracefully powering off baker VM before sealing..."
  ssh "${SSH_OPTS[@]}" -p "$proxy_port" "$GUEST_USER@127.0.0.1" \
    'sudo nohup sh -c "sleep 1; sync; systemctl poweroff" >/dev/null 2>&1 &' >/dev/null 2>&1 || true

  info "Sealing baker VM as template $TARGET_TEMPLATE_ID (live template $ORIGINAL_TEMPLATE_ID preserved until replacement succeeds)..."
  remote_root "$TARGET_TEMPLATE_ID" "$ORIGINAL_TEMPLATE_ID" "$BAKER_VM_ID" "$STAGING_BACKUP_VM_ID" "$POOL_ID" "$STORAGE_ID" "${MANIFEST_DIGEST:-unpinned}" <<'REMOTE'
set -euo pipefail
target="$1"; orig="$2"; baker="$3"; staging="$4"; pool="$5"; storage="$6"; digest="$7"

for _ in {1..60}; do
  [[ "$(qm status "$baker" 2>/dev/null | awk '{print $2}')" == "stopped" ]] && break
  sleep 1
done
if [[ "$(qm status "$baker" 2>/dev/null | awk '{print $2}')" != "stopped" ]]; then
  qm shutdown "$baker" --timeout 60 >/dev/null 2>&1 || true
  for _ in {1..30}; do
    [[ "$(qm status "$baker" 2>/dev/null | awk '{print $2}')" == "stopped" ]] && break
    sleep 1
  done
fi
if [[ "$(qm status "$baker" 2>/dev/null | awk '{print $2}')" != "stopped" ]]; then
  printf 'error: baker VM %s did not power off cleanly; refusing to seal dirty disk\n' "$baker" >&2
  exit 1
fi

# Clean cloudinit, NIC, CPU, and temporary disk state from baker VM
qm set "$baker" --protection 0
qm set "$baker" --delete ide2,net0,ipconfig0,ciuser,sshkeys,nameserver,cpu
while IFS= read -r unused; do
  [[ -n "$unused" ]] && qm set "$baker" --delete "$unused"
done < <(qm config "$baker" | awk -F: '/^unused[0-9]+:/ {print $1}')

# Always clone baker into a clean staging VMID first so replacement clone is proven
# before any existing template is touched or replaced.
qm set "$staging" --protection 0 >/dev/null 2>&1 || true
qm destroy "$staging" --purge 1 >/dev/null 2>&1 || true
qm clone "$baker" "$staging" --name "ra8-lab-debian-staging" --pool "$pool" --storage "$storage" --full 1
qm template "$staging"

if [[ "$target" != "$orig" ]]; then
  # Candidate staging mode: NEVER touch, unprotect, or destroy live template $orig.
  qm set "$target" --protection 0 >/dev/null 2>&1 || true
  qm destroy "$target" --purge 1 >/dev/null 2>&1 || true
  qm clone "$staging" "$target" --name "ra8-lab-debian-candidate-${target}" --pool "$pool" --storage "$storage" --full 1
  qm set "$target" --description "Pre-baked Debian 12 amd64 candidate template; RA8_LAB_TEMPLATE=linux-ci-v1; channel=candidate; manifest_digest=${digest}"
  qm template "$target"
  qm set "$target" --protection 1
else
  # Direct template rebuild: staging template $staging is already built and verified,
  # so even if replacing $orig is interrupted, $staging retains a complete full template.
  qm set "$orig" --protection 0 >/dev/null 2>&1 || true
  qm destroy "$orig" --purge 1 >/dev/null 2>&1 || true
  qm clone "$staging" "$orig" --name "ra8-lab-debian-template" --pool "$pool" --storage "$storage" --full 1
  qm set "$orig" --description "Pre-baked Debian 12 amd64 template with pinned CI toolchains; RA8_LAB_TEMPLATE=linux-ci-v1; manifest_digest=${digest}"
  qm template "$orig"
  qm set "$orig" --protection 1
fi

# Destroy temporary staging & baker VMs only after target template is protected.
qm destroy "$staging" --purge 1
qm destroy "$baker" --purge 1
REMOTE

  if [[ -n "$proxy_pid" ]] && kill -0 "$proxy_pid" 2>/dev/null; then
    kill "$proxy_pid" 2>/dev/null || true
    wait "$proxy_pid" 2>/dev/null || true
    proxy_pid=""
  fi
  if ((network_up)) && [[ -n "$bake_run_id" ]]; then
    RA8_LAB_NODE=pve1 RA8_LAB_NETWORK_APPROVED=1 RA8_LAB_EGRESS_APPROVED=1 \
      RA8_TOFU_GUEST_PROFILE=linux RA8_TOFU_GUEST_VM_ID=9020 \
      /bin/bash -p "$REPO_ROOT/infra/terraform/lab-guest.sh" network down "$bake_run_id"
    network_up=0
  fi
  rm -f "$KEY_FILE" "$KEY_FILE.pub"
  rm -f "$proxy_log"
  trap - EXIT
  success "Template $TARGET_TEMPLATE_ID pre-baked and sealed successfully!"
else
  [[ "$-" == *p* ]]
fi
