#!/bin/bash -p
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Brighton Sikarskie
# SHEBANG-SECURITY: -p blocks BASH_ENV and exported-function startup injection.
#
# Setup dedicated caching infrastructure on Proxmox VE (pve).
# Provides:
#   1. apt-cacher-ng (Port 3142): Line-rate local caching proxy for Debian & Ubuntu .deb packages.
#   2. Nginx Artifact Cache (Port 8080): Local HTTP cache serving pinned toolchains & binaries:
#      - ARM GNU Toolchain 13.3.rel1 (x86_64 & aarch64)
#      - Doxygen 1.16.1 binary
#      - Just 1.40.0 Windows binary
#
# Idempotent: safe to run repeatedly.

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
SSH_ALIAS="${SSH_ALIAS:-pve}"

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
success() { printf '\033[1;32m[OK]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

remote_root() {
  ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n /bin/bash -s
}

info "Checking SSH connection to Proxmox host '$SSH_ALIAS'..."
if ! ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" /bin/true >/dev/null 2>&1; then
  die "Cannot connect to '$SSH_ALIAS' via SSH."
fi

info "Staging lab cache server and firewall units on '$SSH_ALIAS'..."
cache_pkg_dir="$REPO_ROOT/infra/proxmox/cache"
remote_stage="$(ssh -n -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n mktemp -d /tmp/ra8-cache-pkg.XXXXXXXX)"
tar -C "$cache_pkg_dir" -cf - \
  lab_artifact_server.py lab_cache_prune.py ra8ci_cache_firewall.py \
  ra8-lab-artifact-server.service ra8-lab-cache-prune.service \
  ra8-lab-cache-prune.timer ra8ci-cache-firewall.service |
  ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n tar -C "$remote_stage" -xf -

info "Configuring apt-cacher-ng and Nginx artifact cache on '$SSH_ALIAS'..."
ssh -o BatchMode=yes -o RequestTTY=no "$SSH_ALIAS" sudo -n /bin/bash -s -- "$remote_stage" <<'REMOTE'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
stage_dir="$1"
cleanup_stage() { rm -rf -- "$stage_dir"; }
trap cleanup_stage EXIT

# 1. Install apt-cacher-ng, nginx, WebDAV extension module, and python3
apt-get update -qq
apt-get install -qq -y --no-install-recommends \
  apt-cacher-ng nginx libnginx-mod-http-dav-ext curl ca-certificates python3 >/dev/null

# 2. Configure apt-cacher-ng
cat > /etc/apt-cacher-ng/acng.conf <<'EOF'
CacheDir: /var/cache/apt-cacher-ng
LogDir: /var/log/apt-cacher-ng
Port: 3142
BindAddress: 0.0.0.0
Remap-debrep: file:deb_mirror*.gz /debian ; file:backends_debian
Remap-uburep: file:ubuntu_mirrors /ubuntu ; file:backends_ubuntu
Remap-secdeb: security.debian.org ; security.debian.org
Remap-secubu: security.ubuntu.com ; security.ubuntu.com
ReportPage: acng-report.html
UnbufferLogs: 0
VerboseLog: 1
ExThreshold: 30
PassThroughPattern: .*
EOF

systemctl enable apt-cacher-ng >/dev/null 2>&1 || true
systemctl restart apt-cacher-ng

# 3. Configure Artifact, sccache, emu-cache, hil-artifacts, and Zig package cache
CACHE_DIR="/var/lib/ra8-lab/cache"
SCCACHE_DIR="/var/lib/ra8-lab/sccache"
EMU_DIR="/var/lib/ra8-lab/emu-cache"
HIL_DIR="/var/lib/ra8-lab/hil-artifacts"
ZIG_P_DIR="$CACHE_DIR/zig-p"
mkdir -p "$CACHE_DIR" "$SCCACHE_DIR" "$EMU_DIR" "$HIL_DIR" "$ZIG_P_DIR"
chown -R www-data:www-data "$CACHE_DIR" "$SCCACHE_DIR" "$EMU_DIR" "$HIL_DIR" 2>/dev/null || true
chmod 0755 "$CACHE_DIR" "$SCCACHE_DIR" "$EMU_DIR" "$HIL_DIR" "$ZIG_P_DIR"

mkdir -p /usr/local/libexec /usr/local/sbin
install -m 0755 "$stage_dir/lab_artifact_server.py" /usr/local/libexec/ra8-lab-artifact-server.py
install -m 0755 "$stage_dir/lab_cache_prune.py" /usr/local/libexec/ra8-lab-cache-prune.py
install -m 0755 "$stage_dir/ra8ci_cache_firewall.py" /usr/local/sbin/ra8ci_cache_firewall.py
install -m 0644 "$stage_dir/ra8-lab-artifact-server.service" /etc/systemd/system/ra8-lab-artifact-server.service
install -m 0644 "$stage_dir/ra8-lab-cache-prune.service" /etc/systemd/system/ra8-lab-cache-prune.service
install -m 0644 "$stage_dir/ra8-lab-cache-prune.timer" /etc/systemd/system/ra8-lab-cache-prune.timer
install -m 0644 "$stage_dir/ra8ci-cache-firewall.service" /etc/systemd/system/ra8ci-cache-firewall.service
systemctl daemon-reload
systemctl enable ra8-lab-artifact-server.service ra8-lab-cache-prune.timer >/dev/null 2>&1 || true
systemctl restart ra8-lab-artifact-server.service
systemctl start ra8-lab-cache-prune.timer
if [[ -f /etc/ra8ci/cache-network.env ]]; then
  systemctl enable --now ra8ci-cache-firewall.service >/dev/null 2>&1 || true
fi

cat > /etc/nginx/sites-available/ra8-lab-cache <<EOF
server {
    listen 8080 default_server;
    listen [::]:8080 default_server;
    server_name _;

    root $CACHE_DIR;
    autoindex on;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;

    location / {
        try_files \$uri \$uri/ =404;
    }

    location /sccache/ {
        root /var/lib/ra8-lab;
        dav_methods PUT DELETE MKCOL COPY MOVE;
        dav_ext_methods PROPFIND OPTIONS;
        create_full_put_path on;
        dav_access user:rw group:rw all:r;
        client_max_body_size 512m;
        autoindex on;
    }

    location /emu-cache/ {
        client_max_body_size 256m;
        proxy_http_version 1.1;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_pass http://127.0.0.1:8081;
    }

    location /hil-artifacts/ {
        client_max_body_size 256m;
        proxy_http_version 1.1;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_pass http://127.0.0.1:8081;
    }

    # Health check endpoint
    location /health {
        return 200 "ra8-lab-cache ok\n";
        add_header Content-Type text/plain;
    }
}
EOF

cat > /etc/nginx/sites-available/ra8-lab-hil-tls <<'EOF'
server {
    listen 8444 ssl;
    server_name _;

    ssl_certificate /etc/ra8ci/hil-artifacts/server.crt;
    ssl_certificate_key /etc/ra8ci/hil-artifacts/server.key;
    ssl_client_certificate /etc/ra8ci/hil-artifacts/client-ca.crt;
    ssl_verify_client on;
    ssl_protocols TLSv1.2 TLSv1.3;

    location /hil-artifacts/ {
        limit_except GET HEAD {
            deny all;
        }
        proxy_http_version 1.1;
        proxy_buffering off;
        proxy_set_header X-RA8-Read-Only "1";
        proxy_pass http://127.0.0.1:8081;
    }

    location = /health {
        limit_except GET HEAD {
            deny all;
        }
        return 200 "ra8-hil-artifacts ok\n";
        add_header Content-Type text/plain;
    }

    location / {
        return 404;
    }
}
EOF

ln -sf /etc/nginx/sites-available/ra8-lab-cache /etc/nginx/sites-enabled/ra8-lab-cache
if [[ -f /etc/ra8ci/hil-artifacts/server.crt && -f /etc/ra8ci/hil-artifacts/server.key && -f /etc/ra8ci/hil-artifacts/client-ca.crt ]]; then
  ln -sf /etc/nginx/sites-available/ra8-lab-hil-tls /etc/nginx/sites-enabled/ra8-lab-hil-tls
else
  rm -f /etc/nginx/sites-enabled/ra8-lab-hil-tls
fi
# Test and restart nginx
nginx -t >/dev/null 2>&1
systemctl enable nginx >/dev/null 2>&1 || true
systemctl restart nginx

# 4. Pre-seed pinned toolchains and artifacts
cd "$CACHE_DIR"

fetch_pinned() {
  local filename="$1"
  local url="$2"
  local sha="$3"
  if [[ -f "$filename" ]] && echo "$sha  $filename" | sha256sum -c --status 2>/dev/null; then
    echo "  [CACHED] $filename (checksum verified)"
    return 0
  fi
  echo "  [DOWNLOADING] $filename..."
  rm -f "$filename.tmp"
  if curl -fsSL --retry 5 --retry-delay 2 "$url" -o "$filename.tmp"; then
    if echo "$sha  $filename.tmp" | sha256sum -c --status 2>/dev/null; then
      mv -f "$filename.tmp" "$filename"
      chmod 0644 "$filename"
      echo "  [VERIFIED] $filename cached successfully."
    else
      echo "  [ERROR] Checksum mismatch for $filename" >&2
      rm -f "$filename.tmp"
      return 1
    fi
  else
    echo "  [WARN] Failed to download $url" >&2
    rm -f "$filename.tmp"
  fi
}

echo "Pre-seeding pinned build dependencies into $CACHE_DIR..."

# Arm GNU Toolchain 13.3.rel1 x86_64
fetch_pinned "arm-gnu-toolchain-13.3.rel1-x86_64-arm-none-eabi.tar.xz" \
  "https://developer.arm.com/-/media/Files/downloads/gnu/13.3.rel1/binrel/arm-gnu-toolchain-13.3.rel1-x86_64-arm-none-eabi.tar.xz" \
  "95c011cee430e64dd6087c75c800f04b9c49832cc1000127a92a97f9c8d83af4" || true

# Arm GNU Toolchain 13.3.rel1 aarch64
fetch_pinned "arm-gnu-toolchain-13.3.rel1-aarch64-arm-none-eabi.tar.xz" \
  "https://developer.arm.com/-/media/Files/downloads/gnu/13.3.rel1/binrel/arm-gnu-toolchain-13.3.rel1-aarch64-arm-none-eabi.tar.xz" \
  "c8824bffd057afce2259f7618254e840715f33523a3d4e4294f471208f976764" || true

# Doxygen 1.16.1
fetch_pinned "doxygen-1.16.1.linux.bin.tar.gz" \
  "https://github.com/doxygen/doxygen/releases/download/Release_1_16_1/doxygen-1.16.1.linux.bin.tar.gz" \
  "a56f885d37e3aae08a99f638d17bbb381224c03a878d9e2dda4f9fa4baf1d8bd" || true

# sccache 0.21.0 (Linux x86_64 musl)
fetch_pinned "sccache-v0.21.0-x86_64-unknown-linux-musl.tar.gz" \
  "https://github.com/mozilla/sccache/releases/download/v0.21.0/sccache-v0.21.0-x86_64-unknown-linux-musl.tar.gz" \
  "178e37c0b0d48f8f95f72b6ea9e1f2c1327be93822dc98de36d25c851dc65c80" || true

# Zig 0.17.0 (Linux & Windows x86_64)
fetch_pinned "zig-x86_64-linux-0.17.0.tar.xz" \
  "https://ziglang.org/download/0.17.0/zig-x86_64-linux-0.17.0.tar.xz" \
  "1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026" || true

fetch_pinned "zig-x86_64-windows-0.17.0.zip" \
  "https://ziglang.org/download/0.17.0/zig-x86_64-windows-0.17.0.zip" \
  "b5663f69581dcf391293fbf16c06cb80d81d806545ce618b4d0bab7f0eb8c428" || true

# PortableGit 2.55.0.3 (Windows x64)
fetch_pinned "PortableGit-2.55.0.3-64-bit.7z.exe" \
  "https://github.com/git-for-windows/git/releases/download/v2.55.0.windows.3/PortableGit-2.55.0.3-64-bit.7z.exe" \
  "ab00566336b5472120f9a52d34f2e79c5406535792acb0548001ffd0bd090e5d" || true

# esp-hosted-mcu pinned snapshot
fetch_pinned "zig-p/esp-hosted-mcu-949bb30612747a3bd9e402eda8d01fbfa1f8503e.tar.gz" \
  "https://github.com/espressif/esp-hosted-mcu/archive/949bb30612747a3bd9e402eda8d01fbfa1f8503e.tar.gz" \
  "a91f364a4011cc987437d494e735d2349e6d1b47725d931861e4b0327c998baa" || true

# Emulator build.zig.zon pinned snapshots (ra8_firmware + zlinter)
fetch_pinned "zig-p/ra8-firmware-4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz" \
  "https://github.com/bsikar/ra8-firmware/archive/4e97e4f1fdf7ebc9cac1c6f3397e9d31739d0363.tar.gz" \
  "a1e9e9dfe4a74e135c3df3885af8b8818f5e8c27597d852763e9be33c72d6abd" || true

fetch_pinned "zig-p/zlinter-625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz" \
  "https://github.com/KurtWagner/zlinter/archive/625c00333d1c28fb102bd7f83e38bc40ba0be137.tar.gz" \
  "86c931340ee53705fd2ab3a0341d79748337b21630f735507781b1cc375f276c" || true

# Just 1.40.0 for Windows
if [[ ! -f "just-1.40.0-x86_64-pc-windows-msvc.zip" ]]; then
  echo "  [DOWNLOADING] just-1.40.0-x86_64-pc-windows-msvc.zip..."
  curl -fsSL --retry 5 --retry-delay 2 \
    "https://github.com/casey/just/releases/download/1.40.0/just-1.40.0-x86_64-pc-windows-msvc.zip" \
    -o "just-1.40.0-x86_64-pc-windows-msvc.zip" || true
fi

REMOTE

# Verify services remotely
info "Verifying cache services on '$SSH_ALIAS'..."
if ssh "$SSH_ALIAS" curl -fsSL http://127.0.0.1:3142/acng-report.html >/dev/null 2>&1; then
  success "apt-cacher-ng is online on port 3142."
else
  warn "apt-cacher-ng health check did not respond as expected."
fi

if ssh "$SSH_ALIAS" curl -fsSL http://127.0.0.1:8080/health >/dev/null 2>&1; then
  success "Nginx artifact cache is online on port 8080."
else
  warn "Nginx artifact cache health check did not respond as expected."
fi

if ssh "$SSH_ALIAS" bash -s <<'DAVCHECK' >/dev/null 2>&1
set -euo pipefail
curl -fsS -X PROPFIND -H "Depth: 0" http://127.0.0.1:8080/sccache/ >/dev/null
printf '%s\n' ok | curl -fsS -X PUT --data-binary @- http://127.0.0.1:8080/sccache/.healthcheck >/dev/null
curl -fsS http://127.0.0.1:8080/sccache/.healthcheck >/dev/null
curl -fsS -X DELETE http://127.0.0.1:8080/sccache/.healthcheck >/dev/null
DAVCHECK
then
  success "Nginx sccache WebDAV endpoint is online and read/write verified."
else
  warn "Nginx sccache WebDAV check did not respond as expected."
fi

if ssh "$SSH_ALIAS" bash -s <<'ARTIFACTCHECK' >/dev/null 2>&1
set -euo pipefail
key="00000000-x86_64-0.17.0-health00"
payload="ok"
sha="$(printf '%s' "$payload" | sha256sum | awk '{print $1}')"
printf '%s' "$payload" | curl -fsS -X PUT -H "Content-Length: 2" --data-binary @- "http://127.0.0.1:8080/emu-cache/${key}.bin" >/dev/null
printf '%s  %s.bin\n' "$sha" "$key" | curl -fsS -X PUT --data-binary @- "http://127.0.0.1:8080/emu-cache/${key}.sha256" >/dev/null
curl -fsS "http://127.0.0.1:8080/emu-cache/${key}.bin" >/dev/null
curl -fsS -X DELETE "http://127.0.0.1:8080/emu-cache/${key}.bin" >/dev/null
printf '%s' "$payload" | curl -fsS -X PUT -H "Content-Length: 2" --data-binary @- "http://127.0.0.1:8080/hil-artifacts/healthcheck/abcdef1/ek-ra8d2/health.elf" >/dev/null
curl -fsS "http://127.0.0.1:8080/hil-artifacts/healthcheck/abcdef1/ek-ra8d2/health.elf" >/dev/null
curl -fsS -X DELETE "http://127.0.0.1:8080/hil-artifacts/healthcheck/abcdef1/ek-ra8d2/health.elf" >/dev/null
ARTIFACTCHECK
then
  success "Nginx /emu-cache/ and /hil-artifacts/ endpoints are online and verified."
else
  warn "Nginx /emu-cache/ or /hil-artifacts/ check did not respond as expected."
fi

success "Proxmox lab cache setup complete."
else
  [[ "$-" == *p* ]]
fi
