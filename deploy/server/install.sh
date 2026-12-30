#!/usr/bin/env bash
# Universal, self-healing installer for the AutoPwn team server on Linux (T2.5 / T14.6 / U4).
#
# Usage:
#   deploy/server/install.sh --server --profile university --seed-lab       # classroom cyber range + demo lab
#   deploy/server/install.sh --server --profile team --domain sec.corp.lan  # small security team stack
#   deploy/server/install.sh --server --build                               # core stack built locally (4 GB host ready)
#   deploy/server/install.sh --server --build --with-lab                    # + isolated 172.30.66.0/24 range
#   deploy/server/install.sh --server --build --with-proxy                  # + Tier B/C proxy & isolated browser
#   deploy/server/install.sh --server --build --with-proxy-egress           # + scoped proxy-only internet egress (ADR G98)
#   deploy/server/install.sh --server --from ./autopwn.bundle --offline-images ./images.tar.gz --with-lab --with-proxy
#   deploy/server/install.sh --server --domain autopwn.univ.edu --tls-cert /path/cert.pem --tls-key /path/key.pem --open-firewall
#   deploy/server/install.sh --server --repair                              # non-destructive self-healing check
#
# Extra flags:
#   --profile university|team|core   Preset feature selection (university = lab+proxy, team = proxy, core = minimal)
#   --seed-lab                       Idempotently seed the built-in 172.30.66.0/24 Cyber Range lab & demo slice
#   --elastic-10gb                   Enable 10 GB elastic memory overlay (auto-enabled on hosts >= 9.5 GB RAM)
#   --autostart                      Install & enable systemd autopwn.service on boot
#   --image-tag <tag>                Pre-built GHCR image tag to pull (default: latest)
#   --no-prebuilt                    Skip pre-built GHCR images and build locally from source
#
# Supports Debian/Ubuntu (apt), RHEL/Rocky/Alma/Fedora (dnf/yum), and openSUSE/SLES (zypper).
# Auto-detects RAM/disk/arch, probes uplink PMTU (safely JSON-merging /etc/docker/daemon.json with
# backup and NEVER editing netplan), checks port/subnet collisions, handles corporate proxies,
# pulls multi-arch GHCR images (with seamless local-build fallback), and verifies HTTPS :8443,
# MCP :8444, and Redis heartbeats.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
INSTALL_LOG="${AUTOPWN_INSTALL_LOG:-$HOME/.autopwn-install.log}"
GHCR_REPO="${AUTOPWN_GHCR_REPO:-ghcr.io/ashrafmostafanmap/autopwn-ai}"
CURRENT_PHASE="init"

SERVER=0 BUILD=0 USE_PREBUILT=1 WITH_LAB=0 WITH_PROXY=0 WITH_PROXY_EGRESS=0
SEED_LAB=0 ELASTIC_10GB=0 AUTOSTART=0 REPAIR=0 OPEN_FIREWALL=0 NON_INTERACTIVE=0
HAS_EXPLICIT_MODE=0 IMAGE_TAG_SET=0
PROFILE="" IMAGE_TAG="latest"
ADMIN="admin" FROM_BUNDLE="" DOMAIN="" TLS_CERT="" TLS_KEY="" OFFLINE_IMAGES=""
ORIG_ARGS=("$@")

usage() {
  sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

log()  { CURRENT_PHASE="$*"; printf '\n\033[1;36m>>> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[warn] %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31m[error] %s\033[0m\n' "$*" >&2; exit 1; }

# ---- pure helpers (sourceable for unit tests via AUTOPWN_INSTALL_LIB_ONLY=1) ----

detect_pkg_mgr() {
  for mgr in apt-get dnf yum zypper; do
    if command -v "$mgr" >/dev/null 2>&1; then
      printf '%s\n' "$mgr"
      return 0
    fi
  done
  return 1
}

apply_profile_defaults() {
  local prof="${1:-}"
  case "$prof" in
    "")
      return 0
      ;;
    university|uni|classroom)
      PROFILE="university"
      WITH_PROXY=1
      WITH_LAB=1
      return 0
      ;;
    team|company)
      PROFILE="team"
      WITH_PROXY=1
      return 0
      ;;
    core|minimal)
      PROFILE="core"
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

merge_daemon_json() {
  # Safely JSON-merge MTU + log-rotation settings into a Docker daemon.json file without clobbering
  # existing keys (registry-mirrors, data-root, proxies). Prints "changed" or "unchanged".
  local target="${1:-/etc/docker/daemon.json}"
  local mtu="${2:-1440}"
  python3 - "$target" "$mtu" <<'PY'
import json, os, shutil, sys
from pathlib import Path

path = Path(sys.argv[1])
mtu = int(sys.argv[2])
orig = {}
if path.is_file():
    text = path.read_text(encoding="utf-8").strip()
    if text:
        orig = json.loads(text)
        if not isinstance(orig, dict):
            raise SystemExit(f"{path} is not a JSON object")

updated = json.loads(json.dumps(orig))
if mtu < 1500:
    updated["mtu"] = mtu
    net_opts = dict(updated.get("default-network-opts") or {})
    bridge = dict(net_opts.get("bridge") or {})
    bridge["com.docker.network.driver.mtu"] = str(mtu)
    net_opts["bridge"] = bridge
    updated["default-network-opts"] = net_opts
updated.setdefault("log-driver", "json-file")
log_opts = dict(updated.get("log-opts") or {})
log_opts.setdefault("max-size", "10m")
log_opts.setdefault("max-file", "3")
updated["log-opts"] = log_opts

if updated == orig:
    print("unchanged")
    raise SystemExit(0)

path.parent.mkdir(parents=True, exist_ok=True)
if path.is_file():
    shutil.copy2(path, str(path) + ".bak")
tmp = Path(str(path) + ".autopwn.tmp")
tmp.write_text(json.dumps(updated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
os.replace(tmp, path)
print("changed")
PY
}

discover_base_images() {
  local dir="${1:-$HERE}"
  local with_proxy="${2:-$WITH_PROXY}"
  local with_lab="${3:-$WITH_LAB}"
  local dockerfiles=("$dir/Dockerfile")
  [ "$with_proxy" = 1 ] && [ -f "$dir/Dockerfile.browser" ] && dockerfiles+=("$dir/Dockerfile.browser")
  [ "$with_lab" = 1 ] && [ -f "$dir/../lab/base/Dockerfile" ] && dockerfiles+=("$dir/../lab/base/Dockerfile")

  {
    for df in "${dockerfiles[@]}"; do
      [ -f "$df" ] || continue
      awk '
        BEGIN { IGNORECASE = 1 }
        /^[[:space:]]*FROM[[:space:]]+/ {
          n = split($0, a, /[[:space:]]+/)
          img = ""
          for (i = 2; i <= n; i++) {
            if (a[i] ~ /^--/) continue
            img = a[i]
            break
          }
          for (i = 2; i <= n - 1; i++) {
            if (tolower(a[i]) == "as") stages[tolower(a[i + 1])] = 1
          }
          if (img != "" && tolower(img) != "scratch" && img !~ /\$\{/) {
            imgs[++cnt] = img
          }
        }
        END {
          for (i = 1; i <= cnt; i++) {
            if (!(tolower(imgs[i]) in stages)) print imgs[i]
          }
        }
      ' "$df"
    done

    if [ -f "$dir/compose.yaml" ]; then
      awk '
        /^[[:space:]]*image:[[:space:]]*/ {
          img = $2
          gsub(/["\047]/, "", img)
          if (img != "" && img !~ /\$\{/ && img !~ /^autopwn-/) print img
        }
      ' "$dir/compose.yaml"
    fi
  } | sort -u
}

build_mcp_hosts() {
  local existing="$1" port="$2" ip="$3" domain="$4"
  local parts=()
  local seen=","
  add_host() {
    local item="$1"
    [ -n "$item" ] || return 0
    case "$seen" in
      *",$item,"*) return 0 ;;
      *) seen="${seen}${item},"; parts+=("$item") ;;
    esac
  }
  IFS=',' read -r -a old_arr <<< "$existing"
  for h in "${old_arr[@]}"; do add_host "${h// /}"; done
  add_host "127.0.0.1:${port}"
  add_host "localhost:${port}"
  [ -n "$ip" ] && [ "$ip" != "127.0.0.1" ] && add_host "${ip}:${port}"
  [ -n "$domain" ] && add_host "${domain}:${port}"
  local IFS=,
  printf '%s\n' "${parts[*]}"
}

if [ "${AUTOPWN_INSTALL_LIB_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

# ---- parse CLI flags ----
while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER=1 ;;
    --build) BUILD=1; USE_PREBUILT=0; HAS_EXPLICIT_MODE=1 ;;
    --no-prebuilt) BUILD=1; USE_PREBUILT=0; HAS_EXPLICIT_MODE=1 ;;
    --with-lab) WITH_LAB=1; HAS_EXPLICIT_MODE=1 ;;
    --with-proxy|--with-web) WITH_PROXY=1; HAS_EXPLICIT_MODE=1 ;;
    --with-proxy-egress) WITH_PROXY=1; WITH_PROXY_EGRESS=1; HAS_EXPLICIT_MODE=1 ;;
    --seed-lab) SEED_LAB=1; WITH_LAB=1; HAS_EXPLICIT_MODE=1 ;;
    --elastic-10gb) ELASTIC_10GB=1; HAS_EXPLICIT_MODE=1 ;;
    --autostart) AUTOSTART=1 ;;
    --repair) REPAIR=1; SERVER=1; HAS_EXPLICIT_MODE=1 ;;
    --open-firewall) OPEN_FIREWALL=1 ;;
    --non-interactive) NON_INTERACTIVE=1; HAS_EXPLICIT_MODE=1 ;;
    --profile=*) PROFILE="${1#*=}"; HAS_EXPLICIT_MODE=1 ;;
    --profile) shift; [ $# -gt 0 ] || die "--profile requires university, team, or core"; PROFILE="$1"; HAS_EXPLICIT_MODE=1 ;;
    --image-tag=*) IMAGE_TAG="${1#*=}"; IMAGE_TAG_SET=1 ;;
    --image-tag) shift; [ $# -gt 0 ] || die "--image-tag requires a tag"; IMAGE_TAG="$1"; IMAGE_TAG_SET=1 ;;
    --admin=*) ADMIN="${1#*=}" ;;
    --admin) shift; [ $# -gt 0 ] || die "--admin requires a value"; ADMIN="$1" ;;
    --from=*) FROM_BUNDLE="${1#*=}" ;;
    --from) shift; [ $# -gt 0 ] || die "--from requires a bundle path"; FROM_BUNDLE="$1" ;;
    --domain=*) DOMAIN="${1#*=}" ;;
    --domain) shift; [ $# -gt 0 ] || die "--domain requires a hostname"; DOMAIN="$1" ;;
    --tls-cert=*) TLS_CERT="${1#*=}" ;;
    --tls-cert) shift; [ $# -gt 0 ] || die "--tls-cert requires a file path"; TLS_CERT="$1" ;;
    --tls-key=*) TLS_KEY="${1#*=}" ;;
    --tls-key) shift; [ $# -gt 0 ] || die "--tls-key requires a file path"; TLS_KEY="$1" ;;
    --offline-images=*) OFFLINE_IMAGES="${1#*=}"; USE_PREBUILT=0; HAS_EXPLICIT_MODE=1 ;;
    --offline-images) shift; [ $# -gt 0 ] || die "--offline-images requires a tar/tar.gz path"; OFFLINE_IMAGES="$1"; USE_PREBUILT=0; HAS_EXPLICIT_MODE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done
[ "$SERVER" = 1 ] || { echo "use --server (or --repair)" >&2; exit 2; }
if [ -n "$TLS_CERT" ] || [ -n "$TLS_KEY" ]; then
  [ -f "$TLS_CERT" ] && [ -f "$TLS_KEY" ] || die "both --tls-cert and --tls-key must point to readable files"
fi

# ---- optional interactive setup wizard (for one-command `curl | bash` on TTY) ----
run_interactive_wizard() {
  local choice ans
  printf '\n\033[1;36m=== AutoPwn-AI Quick Setup Wizard ===\033[0m\n' >/dev/tty
  printf 'Select a deployment profile:\n' >/dev/tty
  printf '  1) University / Classroom Lab  (isolated 172.30.66.0/24 cyber range + proxy + browser + demo lab) [default]\n' >/dev/tty
  printf '  2) Small Security Team         (core + scope-enforcing proxy + isolated browser)\n' >/dev/tty
  printf '  3) Core API + Worker only      (lightweight, lowest RAM footprint)\n' >/dev/tty
  printf 'Choice [1-3, default 1]: ' >/dev/tty
  IFS= read -r choice </dev/tty || choice="1"
  case "${choice:-1}" in
    2) PROFILE="team" ;;
    3) PROFILE="core" ;;
    *) PROFILE="university" ;;
  esac
  apply_profile_defaults "$PROFILE" || true

  if [ "$PROFILE" = "university" ]; then
    printf 'Seed the built-in 172.30.66.0/24 Cyber Range lab & demo scope? [Y/n]: ' >/dev/tty
    IFS= read -r ans </dev/tty || ans="Y"
    case "${ans:-Y}" in
      [Nn]*) SEED_LAB=0 ;;
      *)     SEED_LAB=1 ;;
    esac
  elif [ "$PROFILE" = "team" ]; then
    printf 'Enable scoped proxy-only internet egress for authorized external web targets (ADR G98)? [y/N]: ' >/dev/tty
    IFS= read -r ans </dev/tty || ans="N"
    case "${ans:-N}" in
      [Yy]*) WITH_PROXY_EGRESS=1 ;;
      *)     WITH_PROXY_EGRESS=0 ;;
    esac
  fi

  if [ -z "$DOMAIN" ]; then
    printf 'Optional FQDN / hostname (leave blank to auto-detect LAN IP): ' >/dev/tty
    IFS= read -r ans </dev/tty || ans=""
    [ -n "$ans" ] && DOMAIN="$ans"
  fi

  printf 'Open host firewall (:8443/:8444) and enable systemd autostart on boot? [Y/n]: ' >/dev/tty
  IFS= read -r ans </dev/tty || ans="Y"
  case "${ans:-Y}" in
    [Nn]*) ;;
    *)     OPEN_FIREWALL=1; AUTOSTART=1 ;;
  esac

  printf 'Use pre-built multi-arch GHCR images (fastest, auto-falls back to local build)? [Y/n]: ' >/dev/tty
  IFS= read -r ans </dev/tty || ans="Y"
  case "${ans:-Y}" in
    [Nn]*) BUILD=1; USE_PREBUILT=0 ;;
    *)     USE_PREBUILT=1 ;;
  esac
}

if [ "$NON_INTERACTIVE" = 0 ] && [ "$HAS_EXPLICIT_MODE" = 0 ] && [ -t 1 ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
  run_interactive_wizard
fi

if [ -n "$PROFILE" ]; then
  apply_profile_defaults "$PROFILE" || die "unknown --profile '$PROFILE' (expected university, team, or core)"
fi

# Tee full output to ~/.autopwn-install.log when interactive/writable.
if touch "$INSTALL_LOG" 2>/dev/null; then
  chmod 600 "$INSTALL_LOG" 2>/dev/null || true
  exec > >(tee -a "$INSTALL_LOG") 2>&1
fi

on_err() {
  local rc="$?" line="$1"
  printf '\n\033[1;31m[FAILED] Installer stopped during phase: %s (line %s, exit %s)\033[0m\n' "$CURRENT_PHASE" "$line" "$rc" >&2
  printf '  Log saved to: %s\n' "$INSTALL_LOG" >&2
  printf '  Resume safely: %s --server --repair\n' "${BASH_SOURCE[0]}" >&2
  exit "$rc"
}
trap 'on_err $LINENO' ERR

install_base_packages() {
  local mgr
  mgr="$(detect_pkg_mgr)" || die "unsupported Linux distribution (expected apt-get, dnf, yum, or zypper)"
  log "installing prerequisites via $mgr (needs sudo)"
  case "$mgr" in
    apt-get)
      sudo DEBIAN_FRONTEND=noninteractive apt-get update
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 git openssl curl python3
      ;;
    dnf|yum)
      sudo "$mgr" install -y git openssl curl python3
      if ! command -v docker >/dev/null 2>&1; then
        sudo "$mgr" install -y docker docker-compose-plugin || sudo "$mgr" install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
      fi
      ;;
    zypper)
      sudo zypper --non-interactive install docker docker-compose git openssl curl python3
      ;;
  esac
  sudo systemctl enable --now docker
  sudo usermod -aG docker "$USER" 2>/dev/null || true
}

# ---- optional git bundle unpack/update (T14.7) ----
if [ -n "$FROM_BUNDLE" ]; then
  [ -f "$FROM_BUNDLE" ] || die "bundle not found: $FROM_BUNDLE"
  command -v git >/dev/null 2>&1 || install_base_packages
  TARGET_DIR="${AUTOPWN_INSTALL_DIR:-$REPO_ROOT}"
  if [ -d "$TARGET_DIR/.git" ]; then
    log "updating checkout at $TARGET_DIR from bundle $FROM_BUNDLE"
    git -C "$TARGET_DIR" fetch "$FROM_BUNDLE" HEAD
    git -C "$TARGET_DIR" checkout --force FETCH_HEAD
  else
    log "cloning bundle $FROM_BUNDLE into $TARGET_DIR"
    git clone "$FROM_BUNDLE" "$TARGET_DIR"
  fi
  FORWARD=()
  skip_next=0
  for a in "${ORIG_ARGS[@]}"; do
    if [ "$skip_next" = 1 ]; then skip_next=0; continue; fi
    case "$a" in
      --from=*) continue ;;
      --from) skip_next=1; continue ;;
      *) FORWARD+=("$a") ;;
    esac
  done
  exec "$TARGET_DIR/deploy/server/install.sh" "${FORWARD[@]}"
fi

cd "$HERE"

# ---- host prerequisites & preflight checks ----
if [ -n "$OFFLINE_IMAGES" ]; then
  for bin in docker openssl curl python3; do
    command -v "$bin" >/dev/null 2>&1 || die "offline install requires host prerequisite '$bin' to be pre-installed"
  done
  docker compose version >/dev/null 2>&1 || die "offline install requires the Docker Compose plugin to be pre-installed"
else
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    install_base_packages
  fi
  for bin in openssl curl python3; do
    command -v "$bin" >/dev/null 2>&1 || die "required tool missing: $bin"
  done
fi

if docker info >/dev/null 2>&1; then DOCKER="docker"; else DOCKER="sudo docker"; fi

log "running host preflight checks (arch, RAM, disk, proxy)"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64|aarch64|arm64) echo "  [OK] architecture: $ARCH" ;;
  *) warn "untested architecture '$ARCH' (tested on x86_64/arm64)" ;;
esac

HOST_MEM_MB=8192
if [ -r /proc/meminfo ]; then
  HOST_MEM_MB="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
  if [ "${HOST_MEM_MB:-8192}" -lt 3500 ]; then
    warn "host RAM is ${HOST_MEM_MB} MB (< 4 GB); consider adding 2 GB swap to avoid OOM during builds"
  else
    echo "  [OK] host RAM: ${HOST_MEM_MB} MB"
  fi
fi

AVAIL_GB="$(df -BG --output=avail "$HERE" 2>/dev/null | tail -n 1 | tr -dc '0-9' || echo 20)"
if [ "$BUILD" = 1 ] && [ "${AVAIL_GB:-20}" -lt 8 ]; then
  warn "only ${AVAIL_GB} GB disk free at $HERE (>= 8 GB recommended for --build)"
else
  echo "  [OK] disk free: ${AVAIL_GB} GB"
fi

if [ -n "${HTTPS_PROXY:-}${HTTP_PROXY:-}" ]; then
  echo "  [OK] corporate proxy detected; forwarding into Docker builds"
fi

# ---- safe Path-MTU auto-tuning (NEVER edits netplan!) ----
probe_effective_mtu() {
  local iface_mtu=1500
  if command -v ip >/dev/null 2>&1; then
    local dev
    dev="$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [ -n "$dev" ] && [ -r "/sys/class/net/${dev}/mtu" ]; then
      iface_mtu="$(cat "/sys/class/net/${dev}/mtu" 2>/dev/null || echo 1500)"
    fi
  fi
  if [ "$iface_mtu" -lt 1500 ]; then
    printf '%s\n' "$iface_mtu"
    return 0
  fi
  if [ -z "$OFFLINE_IMAGES" ] && command -v ping >/dev/null 2>&1; then
    if ! ping -c 1 -W 2 -M do -s 1472 1.1.1.1 >/dev/null 2>&1; then
      for payload in 1452 1432 1412 1372; do
        if ping -c 1 -W 2 -M do -s "$payload" 1.1.1.1 >/dev/null 2>&1; then
          printf '%s\n' $((payload + 28))
          return 0
        fi
      done
    fi
  fi
  printf '%s\n' "$iface_mtu"
}

if [ "${AUTOPWN_SKIP_MTU:-0}" != "1" ]; then
  log "checking Path-MTU and Docker daemon defaults"
  EFF_MTU="$(probe_effective_mtu)"
  if [ "${EFF_MTU:-1500}" -lt 1500 ]; then
    echo "  detected effective MTU=${EFF_MTU}; applying sysctl TCP MTU probing + safe daemon.json merge"
    sudo tee /etc/sysctl.d/99-autopwn.conf >/dev/null <<'EOF'
net.ipv4.tcp_mtu_probing=1
vm.overcommit_memory=1
EOF
    sudo sysctl --system >/dev/null 2>&1 || true
    CHANGED="$(sudo bash -c "$(declare -f merge_daemon_json); merge_daemon_json /etc/docker/daemon.json ${EFF_MTU}")"
    if [ "$CHANGED" = "changed" ]; then
      echo "  updated /etc/docker/daemon.json (backup at /etc/docker/daemon.json.bak); restarting docker"
      sudo systemctl restart docker
    fi
  else
    echo "  [OK] uplink MTU=${EFF_MTU}"
  fi
fi

# Preserve previous lab/proxy/elastic choices on --repair.
if [ "$REPAIR" = 1 ]; then
  [ -f .lab-on ] && WITH_LAB=1
  [ -f .elastic-10gb-on ] && ELASTIC_10GB=1
  [ -f .env ] && grep -q '^AUTOPWN_PROXY_URL=http' .env && WITH_PROXY=1
  if [ -f .proxy-egress-on ] || { [ -f .env ] && grep -q '^AUTOPWN_PROXY_EGRESS=1$' .env; }; then
    WITH_PROXY=1
    WITH_PROXY_EGRESS=1
  fi
elif [ "${HOST_MEM_MB:-8192}" -ge 9500 ]; then
  ELASTIC_10GB=1
fi

compose() {
  local args=(-f compose.yaml)
  [ "$WITH_LAB" = 1 ] && args+=(-f compose.lab.yaml)
  [ "$WITH_PROXY_EGRESS" = 1 ] && args+=(-f compose.proxy-egress.yaml)
  [ "$ELASTIC_10GB" = 1 ] && [ -f compose.elastic-10gb.yaml ] && args+=(-f compose.elastic-10gb.yaml)
  [ "$WITH_PROXY" = 1 ] && args+=(--profile agent-web)
  $DOCKER compose "${args[@]}" "$@"
}

if [ "$WITH_PROXY_EGRESS" = 1 ]; then
  touch .proxy-egress-on
fi

if [ "$ELASTIC_10GB" = 1 ]; then
  touch .elastic-10gb-on
fi

if [ "$WITH_LAB" = 1 ]; then
  touch .lab-on
  if command -v ip >/dev/null 2>&1 && ip route 2>/dev/null | grep -q '172\.30\.66\.'; then
    if ! $DOCKER network ls --format '{{.Name}}' 2>/dev/null | grep -q 'autopwn.*lab'; then
      warn "host route already references 172.30.66.0/24; verify no campus LAN conflict before enabling --with-lab"
    fi
  fi
fi

# ---- write or backfill .env (strictly mode 0600, never clobbers secrets) ----
ensure_env_key() {
  local key="$1" val="$2"
  if ! grep -q "^${key}=" .env; then
    printf '%s=%s\n' "$key" "$val" >> .env
  fi
}

set_env_key() {
  local key="$1" val="$2"
  if grep -q "^${key}=" .env; then
    python3 - "$key" "$val" <<'PY'
import sys
from pathlib import Path
k, v = sys.argv[1], sys.argv[2]
p = Path(".env")
lines = p.read_text(encoding="utf-8").splitlines()
out = [f"{k}={v}" if line.startswith(f"{k}=") else line for line in lines]
p.write_text("\n".join(out) + "\n", encoding="utf-8")
PY
  else
    printf '%s=%s\n' "$key" "$val" >> .env
  fi
}

log "ensuring deploy/server/.env (mode 0600)"
umask 077
[ -f .env ] || : > .env
chmod 600 .env

ensure_env_key AUTOPWN_PG_PASSWORD     "$(openssl rand -hex 24)"
ensure_env_key AUTOPWN_REDIS_PASSWORD  "$(openssl rand -hex 24)"
ensure_env_key AUTOPWN_SECRET          "$(openssl rand -hex 32)"
ensure_env_key AUTOPWN_VAULT_KEY       "$(openssl rand -hex 32)"
ensure_env_key AUTOPWN_PG_PORT         "5433"
ensure_env_key AUTOPWN_REDIS_PORT      "6380"
ensure_env_key AUTOPWN_PORT            "8443"
ensure_env_key AUTOPWN_MCP_PORT        "8444"
ensure_env_key AUTOPWN_MCP_ENABLED     "1"
ensure_env_key AUTOPWN_COOKIE_SECURE   "1"
ensure_env_key AUTOPWN_BIND            "0.0.0.0"

[ -n "$DOMAIN" ] && set_env_key AUTOPWN_DOMAIN "$DOMAIN"
DOMAIN_VAL="$(awk -F= '/^AUTOPWN_DOMAIN=/{print $2; exit}' .env || true)"
MCP_PORT_VAL="$(awk -F= '/^AUTOPWN_MCP_PORT=/{print $2; exit}' .env || true)"
MCP_PORT_VAL="${MCP_PORT_VAL:-8444}"
DETECTED_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
CUR_MCP_HOSTS="$(awk -F= '/^AUTOPWN_MCP_ALLOWED_HOSTS=/{print $2; exit}' .env || true)"
NEW_MCP_HOSTS="$(build_mcp_hosts "$CUR_MCP_HOSTS" "$MCP_PORT_VAL" "$DETECTED_IP" "$DOMAIN_VAL")"
set_env_key AUTOPWN_MCP_ALLOWED_HOSTS "$NEW_MCP_HOSTS"

if [ "$WITH_PROXY" = 1 ]; then
  ensure_env_key AUTOPWN_PROXY_PORT             "8080"
  ensure_env_key AUTOPWN_PROXY_URL              "http://127.0.0.1:8080"
  ensure_env_key AUTOPWN_BROWSER_MAX_CONCURRENT "2"
fi

RAM_TIER="8 GB default"
if [ "${HOST_MEM_MB:-8192}" -lt 5500 ]; then
  RAM_TIER="4 GB constrained"
  log "applying 4 GB baseline container memory limits (${HOST_MEM_MB} MB RAM detected)"
  ensure_env_key AUTOPWN_MEM_POSTGRES       "256m"
  ensure_env_key AUTOPWN_MEM_REDIS          "96m"
  ensure_env_key AUTOPWN_MEM_API            "256m"
  ensure_env_key AUTOPWN_MEM_BEAT           "160m"
  ensure_env_key AUTOPWN_MEM_AGENT          "640m"
  ensure_env_key AUTOPWN_MEM_WORKER         "384m"
  ensure_env_key AUTOPWN_MEM_PROXY          "192m"
  ensure_env_key AUTOPWN_MEM_BROWSER        "1024m"
  ensure_env_key AUTOPWN_BROWSER_SHM        "512m"
  ensure_env_key AUTOPWN_MEM_BROWSER_WORKER "256m"
elif [ "$ELASTIC_10GB" = 1 ]; then
  RAM_TIER="10 GB elastic"
  log "enabled 10 GB elastic container overlay (compose.elastic-10gb.yaml)"
fi

# shellcheck disable=SC1091
set -a; . ./.env; set +a

# ---- port collision check ----
check_port_free() {
  local port="$1" svc="$2"
  command -v ss >/dev/null 2>&1 || return 0
  if ss -tln 2>/dev/null | awk '{print $4}' | grep -qE "(:|\\])${port}\$"; then
    if [ -z "$(compose ps -q "$svc" 2>/dev/null || true)" ]; then
      warn "host port ${port} (${svc}) is already in use by another process"
    fi
  fi
}
check_port_free "${AUTOPWN_PORT:-8443}" api
check_port_free "${AUTOPWN_MCP_PORT:-8444}" agent

# ---- offline image load, pre-built GHCR pull, OR local source build ----
pull_with_retry() {
  local img="$1" attempt=1 max_attempts=3 delay=5
  while [ "$attempt" -le "$max_attempts" ]; do
    $DOCKER pull "$img" && return 0
    if [ "$attempt" -lt "$max_attempts" ]; then
      warn "docker pull $img failed (attempt $attempt/$max_attempts); retrying in ${delay}s"
      sleep "$delay"
      delay=$((delay * 2))
    fi
    attempt=$((attempt + 1))
  done
  die "failed to pull base image after ${max_attempts} attempts: $img"
}

try_pull_soft() {
  local img="$1" attempt=1 max_attempts=2 delay=3
  while [ "$attempt" -le "$max_attempts" ]; do
    $DOCKER pull "$img" && return 0
    if [ "$attempt" -lt "$max_attempts" ]; then
      sleep "$delay"
    fi
    attempt=$((attempt + 1))
  done
  return 1
}

IMAGE_SOURCE="existing local"
if [ -n "$OFFLINE_IMAGES" ]; then
  [ -f "$OFFLINE_IMAGES" ] || die "offline image archive not found: $OFFLINE_IMAGES"
  IMAGE_SOURCE="offline archive"
  log "loading offline Docker images from $OFFLINE_IMAGES"
  if [[ "$OFFLINE_IMAGES" == *.gz ]]; then
    gunzip -c "$OFFLINE_IMAGES" | $DOCKER load
  else
    $DOCKER load -i "$OFFLINE_IMAGES"
  fi
  OFFLINE_REQUIRED=(
    "${AUTOPWN_IMAGE:-autopwn-server:latest}"
    "${AUTOPWN_WORKER_IMAGE:-autopwn-worker:latest}"
    "postgres:16.16-alpine"
    "redis:7.4.11-alpine"
  )
  [ "$WITH_PROXY" = 1 ] && OFFLINE_REQUIRED+=("${AUTOPWN_BROWSER_IMAGE:-autopwn-browser:v1.66.1}")
  [ "$WITH_LAB" = 1 ] && OFFLINE_REQUIRED+=("autopwn-lab:v1" "bkimminich/juice-shop:v18.0.0")
  OFFLINE_MISSING=()
  for req_img in "${OFFLINE_REQUIRED[@]}"; do
    $DOCKER image inspect "$req_img" >/dev/null 2>&1 || OFFLINE_MISSING+=("$req_img")
  done
  if [ "${#OFFLINE_MISSING[@]}" -gt 0 ]; then
    die "offline archive is missing required image(s) for selected profile: ${OFFLINE_MISSING[*]}"
  fi
elif [ "$USE_PREBUILT" = 1 ] && [ "$BUILD" = 0 ]; then
  if [ "$REPAIR" = 1 ] && [ "$IMAGE_TAG_SET" = 0 ] \
     && $DOCKER image inspect "${AUTOPWN_IMAGE:-autopwn-server:latest}" >/dev/null 2>&1 \
     && $DOCKER image inspect "${AUTOPWN_WORKER_IMAGE:-autopwn-worker:latest}" >/dev/null 2>&1; then
    IMAGE_SOURCE="existing (${AUTOPWN_IMAGE:-autopwn-server:latest})"
    log "keeping existing local images on --repair"
  else
    SERVER_IMG="${GHCR_REPO}-server:${IMAGE_TAG}"
    WORKER_IMG="${GHCR_REPO}-worker:${IMAGE_TAG}"
    BROWSER_IMG="${GHCR_REPO}-browser:${IMAGE_TAG}"
    log "pulling pre-built multi-arch GHCR images (${IMAGE_TAG})"
    PREBUILT_OK=1
    try_pull_soft "$SERVER_IMG" || PREBUILT_OK=0
    if [ "$PREBUILT_OK" = 1 ]; then
      try_pull_soft "$WORKER_IMG" || PREBUILT_OK=0
    fi
    if [ "$PREBUILT_OK" = 1 ] && [ "$WITH_PROXY" = 1 ]; then
      try_pull_soft "$BROWSER_IMG" || PREBUILT_OK=0
    fi
    if [ "$PREBUILT_OK" = 1 ]; then
      IMAGE_SOURCE="GHCR (${IMAGE_TAG})"
      set_env_key AUTOPWN_IMAGE "$SERVER_IMG"
      set_env_key AUTOPWN_WORKER_IMAGE "$WORKER_IMG"
      [ "$WITH_PROXY" = 1 ] && set_env_key AUTOPWN_BROWSER_IMAGE "$BROWSER_IMG"
      set -a; . ./.env; set +a
      pull_with_retry "postgres:16.16-alpine"
      pull_with_retry "redis:7.4.11-alpine"
      if [ "$WITH_LAB" = 1 ]; then
        pull_with_retry "bkimminich/juice-shop:v18.0.0"
        if ! $DOCKER image inspect autopwn-lab:v1 >/dev/null 2>&1; then
          log "building lightweight local cyber range target image (autopwn-lab:v1)"
          compose build web
        fi
      fi
    else
      warn "pre-built GHCR images (${IMAGE_TAG}) unavailable; falling back to local source build"
      BUILD=1
    fi
  fi
fi

if [ "$BUILD" = 1 ]; then
  IMAGE_SOURCE="local source build"
  log "pre-pulling external base images with retry"
  while IFS= read -r img; do
    [ -n "$img" ] && pull_with_retry "$img"
  done < <(discover_base_images "$HERE" "$WITH_PROXY" "$WITH_LAB")

  log "building AutoPwn container images"
  if ! compose build; then
    warn "BuildKit build failed; retrying once serially with DOCKER_BUILDKIT=0"
    COMPOSE_PARALLEL_LIMIT=1 DOCKER_BUILDKIT=0 compose build
  fi
fi

# ---- optional university-issued TLS certificate installation ----
if [ -n "$TLS_CERT" ] && [ -n "$TLS_KEY" ]; then
  log "installing custom TLS certificate into autopwn_tls volume"
  openssl x509 -in "$TLS_CERT" -noout >/dev/null 2>&1 || die "invalid X.509 certificate: $TLS_CERT"
  openssl pkey -in "$TLS_KEY" -noout >/dev/null 2>&1 || die "invalid private key: $TLS_KEY"
  $DOCKER volume create autopwn_autopwn_tls >/dev/null
  $DOCKER run --rm -i -v autopwn_autopwn_tls:/data/tls alpine:3.20 sh -c 'mkdir -p /data/tls && cat > /data/tls/server.crt && chmod 644 /data/tls/server.crt && chown -R 10001:10001 /data/tls' < "$TLS_CERT"
  $DOCKER run --rm -i -v autopwn_autopwn_tls:/data/tls alpine:3.20 sh -c 'mkdir -p /data/tls && cat > /data/tls/server.key && chmod 600 /data/tls/server.key && chown -R 10001:10001 /data/tls' < "$TLS_KEY"
  set_env_key AUTOPWN_TLS_CERT "/data/tls/server.crt"
  set_env_key AUTOPWN_TLS_KEY "/data/tls/server.key"
  set -a; . ./.env; set +a
fi

log "starting the stack"
compose up -d

# ---- wait for container health matrix ----
wait_healthy() {
  local svc="$1" tries="${2:-60}" state=""
  for _ in $(seq 1 "$tries"); do
    state="$(compose ps --format '{{.Service}} {{.Health}}' 2>/dev/null | awk -v s="$svc" '$1==s{print $2}')"
    [ "$state" = "healthy" ] && return 0
    sleep 3
  done
  compose logs --tail=40 "$svc" >&2 || true
  die "service '$svc' did not become healthy (last state: ${state:-unknown}); check: deploy/server/autopwn-server logs $svc"
}

log "waiting for core services (postgres, redis, api, agent)"
wait_healthy postgres 40
# Ensure least-privilege PG roles exist on upgraded (non-empty) postgres volumes as well.
if [ -f postgres-init/01-roles.sql ]; then
  compose exec -T postgres psql -U autopwn -d autopwn < postgres-init/01-roles.sql >/dev/null \
    || warn "could not apply postgres-init/01-roles.sql (non-API services may need manual role setup)"
fi
wait_healthy redis 40
wait_healthy api 60
wait_healthy agent 60

if [ "$WITH_PROXY" = 1 ]; then
  log "waiting for agent-web services (proxy, browser)"
  wait_healthy proxy 40
  wait_healthy browser 40
fi

# ---- optional firewall rule ----
if [ "$OPEN_FIREWALL" = 1 ]; then
  log "opening firewall port ${AUTOPWN_PORT:-8443}/tcp"
  if command -v ufw >/dev/null 2>&1 && sudo ufw status 2>/dev/null | grep -qi "Status: active"; then
    sudo ufw allow "${AUTOPWN_PORT:-8443}/tcp" >/dev/null
    [ "${AUTOPWN_MCP_ENABLED:-1}" != "0" ] && sudo ufw allow "${AUTOPWN_MCP_PORT:-8444}/tcp" >/dev/null
  elif command -v firewall-cmd >/dev/null 2>&1 && sudo firewall-cmd --state >/dev/null 2>&1; then
    sudo firewall-cmd --permanent --add-port="${AUTOPWN_PORT:-8443}/tcp" >/dev/null
    [ "${AUTOPWN_MCP_ENABLED:-1}" != "0" ] && sudo firewall-cmd --permanent --add-port="${AUTOPWN_MCP_PORT:-8444}/tcp" >/dev/null
    sudo firewall-cmd --reload >/dev/null
  else
    echo "  (no active ufw/firewalld detected; skipped)"
  fi
fi

# ---- verify DB migrations (idempotent) ----
log "verifying database migrations"
compose exec -T api autopwn migrate
if [ -f postgres-init/01-roles.sql ]; then
  compose exec -T postgres psql -U autopwn -d autopwn < postgres-init/01-roles.sql >/dev/null \
    || warn "could not re-apply postgres-init/01-roles.sql after migrations"
fi

# ---- first administrator (skipped silently if it already exists) ----
log "ensuring initial administrator"
ADMIN_CREATED=0
ADMIN_PW="${AUTOPWN_ADMIN_PASSWORD:-$(openssl rand -base64 18)}"
if compose exec -T -e "AUTOPWN_ADMIN_PASSWORD=$ADMIN_PW" api autopwn init --admin "$ADMIN" 2>/tmp/autopwn-initerr; then
  ADMIN_CREATED=1
  echo
  echo "  administrator: $ADMIN"
  echo "  password:      $ADMIN_PW"
  echo "  change it on first sign-in."
else
  if grep -qiE "exist|already|taken" /tmp/autopwn-initerr; then
    echo "  (administrator already exists; password unchanged)"
  else
    cat /tmp/autopwn-initerr >&2
    rm -f /tmp/autopwn-initerr
    exit 1
  fi
fi
rm -f /tmp/autopwn-initerr

# ---- optional built-in Cyber Range demo lab seeding ----
LAB_SEEDED=0
if [ "$SEED_LAB" = 1 ] && [ "$WITH_LAB" = 1 ]; then
  log "seeding built-in 172.30.66.0/24 Cyber Range lab"
  if compose exec -T api autopwn seed-range --admin "$ADMIN"; then
    LAB_SEEDED=1
  else
    warn "could not seed Cyber Range lab automatically; retry with: autopwn-server shell -> autopwn seed-range"
  fi
fi

# ---- install /usr/local/bin/autopwn-server symlink (best-effort) & optional autostart ----
CLI_BIN="deploy/server/autopwn-server"
if [ -w /usr/local/bin ]; then
  ln -sf "$HERE/autopwn-server" /usr/local/bin/autopwn-server && CLI_BIN="autopwn-server"
elif command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
  sudo ln -sf "$HERE/autopwn-server" /usr/local/bin/autopwn-server && CLI_BIN="autopwn-server"
fi

if [ "$AUTOSTART" = 1 ]; then
  log "installing systemd autostart service"
  "$HERE/autopwn-server" install-autostart || warn "could not install systemd autostart (systemctl unavailable?)"
fi

# ---- post-install HTTP/TLS and Redis heartbeat verification ----
log "running post-install health matrix verification"
curl -fsk "https://127.0.0.1:${AUTOPWN_PORT:-8443}/api/health" >/dev/null \
  || die "HTTPS API health check failed on :${AUTOPWN_PORT:-8443}"
echo "  [OK] HTTPS API   https://127.0.0.1:${AUTOPWN_PORT:-8443}/api/health"

if [ "${AUTOPWN_MCP_ENABLED:-1}" != "0" ]; then
  curl -fsk "https://127.0.0.1:${AUTOPWN_MCP_PORT:-8444}/healthz" >/dev/null \
    || die "HTTPS MCP health check failed on :${AUTOPWN_MCP_PORT:-8444}"
  echo "  [OK] HTTPS MCP   https://127.0.0.1:${AUTOPWN_MCP_PORT:-8444}/healthz"
fi

ALIVE_COUNT=0
for _ in $(seq 1 12); do
  ALIVE_COUNT="$(compose exec -T redis redis-cli HLEN autopwn:alive 2>/dev/null | tr -d '\r\n' || echo 0)"
  [ "${ALIVE_COUNT:-0}" -ge 1 ] && break
  sleep 2
done
if [ "${ALIVE_COUNT:-0}" -ge 1 ]; then
  ALIVE_SERVICES="$(compose exec -T redis redis-cli HKEYS autopwn:alive 2>/dev/null | tr '\r\n' ' ' | xargs)"
  echo "  [OK] Redis autopwn:alive heartbeats: ${ALIVE_SERVICES}"
else
  warn "Redis autopwn:alive had 0 entries yet (workers may still be warming up)"
fi

DISPLAY_HOST="${DOMAIN_VAL:-${DETECTED_IP:-127.0.0.1}}"
PROFILE_LABEL="${PROFILE:-custom}"
cat <<EOF

========================================================================
 AutoPwn-AI Deployment Ready
------------------------------------------------------------------------
 Dashboard URL : https://${DISPLAY_HOST}:${AUTOPWN_PORT:-8443}/
 MCP Endpoint  : https://${DISPLAY_HOST}:${AUTOPWN_MCP_PORT:-8444}/
 Profile       : ${PROFILE_LABEL} (lab=${WITH_LAB}, proxy=${WITH_PROXY}, proxy-egress=${WITH_PROXY_EGRESS})
 Memory Tier   : ${RAM_TIER} (${HOST_MEM_MB} MB host RAM)
 Image Source  : ${IMAGE_SOURCE}
EOF
if [ "$ADMIN_CREATED" = 1 ]; then
  cat <<EOF
 Initial Admin : ${ADMIN}
 Password      : ${ADMIN_PW}  (change on first sign-in)
EOF
fi
if [ "$LAB_SEEDED" = 1 ]; then
  cat <<EOF
 Cyber Range   : Seeded ("Cyber Range", 172.30.66.0/24 incl. Juice Shop :3000)
EOF
fi
cat <<EOF
------------------------------------------------------------------------
 Next steps:
   1. Open the Dashboard URL and sign in as '${ADMIN}'.
   2. Add an LLM provider key in Models (OpenAI, Anthropic, Gemini,
      OpenRouter, NVIDIA NIM, or Ollama) — keys never touch the API logs.
   3. Run diagnostics: ${CLI_BIN} doctor --isolation
   4. Manage stack:    ${CLI_BIN} status|logs|backup|upgrade|lab|down|up
========================================================================
EOF
