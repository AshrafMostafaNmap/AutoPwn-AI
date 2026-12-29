#!/usr/bin/env bash
# AutoPwn-AI — One-Command Server Bootstrapper for Universities & Small Security Teams.
#
# Quick start:
#   curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | bash
#
# Non-interactive presets:
#   curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \
#     bash -s -- --profile university --seed-lab --autostart --open-firewall --non-interactive
#   curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/AutoPwn-AI/main/install.sh | \
#     bash -s -- --profile team --domain autopwn.corp.local --autostart --open-firewall --non-interactive
#
# Environment overrides:
#   AUTOPWN_REPO          Git repository URL (default: https://github.com/AshrafMostafaNmap/AutoPwn-AI.git)
#   AUTOPWN_REF           Branch or tag to install (default: main)
#   AUTOPWN_INSTALL_DIR   Destination directory (default: /opt/autopwn if root/sudo, else ~/autopwn-ai)
set -euo pipefail

REPO_URL="${AUTOPWN_REPO:-https://github.com/AshrafMostafaNmap/AutoPwn-AI.git}"
REF="${AUTOPWN_REF:-main}"
INSTALL_DIR="${AUTOPWN_INSTALL_DIR:-}"
FORWARD_ARGS=()
HAS_SERVER_FLAG=0

log()  { printf '\n\033[1;36m>>> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[warn] %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31m[error] %s\033[0m\n' "$*" >&2; exit 1; }

usage() {
  sed -n '2,18p' "${BASH_SOURCE[0]:-$0}" 2>/dev/null | sed 's/^# \{0,1\}//' || true
}

resolve_install_dir() {
  local requested="${1:-}"
  if [ -n "$requested" ]; then
    printf '%s\n' "$requested"
    return 0
  fi
  if [ "$(id -u)" -eq 0 ] || [ -w /opt ]; then
    printf '/opt/autopwn\n'
  else
    printf '%s/autopwn-ai\n' "$HOME"
  fi
}

if [ "${AUTOPWN_INSTALL_LIB_ONLY:-0}" = "1" ]; then
  return 0 2>/dev/null || exit 0
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --dir=*) INSTALL_DIR="${1#*=}" ;;
    --dir) shift; [ $# -gt 0 ] || die "--dir requires a directory path"; INSTALL_DIR="$1" ;;
    --version=*|--ref=*) REF="${1#*=}" ;;
    --version|--ref) shift; [ $# -gt 0 ] || die "--version requires a branch or tag"; REF="$1" ;;
    --repo=*) REPO_URL="${1#*=}" ;;
    --repo) shift; [ $# -gt 0 ] || die "--repo requires a git URL"; REPO_URL="$1" ;;
    --server) HAS_SERVER_FLAG=1; FORWARD_ARGS+=("$1") ;;
    -h|--help) usage; exit 0 ;;
    *) FORWARD_ARGS+=("$1") ;;
  esac
  shift
done

[ "$HAS_SERVER_FLAG" = 1 ] || FORWARD_ARGS=(--server "${FORWARD_ARGS[@]}")

# If executed directly from a local AutoPwn-AI checkout, delegate immediately without cloning.
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" && pwd)"
  if [ -f "$SCRIPT_DIR/deploy/server/install.sh" ] && [ -f "$SCRIPT_DIR/deploy/server/compose.yaml" ]; then
    exec bash "$SCRIPT_DIR/deploy/server/install.sh" "${FORWARD_ARGS[@]}"
  fi
fi

ensure_git() {
  command -v git >/dev/null 2>&1 && return 0
  log "installing git prerequisite"
  local S=""
  [ "$(id -u)" -eq 0 ] || S="sudo"
  if command -v apt-get >/dev/null 2>&1; then
    $S DEBIAN_FRONTEND=noninteractive apt-get update
    $S DEBIAN_FRONTEND=noninteractive apt-get install -y git curl ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    $S dnf install -y git curl ca-certificates
  elif command -v yum >/dev/null 2>&1; then
    $S yum install -y git curl ca-certificates
  elif command -v zypper >/dev/null 2>&1; then
    $S zypper --non-interactive install git curl ca-certificates
  else
    die "git is required; install git and re-run"
  fi
}

ensure_git
DEST="$(resolve_install_dir "$INSTALL_DIR")"

if [ -d "$DEST/.git" ]; then
  log "updating AutoPwn-AI checkout at $DEST ($REF)"
  git -C "$DEST" fetch --tags --prune origin
  if git -C "$DEST" rev-parse --verify "origin/$REF" >/dev/null 2>&1; then
    git -C "$DEST" checkout -B "$REF" "origin/$REF"
  else
    git -C "$DEST" checkout --force "$REF"
  fi
else
  log "cloning AutoPwn-AI ($REF) into $DEST"
  if [ ! -d "$(dirname "$DEST")" ] || [ ! -w "$(dirname "$DEST")" ]; then
    sudo mkdir -p "$DEST"
    sudo chown -R "$(id -un):$(id -gn)" "$DEST"
  fi
  git clone --depth 1 --branch "$REF" "$REPO_URL" "$DEST"
fi

chmod +x "$DEST/install.sh" "$DEST/deploy/server/install.sh" "$DEST/deploy/server/autopwn-server" "$DEST/tools/"*.sh 2>/dev/null || true
exec bash "$DEST/deploy/server/install.sh" "${FORWARD_ARGS[@]}"
