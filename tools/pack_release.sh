#!/usr/bin/env bash
# Pack a portable, air-gapped university release directory for AutoPwn-AI (U4.2).
#
# Usage:
#   tools/pack_release.sh <output_dir> [--profile university|team|core] [--no-images] [--allow-partial]
#
# Produces:
#   <output_dir>/autopwn.bundle        git bundle of HEAD
#   <output_dir>/install.sh            bootstrap copy of deploy/server/install.sh
#   <output_dir>/images.tar.gz         Complete profile Docker image archive (unless --no-images)
#   <output_dir>/IMAGES.txt            Manifest of required images packed in images.tar.gz
#   <output_dir>/README-INSTALL.txt    concise campus IT deployment guide
#   <output_dir>/SHA256SUMS            SHA-256 manifest of all artifacts
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR=""
NO_IMAGES=0
PROFILE="university"
ALLOW_PARTIAL=0

while [ $# -gt 0 ]; do
  case "$1" in
    --no-images) NO_IMAGES=1 ;;
    --allow-partial) ALLOW_PARTIAL=1 ;;
    --profile=*) PROFILE="${1#*=}" ;;
    --profile) shift; [ $# -gt 0 ] || { echo "--profile requires university|team|core" >&2; exit 2; }; PROFILE="$1" ;;
    -h|--help)
      sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) OUT_DIR="$1" ;;
  esac
  shift
done

[ -n "$OUT_DIR" ] || { echo "usage: tools/pack_release.sh <output_dir> [--profile university|team|core] [--no-images]" >&2; exit 2; }
case "$PROFILE" in
  university|team|core) ;;
  *) echo "unknown profile '$PROFILE' (expected university, team, or core)" >&2; exit 2 ;;
esac

DOCKER="docker"
PRESENT=()
if [ "$NO_IMAGES" = 0 ]; then
  if docker info >/dev/null 2>&1; then DOCKER="docker"; else DOCKER="sudo docker"; fi
  REQUIRED=(
    "${AUTOPWN_IMAGE:-autopwn-server:latest}"
    "${AUTOPWN_WORKER_IMAGE:-autopwn-worker:latest}"
    "postgres:16.16-alpine"
    "redis:7.4.11-alpine"
    "alpine:3.20"
  )
  if [ "$PROFILE" = "university" ] || [ "$PROFILE" = "team" ]; then
    REQUIRED+=("${AUTOPWN_BROWSER_IMAGE:-autopwn-browser:v1.66.1}")
  fi
  if [ "$PROFILE" = "university" ]; then
    REQUIRED+=("autopwn-lab:v1" "bkimminich/juice-shop:v18.0.0")
  fi

  MISSING=()
  for img in "${REQUIRED[@]}"; do
    if $DOCKER image inspect "$img" >/dev/null 2>&1; then
      PRESENT+=("$img")
    else
      MISSING+=("$img")
    fi
  done
  if [ "${#MISSING[@]}" -gt 0 ] && [ "$ALLOW_PARTIAL" = 0 ]; then
    echo "incomplete offline image set for profile '${PROFILE}'; missing ${#MISSING[@]} required image(s):" >&2
    printf '  - %s\n' "${MISSING[@]}" >&2
    echo "Build/pull all required images first, choose a narrower --profile, or pass --allow-partial explicitly." >&2
    exit 1
  fi
  [ "${#PRESENT[@]}" -gt 0 ] || { echo "no local AutoPwn Docker images found; build first or pass --no-images" >&2; exit 1; }
fi

mkdir -p "$OUT_DIR"
OUT_ABS="$(cd "$OUT_DIR" && pwd)"

if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
  echo "[warn] working tree has uncommitted changes; autopwn.bundle only captures HEAD" >&2
fi

echo ">>> Creating git bundle..."
git -C "$ROOT" bundle create "$OUT_ABS/autopwn.bundle" HEAD
cp "$ROOT/deploy/server/install.sh" "$OUT_ABS/install.sh"
chmod +x "$OUT_ABS/install.sh"

FILES=(autopwn.bundle install.sh README-INSTALL.txt)

if [ "$NO_IMAGES" = 0 ]; then
  echo ">>> Exporting ${#PRESENT[@]} Docker images (profile=${PROFILE}) to images.tar.gz: ${PRESENT[*]}"
  $DOCKER save "${PRESENT[@]}" | gzip -1 > "$OUT_ABS/images.tar.gz"
  printf '%s\n' "${PRESENT[@]}" > "$OUT_ABS/IMAGES.txt"
  FILES+=(images.tar.gz IMAGES.txt)
fi

cat > "$OUT_ABS/README-INSTALL.txt" <<'EOF'
AutoPwn-AI — University Server Release Bundle
=============================================

1. Verify checksums:
     sha256sum -c SHA256SUMS

2. Offline / air-gapped installation (with images.tar.gz):
     bash install.sh --server --from ./autopwn.bundle --offline-images ./images.tar.gz --with-lab --with-proxy

3. Online installation (builds images from source on server):
     bash install.sh --server --from ./autopwn.bundle --build --with-lab --with-proxy

4. Optional university flags:
     --domain autopwn.univ.edu
     --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem
     --open-firewall
     --non-interactive

5. Day-2 operations & diagnostics:
     ./deploy/server/autopwn-server doctor --isolation
     ./deploy/server/autopwn-server refresh-ip
     ./deploy/server/autopwn-server backup
EOF

(cd "$OUT_ABS" && sha256sum "${FILES[@]}" > SHA256SUMS)
echo ">>> Release packed cleanly in: $OUT_ABS"
ls -lh "$OUT_ABS"
