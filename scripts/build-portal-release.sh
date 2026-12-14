#!/usr/bin/env bash
# Build web-portal for the production `portal_dist` volume (R03/R09).
# Requires non-loopback Cloud API for production packages.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${PORTAL_DIST_OUT:-$ROOT/dist/portal_dist}"
API_URL="${VITE_CLOUD_API_URL:-}"
RELEASES_BASE="${VITE_RELEASES_BASE_URL:-/releases}"
DESKTOP_VER="${VITE_DESKTOP_RELEASE_VERSION:-pending}"
PUBLISHER="${VITE_DESKTOP_PUBLISHER:-wpmmcc-dev}"

if [[ -z "$API_URL" ]]; then
  echo "error: set VITE_CLOUD_API_URL to a public Cloud API base (not loopback)" >&2
  exit 1
fi
case "$API_URL" in
  *127.0.0.1*|*localhost*|*\[::1\]*)
    echo "error: refusing loopback VITE_CLOUD_API_URL for release portal build: $API_URL" >&2
    exit 1
    ;;
esac

export VITE_CLOUD_API_URL="$API_URL"
export VITE_RELEASES_BASE_URL="$RELEASES_BASE"
export VITE_DESKTOP_RELEASE_VERSION="$DESKTOP_VER"
export VITE_DESKTOP_PUBLISHER="$PUBLISHER"

echo "[portal-release] building with API=$API_URL releases=$RELEASES_BASE version=$DESKTOP_VER"
cd "$ROOT"
pnpm --dir apps/web-portal install --frozen-lockfile
pnpm --dir apps/web-portal build

rm -rf "$OUT"
mkdir -p "$OUT"
cp -R apps/web-portal/dist/. "$OUT/"
# Ensure releases manifest ships with the static bundle (cold empty volume starter).
mkdir -p "$OUT/releases"
if [[ -f apps/web-portal/public/releases/manifest.json ]]; then
  cp apps/web-portal/public/releases/manifest.json "$OUT/releases/manifest.json"
fi
echo "[portal-release] wrote $OUT"
du -sh "$OUT" || true
