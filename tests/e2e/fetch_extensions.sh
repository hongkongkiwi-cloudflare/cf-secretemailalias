#!/usr/bin/env bash
# Fetch and build the real browser extensions used by the Playwright E2E suite.
# Outputs unpacked extensions under .e2e/extensions/{simplelogin,addy}.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$ROOT/.e2e/extensions"
WORK="$ROOT/.e2e/work"
SL_VERSION="${SIMPLELOGIN_EXT_VERSION:-3.0.7}"
ADDY_TAG="${ADDY_EXT_TAG:-v3.2.2}"

mkdir -p "$OUT" "$WORK"

if [ ! -f "$OUT/simplelogin/manifest.json" ]; then
  echo "• fetching SimpleLogin extension release $SL_VERSION"
  rm -rf "$WORK/simplelogin" "$OUT/simplelogin"
  mkdir -p "$WORK/simplelogin" "$OUT/simplelogin"
  curl -fsSL -o "$WORK/simplelogin.zip" \
    "https://github.com/simple-login/browser-extension/releases/download/${SL_VERSION}/simplelogin-extension-release-v${SL_VERSION}.zip"
  unzip -oq "$WORK/simplelogin.zip" -d "$OUT/simplelogin"
fi

if [ ! -f "$OUT/addy/manifest.json" ]; then
  echo "• fetching and building addy.io extension $ADDY_TAG"
  rm -rf "$WORK/addy-src" "$OUT/addy"
  mkdir -p "$WORK/addy-src"
  curl -fsSL "https://codeload.github.com/anonaddy/browser-extension/tar.gz/refs/tags/${ADDY_TAG}" \
    | tar -xz -C "$WORK/addy-src" --strip-components=1
  (
    cd "$WORK/addy-src"
    npm ci --ignore-scripts --no-audit --no-fund >/dev/null
    npm run production >/dev/null
  )
  cp -R "$WORK/addy-src/dist" "$OUT/addy"
fi

echo "• extensions ready: $OUT/simplelogin $OUT/addy"
