#!/usr/bin/env bash
# Render PNG branding from the SVG sources. See render.mjs.
set -euo pipefail
cd "$(dirname "$0")"
[ -d node_modules ] || npm ci --no-audit --no-fund
node render.mjs
