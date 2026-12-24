#!/usr/bin/env bash
# Assemble the homepage into _site/: site/ plus the images from docs/assets.
# Deploy with: npx wrangler deploy --config site/wrangler.jsonc
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf _site
mkdir _site
cp -r site/. _site/
rm -f _site/wrangler.jsonc
cp -r docs/assets _site/assets
