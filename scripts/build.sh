#!/bin/sh
# Builds dist/sclone. Used by install.sh and by the release workflow.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist

# The autoload switches matter: without them, a scanned folder's bunfig.toml or .env could affect sclone.
bun build --compile --minify \
  --no-compile-autoload-bunfig --no-compile-autoload-dotenv \
  --no-compile-autoload-tsconfig --no-compile-autoload-package-json \
  --outfile=dist/sclone src/cli.ts
