#!/bin/sh
# Builds sclone and installs it for the current user.
set -eu
cd "$(dirname "$0")"

target="${HOME}/.local/bin"
mkdir -p "$target" dist

# The autoload switches matter: without them, a scanned folder's bunfig.toml or .env could affect sclone.
bun build --compile --minify \
  --no-compile-autoload-bunfig --no-compile-autoload-dotenv \
  --no-compile-autoload-tsconfig --no-compile-autoload-package-json \
  --outfile=dist/sclone src/cli.ts

install -m 755 dist/sclone "$target/sclone"
echo "Installed $target/sclone"
case ":$PATH:" in *":$target:"*) ;; *) echo "Note: $target is not in your PATH" ;; esac
