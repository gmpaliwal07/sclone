#!/bin/sh
# Builds sclone and installs it for the current user.
set -eu
cd "$(dirname "$0")"
./scripts/build.sh

target="${HOME}/.local/bin"
mkdir -p "$target"
install -m 755 dist/sclone "$target/sclone"
echo "Installed $target/sclone"
case ":$PATH:" in *":$target:"*) ;; *) echo "Note: $target is not in your PATH" ;; esac
