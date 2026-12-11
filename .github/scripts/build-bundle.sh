#!/usr/bin/env bash
set -euo pipefail

output=$(realpath -m "$1")
mkdir -p "$output"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

name=$(node -p 'require("./package.json").name')
package_dir="$stage/bundle/$name"
mkdir -p "$package_dir"
cp -R dist README.md LICENSE package.json "$package_dir/"

if [[ $(node -p 'Object.keys(require("./package.json").dependencies || {}).length') != 0 ]]; then
  cp package.json package-lock.json "$stage/"
  npm ci --prefix "$stage" --omit=dev --omit=optional --ignore-scripts --no-audit --no-fund
  mv "$stage/node_modules" "$package_dir/"
fi

tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$output/${name##*/}.tar.gz" -C "$stage/bundle" @yrmuq
