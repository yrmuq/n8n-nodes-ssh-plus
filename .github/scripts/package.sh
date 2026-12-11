#!/usr/bin/env bash
set -euo pipefail

output=$(realpath -m "$1")
mkdir -p "$output"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name=$(node -p 'require("./package.json").name')
filename=$(npm pack --ignore-scripts --pack-destination "$output" --json | jq -er '.[] | .filename')

scripts=$(dirname "$(realpath "$0")")
bash "$scripts/build-bundle.sh" "$output"
mkdir -p "$stage/npm" "$stage/bundle"
ln -s "$PWD/node_modules" "$stage/node_modules"
tar -xzf "$output/$filename" -C "$stage/npm"
tar -xzf "$output/${name##*/}.tar.gz" -C "$stage/bundle"
node "$scripts/check-package.mjs" "$stage/npm/package" npm
node "$scripts/check-package.mjs" "$stage/bundle/$name" bundle

(cd "$output" && sha256sum "${name##*/}.tar.gz" > SHA256SUMS)
