#!/usr/bin/env bash
set -euo pipefail

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

name=$(node -p 'require("./package.json").name')
rm -rf npm-dist
mkdir -p npm-dist "$stage/bundle-out" "$stage/npm" "$stage/bundle"
filename=$(npm pack --ignore-scripts --pack-destination npm-dist --json | jq -er '.[] | .filename')

scripts=$(dirname "$(realpath "$0")")
bash "$scripts/build-bundle.sh" "$stage/bundle-out"

ln -s "$PWD/node_modules" "$stage/node_modules"
tar -xzf "npm-dist/$filename" -C "$stage/npm"
tar -xzf "$stage/bundle-out/${name##*/}.tar.gz" -C "$stage/bundle"
node "$scripts/check-package.mjs" "$stage/npm/package" npm
node "$scripts/check-package.mjs" "$stage/bundle/$name" bundle

rm -rf dist
mkdir -p dist
mv "$stage/bundle-out/${name##*/}.tar.gz" dist/
