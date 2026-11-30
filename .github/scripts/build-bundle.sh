#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="${1:-app}"
mkdir -p "$OUT_DIR"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_DIR="$STAGE/@yrmuq/n8n-nodes-ssh-plus"
mkdir -p "$PKG_DIR"
cp -R dist README.md LICENSE package.json "$PKG_DIR/"

mkdir -p "$STAGE/deps"
node -e '
const fs = require("fs");
const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
fs.writeFileSync(
  process.argv[1],
  JSON.stringify({ name: pkg.name, version: pkg.version, dependencies: pkg.dependencies }, null, 2),
);
' "$STAGE/deps/package.json"

(
  cd "$STAGE/deps"
  npm install --omit=dev --omit=optional --no-package-lock --no-audit --no-fund --silent
)
mv "$STAGE/deps/node_modules" "$PKG_DIR/node_modules"
chmod -R a+rX "$STAGE/@yrmuq"

ARCHIVE="$OUT_DIR/n8n-nodes-ssh-plus.tar.gz"
tar -czf "$ARCHIVE" -C "$STAGE" @yrmuq
(
  cd "$OUT_DIR"
  sha256sum "n8n-nodes-ssh-plus.tar.gz" > "n8n-nodes-ssh-plus.tar.gz.sha256"
)
ls -lh "$ARCHIVE" "${ARCHIVE}.sha256"
