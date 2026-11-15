#!/bin/sh
# The API reference: rustdoc of the workspace's crates below /api/, in the guides' look
# (rustdoc/) and with a way back to them.
set -eu
site="$(cd "$(dirname "$0")/.." && pwd)"
base="${SITE_BASE:-/}"
base="${base%/}/"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
sed "s|@BASE@|$base|g" "$site/rustdoc/head.html" > "$work/head.html"
cd "$site/.."
RUSTDOCFLAGS="--html-in-header $work/head.html" cargo doc --workspace --no-deps --all-features
rm -rf "$site/public/api"
cp -R target/doc "$site/public/api"
mkdir "$site/public/api/kikkuroku"
cp "$site/rustdoc/theme.css" "$site/rustdoc/enhance.js" "$site/public/api/kikkuroku/"
fonts="$site/node_modules/@fontsource-variable"
cp "$fonts/inter/files/inter-latin-wght-normal.woff2" "$site/public/api/kikkuroku/inter.woff2"
cp "$fonts/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2" \
	"$site/public/api/kikkuroku/jetbrains-mono.woff2"
sed "s|@BASE@|$base|g" "$site/rustdoc/index.html" > "$site/public/api/index.html"
