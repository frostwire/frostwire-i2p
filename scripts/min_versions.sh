#!/bin/sh
# Consumers resolve their own dependencies. Leave the checkout's lockfile alone.
set -eu
cd "$(dirname "$0")/.."
mkdir -p target
copy=$(mktemp -d target/min-versions.XXXXXX)
trap 'rm -rf "$copy"' EXIT
cp -R Cargo.toml README.md deny.toml src "$copy/"
(
    cd "$copy"
    cargo +nightly update -Z direct-minimal-versions
    cargo check --lib --locked
    cargo deny --locked check advisories
)
