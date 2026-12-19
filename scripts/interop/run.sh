#!/usr/bin/env bash
# Stage a checksum-pinned dependency under target. Its tunnel fixture is private.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
mkdir -p target/interop
cd target/interop
archive=emissary-core-0.4.0.crate
if [[ ! -f $archive ]]; then
  curl -fsSL "https://static.crates.io/crates/emissary-core/$archive" -o "$archive.tmp"
  mv "$archive.tmp" "$archive"
fi
echo "e692804ee14aabec450229057249c72e05c99c078fbaac36c611e583bad83312  $archive" | shasum -a 256 -c -
tar -xzf "$archive" --strip-components=1
cat >>Cargo.toml <<'TOML'

[dev-dependencies.i2p]
package = "frostwire-i2p"
path = "../.."

# Upstream unit tests need rand::rng().
[dev-dependencies.rand]
version = "0.10"
TOML
printf '\n#[cfg(test)]\nmod frostwire_interop;\n' >>src/tunnel/tests/mod.rs
cp "$root/scripts/interop/bridge.rs" src/tunnel/tests/frostwire_interop.rs
mkdir -p src/tunnel/tests/frostwire_interop/common
cp "$root"/tests/common/*.rs src/tunnel/tests/frostwire_interop/common/
export CARGO_PROFILE_TEST_DEBUG=0
cargo test --lib frostwire_interop -- --nocapture
