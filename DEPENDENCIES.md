# Dependencies

No primitive is written here. Sizes have not been measured yet.

| Crate | Used for | Note |
|---|---|---|
| `aes` | Tunnel layers, NTCP2 obfuscation | CBC chaining is ours, over its block cipher |
| `chacha20`, `chacha20poly1305` | Build records; everything else that is encrypted | |
| `x25519-dalek`, `ed25519-dalek` | Key agreement, signatures | |
| `elligator2` | Hides the ephemeral keys of sessions | Pinned to `=0.1.0`, see below |
| `hkdf`, `sha2`, `siphasher`, `subtle`, `zeroize`, `getrandom` | Key derivation, hashes, constant-time comparison, wiping, randomness | |
| `ring` | ECDSA P-256 and P-384 of some destinations | Already here through rustls |
| `dsa`, `sha1` | Destinations older than 2015 | Verification only |
| `rsa` | Reseed signatures, which lack the usual hash prefix, so `ring` refuses them | Public keys only |
| `flate2` | gzip in I2NP and streaming, ZIP of reseed files | |
| `ureq`, `rustls` | Reseeding | rustls on `ring`, chosen by hand: ureq's default adds aws-lc, a large C library. rustls calls its ring backend deprecated because it has no post-quantum key exchange, which public, signed files do not need |
| `tokio` | Sockets and timers | |
| `socket2` | The IPv6 sockets, which must leave IPv4 to the sockets of the same port on every system | Already here through tokio |

## Why `elligator2`, and why pinned

I2P sends the ephemeral key of a new session in its Elligator2 form, so that it looks like random
bytes. `x25519-dalek` does not offer that map, and we write no primitives ourselves.

The crate is young: one release (0.1.0, August 2026) and one author. It was read in full before it was
added: no `unsafe`, no build script, field arithmetic from fiat-crypto, MIT or Apache-2.0. The exact pin
keeps a later release from coming in unread; before moving it, read the difference.
`tests/test_crypto.rs` checks decoding against all published vectors of elligator.org, and that the keys
we encode decode to themselves. The maintainer accepted it on 2026-12-16, for
0.1.2.

## Licences

`deny.toml` allows ISC and CDLA-Permissive-2.0 only for the crates behind HTTPS reseeding, by name.

## Optional interoperability test

`scripts/interop/run.sh` stages the checksum-pinned MIT crate `emissary-core` 0.4.0 in
`target/`. Its private test fixture uses `rand` 0.10 with default features. Neither
the fixture nor its dependencies are linked into the shipped router.
