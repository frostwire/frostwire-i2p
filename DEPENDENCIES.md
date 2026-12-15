# Dependencies

No primitive is written here. Sizes have not been measured yet.

| Crate | Used for | Note |
|---|---|---|
| `aes` | Tunnel layers, NTCP2 obfuscation | CBC chaining is ours, over its block cipher |
| `chacha20`, `chacha20poly1305` | Build records; everything else that is encrypted | |
| `x25519-dalek`, `ed25519-dalek` | Key agreement, signatures | |
| `elligator2` | Hides the ephemeral keys of sessions | Little known. Read in full before adding: small, builds on fiat-crypto |
| `hkdf`, `sha2`, `siphasher`, `subtle`, `zeroize`, `getrandom` | Key derivation, hashes, constant-time comparison, wiping, randomness | |
| `ring` | ECDSA P-256 and P-384 of some destinations | Already here through rustls |
| `dsa`, `sha1` | Destinations older than 2015 | Verification only |
| `rsa` | Reseed signatures, which lack the usual hash prefix, so `ring` refuses them | Public keys only |
| `flate2` | gzip in I2NP and streaming, ZIP of reseed files | |
| `ureq` with rustls | Reseeding | |
| `tokio` | Sockets and timers | |
