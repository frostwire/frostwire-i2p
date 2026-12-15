# frostwire-i2p

An embeddable I2P router in Rust, FrostWire's port of the Java I2P router. It joins the I2P network
from inside your program and offers a SAM v3 bridge on loopback, which is how libtorrent speaks I2P.

```rust,no_run
use i2p::{Config, Router};

let router = Router::start(Config::new("i2p-data").sam("127.0.0.1:0".parse().unwrap()))?;
while !router.status().tunnels_ready {
    std::thread::sleep(std::time::Duration::from_secs(1));
}
println!("SAM bridge at {:?}", router.sam_address());
router.stop();
# Ok::<(), i2p::Error>(())
```

The API is synchronous; the router owns its threads and ends them in `stop`.

## Status

Experimental. Nobody has reviewed it for anonymity: do not rely on it where that matters.

| Part | State | Seen on the live network (2026-12-15) |
|---|---|---|
| Reseeding (signed su3 over HTTPS) | works | yes |
| NTCP2, outgoing links | works | yes |
| NTCP2, incoming links; SSU2 | missing: we are always "firewalled" | |
| Short ECIES tunnel builds, pools, tests | works | yes |
| NetDB lookups, exploring, publishing | works | yes |
| Ratchet sessions (X25519) | works | handshake and session messages; the Diffie-Hellman ratchet after 16,384 messages only offline |
| Streaming, both directions | works | yes |
| SAM 3.0 and 3.1: `SESSION CREATE` (STREAM), `STREAM CONNECT`, `STREAM ACCEPT`, `NAMING LOOKUP`, `DEST GENERATE` | works | yes, except `DEST GENERATE` |
| SAM `STREAM FORWARD` | works | yes |
| SAM datagrams, 3.2 and later | missing | |
| Traffic for others (transit), floodfill | missing; we publish the capabilities `LUG`, which say so | |
| Post-quantum handshakes, encrypted lease sets, ECDSA P-521 and RSA identities | missing | |
| libtorrent against the bridge: sessions, an I2P tracker, a download from one router to another | works, one peer at a time so far | yes |

Host names that are not `.b32.i2p` come from `hosts.txt` in the data directory, one
`name=destination` per line. There is no subscription to address books.

## Measured

One machine, one evening, few runs; expect others to differ.

| | |
|---|---|
| First start with an empty data directory: reseeded, tunnels both ways | within 5 s (two runs); a first page 8 s after the start |
| First tunnels both ways, with a saved NetDB | 1 to 2 s |
| SAM session ready (3 tunnels each way, 3 hops) | 3 to 8 s; 15 s and 21 s once each |
| `.b32.i2p` lookup | 0.4 to 13 s |
| Stream opened | 0.9 to 4.1 s; 9.8 s and 22 s when packets were lost |
| An 82,593-byte page | 4.4 to 5.4 s |
| 1 MiB of random data between two of our own destinations | 7.5 to 45 s, 23 to 137 KiB/s in six runs |
| libtorrent to libtorrent through two routers, one peer | 4 MiB in 71 s, intact; in another run 7.5 of 16 MiB in 409 s (19 KiB/s) |
| Tunnel tests that came back | 35 of 37 in a run of 210 s, 23 of 23 in one of 114 s |
| Tunnel builds that succeeded | 14 of 23 and 17 of 31 in the same runs |

`make live` repeats most of this by hand. It is never part of CI. `examples/router.rs` keeps a router
with its SAM bridge running for other programs.

## Documents

`docs/ARCHITECTURE.md` (how it fits together), `docs/ENGINEERING.md` (gates and fuzzing),
`DEPENDENCIES.md`, `NOTICE` (what was read and copied from Java I2P), `AGENTS.md`.

MIT License.
