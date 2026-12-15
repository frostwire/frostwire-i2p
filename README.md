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
| SAM `STREAM FORWARD` | works | only offline |
| SAM datagrams, 3.2 and later | missing | |
| Traffic for others (transit), floodfill | missing; we publish the capabilities `LUG`, which say so | |
| Post-quantum handshakes, encrypted lease sets, ECDSA P-521 and RSA identities | missing | |
| libtorrent itself against the bridge | not tried yet; tests send its commands | |

Host names that are not `.b32.i2p` come from `hosts.txt` in the data directory, one
`name=destination` per line. There is no subscription to address books.

## Measured

One machine, one evening, few runs; expect others to differ.

| | |
|---|---|
| First tunnels both ways, with a saved NetDB | 1 to 2 s |
| SAM session ready (3 tunnels each way, 3 hops) | 3 to 5 s; 21 s once |
| `.b32.i2p` lookup | 0.4 to 9 s |
| Stream opened | 1.2 to 3.6 s; 9.8 s when the first packet was lost |
| An 82,593-byte page | 4.4 to 5.4 s |
| 1 MiB of random data between two of our own destinations | 7.5 s, 137 KiB/s |
| Tunnel tests that came back | 35 of 37 in a run of 210 s, 24 of 24 in one of 74 s |
| Tunnel builds that succeeded | 14 of 23 and 20 of 26 in the same runs |

`make live` repeats this by hand. It is never part of CI.

## Documents

`docs/ARCHITECTURE.md` (how it fits together), `docs/ENGINEERING.md` (gates and fuzzing),
`DEPENDENCIES.md`, `NOTICE` (what was read and copied from Java I2P), `AGENTS.md`.

MIT License.
