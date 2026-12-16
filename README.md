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
| NTCP2, incoming links (`Config::incoming`) | off unless you give it a public address that leads to it; it opens no port at the gateway | no: tested on loopback only, never by a router on the live network |
| SSU2, IPv6 | missing | |
| Short ECIES tunnel builds, pools, tests | works | yes |
| NetDB lookups, exploring, publishing | works | yes |
| Ratchet sessions (X25519) | works | handshake and session messages; the Diffie-Hellman ratchet after 16,384 messages only offline |
| Streaming, both directions | works | yes |
| SAM 3.0 and 3.1: `SESSION CREATE` (STREAM), `STREAM CONNECT`, `STREAM ACCEPT`, `NAMING LOOKUP`, `DEST GENERATE` | works | yes, except `DEST GENERATE` |
| SAM `STREAM FORWARD` | works | yes |
| SAM datagrams, 3.2 and later | missing | |
| Traffic for others (transit), floodfill | missing; we publish the capability `G`, which says so | |
| Post-quantum handshakes, encrypted lease sets, ECDSA P-521 and RSA identities | missing | |
| libtorrent against the bridge: sessions, an I2P tracker, a download from one router to another | works | yes, and a download from a swarm of strangers |

Host names that are not `.b32.i2p` come from `hosts.txt` in the data directory, one
`name=destination` per line. There is no subscription to address books.

## Production readiness

Not ready. Each item needs the evidence named here before it is checked.

| | Item | Evidence so far |
|---|---|---|
| [ ] | Transfers finish reliably | 16 MiB between two libtorrent sessions, limit 500 s: 9 of 9 with the newest build, 5 of 9 with the first one at the same time (2026-12-15). Nine are too few to call it reliable, and the slowest took 466 s. |
| [ ] | Others can connect to us | Tested on loopback only, with real sockets, strangers and crossing links included; never by a router on the live network. It stays open because the computer we test on shares its IPv4 address with others (CGNAT), so no port can be forwarded to it. The setting is off by default, and going out only is the main case: everything measured below ran that way. |
| [ ] | Runs for hours | 4 hours with commit `d8698f4`: 167 of 167 files of 4 MiB intact, median 58 s, slowest 792 s across two network outages. At most 22.5 MB of memory. Back within about 20 s after one router was suspended for 5 minutes. A run of 4 hours with the newest router code is under way. |
| [ ] | A real swarm: many peers, other people's routers | Downloading works: the I2P project's update torrent (21.6 MB) arrived from strangers in 5 of 5 runs, in 121 to 254 s, from 3 or 4 peers most of the time and at most 13. Uploading to strangers is unproven: we seeded it for 30 minutes and nobody needed it. Not tried: many torrents at once. |
| [x] | macOS and Windows | All 80 tests and 41 doc examples pass on both (CI run 49700218029 of `fd96e2e`, 2026-12-15). macOS is also where the live measurements were made; on Windows nothing has run on the live network yet. Pushes test Linux only, so start the CI workflow by hand before a release. |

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
| libtorrent to libtorrent through two routers, one peer | 16 MiB at a median of 79 KiB/s in 9 runs (37 to 109); 38 KiB/s in 9 runs of the first build at the same time (10 to 51, four of them not finished after 500 s) |
| A 21.6 MB torrent from a swarm of strangers, from the magnet link to the last byte | 121, 127, 163, 238 and 254 s; at most 440 KB/s |
| Tunnel tests that came back | 35 of 37 in a run of 210 s, 23 of 23 in one of 114 s |
| Tunnel builds that succeeded | 14 of 23 and 17 of 31 in the same runs |

`make live` repeats most of this by hand. It is never part of CI. `examples/router.rs` keeps a router
with its SAM bridge running for other programs.

## Documents

`docs/ARCHITECTURE.md` (how it fits together), `docs/ENGINEERING.md` (gates and fuzzing),
`DEPENDENCIES.md`, `NOTICE` (what was read and copied from Java I2P), `AGENTS.md`.

MIT License.
