# frostwire-i2p

An embeddable I2P router in Rust, FrostWire's port of the Java I2P router. It joins the I2P network
from inside your program and offers a SAM v3 bridge on loopback, which is how libtorrent speaks I2P.

```sh
cargo add frostwire-i2p
```

The library is called `i2p`. [Manual and API](https://docs.frostwire.com/i2p/latest/i2p/index.html)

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

## What it is for

It is a router for all of I2P, not only for torrents: any program that speaks SAM v3 can open and
accept streams and send datagrams through it, and there are optional HTTP and SOCKS5 proxies for
`.i2p` sites. It has no address book subscriptions, no web console and no outproxy.

The router carries the traffic. What a torrent client does with it is up to the client. With
libtorrent, which FrostWire uses:

| Over I2P | Router | libtorrent |
|---|---|---|
| HTTP trackers | ready | works |
| Peer exchange (PEX) | ready | works, as `i2p_pex` |
| UDP trackers | carries their datagrams, not tried with a tracker yet | missing: [#8006](https://github.com/arvidn/libtorrent/issues/8006) |
| DHT | carries its datagrams, not tried with a DHT yet | missing. [#9483](https://github.com/arvidn/libtorrent/pull/9483) prepares it and UDP trackers |

## Status

Experimental. Nobody has reviewed it for anonymity: do not rely on it where that matters.

| Part | State | Seen on the live network (2026-12-15) |
|---|---|---|
| Reseeding (signed su3 over HTTPS) | works | yes |
| NTCP2, outgoing links | works | yes |
| NTCP2, incoming links | on: listens once in contact, publishes its own address if public, else asks the gateway with UPnP to forward the port; `Config::incoming` for a known address | yes, on a server with a public address: routers of the network dial it. UPnP: only against a gateway written from the specification |
| SSU2, outgoing sessions: tokens, handshake, acknowledgements, fragments, retransmission, congestion window, path validation | works; a router that has both transports is dialed over either at random | yes: 9 of 12 links in a 4-minute run, with tunnels built and tested over them (2026-12-18) |
| SSU2, incoming sessions | on, on the NTCP2 port, published with it | yes, on the same server |
| SSU2 peer testing, in all three roles | works: the router asks others whether they reach its UDP port, every 20 minutes, and reports the result in `Status::udp_reachability`. Observed addresses need a successful test. A configured or mapped IPv4 port stays advertised until a test finds it unreachable. Inconclusive tests preserve the previous decision for that address. The router helps others test theirs when reachable | as Alice, yes: from home behind CGNAT, routers of the network ran the test within 30 s, Charlie's message 7 came back with the address it saw, and the result was firewalled, which is right there (2026-12-18). As Bob and Charlie: tested in memory only, with firewalls and symmetric NATs written into the test |
| SSU2 relays and introducers, in all three roles | works: a router that peer tests find firewalled asks up to three routers for relay tags and publishes them as introducers; it reaches firewalled routers through theirs, with hole punching; and it introduces others when it can be reached (capability `C`) | partly: behind a carrier-grade NAT the router had three introducers within seconds of a peer test finding it firewalled, and kept them for the rest of a ten-minute run; nobody dialed us through them in that time, and introductions in the other two roles were tested in memory only |
| IPv6, both transports | works when the computer has a public IPv6 address (`Config::ipv6`, on by default): a second socket for each transport on the same port, routers reached only over IPv6 become dialable and hops, peer tests run over IPv6 in all three roles (`Status::ipv6_reachability`), and the IPv6 address is published only once a test finds it reachable. Introductions stay in IPv4 | partly: sessions over IPv6 with Java routers, and a peer test through them that found a home gateway's IPv6 firewall closed, which is right; never yet reachable, so never published |
| Short ECIES tunnel builds, pools, tests | works | yes |
| NetDB lookups, exploring, publishing | works | yes |
| Ratchet sessions (X25519) | works | handshake and session messages; the Diffie-Hellman ratchet after 16,384 messages only offline |
| Streaming, both directions | works | yes |
| SAM 3.0 and 3.1: `SESSION CREATE` (STREAM), `STREAM CONNECT`, `STREAM ACCEPT`, `NAMING LOOKUP`, `DEST GENERATE` | works | yes, except `DEST GENERATE` |
| SAM `STREAM FORWARD` | works | yes |
| I2CP | one session per connection, signed LeaseSet2 with X25519, fast and queued receive | in-memory only |
| HTTP GET, HEAD, CONNECT and SOCKS5 CONNECT | optional loopback proxies, .i2p only | no |
| SAM Datagram1, RAW, optional UDP and 3.2 stream ports | tested over loopback and in-memory tunnels | no |
| SAM 3.3: `SESSION CREATE` (PRIMARY, MASTER), `SESSION ADD`, `SESSION REMOVE` | tested over loopback and in-memory tunnels | no |
| Traffic for others (transit): middle hop, inbound gateway, outbound endpoint, within `Config::share` (64 KiB/s unless set) | tested in both directions with Emissary 0.4.0 in memory | yes: a class P router on a public server is picked by others, accepts their tunnels and carries their traffic |
| Floodfill | missing | |
| Post-quantum handshakes, encrypted lease sets, ECDSA P-521 and RSA identities | missing | |
| libtorrent against the bridge: sessions, an I2P tracker, a download from one router to another | works | yes, and a download from a swarm of strangers |

Host names that are not `.b32.i2p` come from `hosts.txt` in the data directory, one
`name=destination` per line. There is no subscription to address books.

## Production readiness

Not ready. Each item needs the evidence named here before it is checked.

| | Item | Evidence so far |
|---|---|---|
| [ ] | Transfers finish reliably | 16 MiB between two libtorrent sessions, limit 500 s: 9 of 9 with the newest build, 5 of 9 with the first one at the same time (2026-12-15). Nine are too few to call it reliable, and the slowest took 466 s. |
| [x] | Others can connect to us | A router on a public server is dialed by routers of the live network over both NTCP2 and SSU2. Forwarding a port with UPnP was tested only against a gateway on loopback: the home we test from shares its IPv4 address with others (CGNAT). On by default since 2026-12-18; everything measured below ran going out only. |
| [x] | We carry traffic for others | The same router accepts tunnels of others and carries their traffic. Every role, refusals, replays, the share and expiry are also tested in memory. A new router waits for this: others pick routers they have known for a while. |
| [x] | Runs for hours | Twice 4 hours, 358 of 358 files of 4 MiB intact. With commit `527c887` (2026-12-16): 191 files, median 54 s, 95% within 140 s, slowest 413 s because one router was suspended for 5 minutes; that file was complete 30 s after the router resumed. At most 20.7 MB of memory, 4 threads and 36 open files, none of them growing steadily. The router on the public server has run for 13.5 hours at a time (2026-12-21). Not tried: days. |
| [ ] | A real swarm: many peers, other people's routers | Downloading works: the I2P project's update torrent (21.6 MB) arrived from strangers in 5 of 5 runs, in 121 to 254 s, from 3 or 4 peers most of the time and at most 13. Uploading to strangers is unproven: in nine hours of seeding it (2026-12-16) only our own test clients are known to have taken anything. Many torrents at once: 19 of them, 14 to 22 MB each, in three rounds over 8 hours (2026-12-16, commit `65cba73`): 57 of 57 complete, a round took 19 to 34 minutes, with at most 45 MB of memory, 5 threads and 231 open files. Commit `0e96a26`: 19 of 19 in 21 minutes. |
| [x] | macOS and Windows | All 80 tests and 41 doc examples pass on both (CI run 49700218029 of `fd96e2e`, 2026-12-15). macOS is also where the live measurements were made; on Windows nothing has run on the live network yet. Every push tests both. |

## Measured

One machine, one evening, few runs; expect others to differ.

| | |
|---|---|
| First start with an empty data directory: reseeded, tunnels both ways | within 5 s (two runs); a first page 8 s after the start |
| First tunnels both ways, with a saved NetDB | 1 to 2 s |
| SAM session ready (3 tunnels each way, 3 hops) | median 4 s; 5 of 104 starts took 12 to 19 s |
| `.b32.i2p` lookup | 0.4 to 13 s |
| Stream opened | 0.9 to 4.1 s; 9.8 s and 22 s when packets were lost |
| An 82,593-byte page | 4.4 to 5.4 s |
| 1 MiB of random data between two of our own destinations | 7.5 to 45 s, 23 to 137 KiB/s in six runs |
| libtorrent to libtorrent through two routers, one peer | 16 MiB at a median of 79 KiB/s in 9 runs (37 to 109); 38 KiB/s in 9 runs of the first build at the same time (10 to 51, four of them not finished after 500 s) |
| A 21.6 MB torrent from a swarm of strangers, from the magnet link to the last byte | 121, 127, 163, 238 and 254 s; at most 440 KB/s |
| Interoperability with I2PSnark (Java I2P 2.14.1, a router of its own), 8 MiB of random data, one peer, same SHA-256 on both sides (2026-12-16, commit `a8f1494`) | I2PSnark downloaded it from libtorrent through our router in 224 and 237 s from adding the torrent, about three minutes of which were transfer. The other way took 150 s; a second download was at 37% when stopped after 190 s. I2PSnark's default upload limit of 25 KB/s had to be raised: above it, it chokes everyone for minutes |
| Java streams dialling a seeder behind our router, one after another, 128 KiB checked each (2026-12-16) | 46 of 46 answered. All data of the 37 complete ones was acknowledged; the dialler cut off the other 9. Earlier that day, 2 of 20 did not find our lease set, for reasons we do not know |
| 2 MiB from a Java sender to commits `a8f1494` and `bedeb08` at the same time, six rounds (2026-12-16) | 51 to 79 KiB/s, against 10 to 33 before late packets stopped being reported as missing |
| The same 21.6 MB torrent from strangers, with a router just started (2026-12-16) | 87 to 131 s in 4 runs; 67 to 86 s in 4 runs with a router that was already running |
| Tunnel tests that came back | 35 of 37 in a run of 210 s, 23 of 23 in one of 114 s |
| Tunnel builds that succeeded | 14 of 23 and 17 of 31 in the same runs |

`make live` repeats most of this by hand. It is never part of CI. `examples/router.rs` keeps a router
with its SAM bridge running for other programs.

## Documents

`docs/ARCHITECTURE.md` (how it fits together), `docs/TRANSIT.md` (running a router that carries
tunnels for others), `docs/ENGINEERING.md` (gates and fuzzing),
`DEPENDENCIES.md`, `NOTICE` (what was read and copied from Java I2P), `AGENTS.md`.

MIT License.
