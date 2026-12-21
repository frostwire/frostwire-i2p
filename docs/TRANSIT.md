# Running a router that carries tunnels for others

I2P works because routers carry each other's tunnels. A router that only builds its own tunnels uses
the network; a router that also carries transit tunnels gives back. This document says how to run
frostwire-i2p so that the rest of the network finds it, trusts it and builds through it, and how to
tell from `Status` whether that is happening. Most of it follows advice from zzz, the maintainer of
Java I2P, in [issue #1](https://github.com/frostwire/frostwire-i2p/issues/1).

## Checklist

1. **Keep the data directory.** `Config::new(dir)` keeps the router identity (`router.keys`), the port
   (`port`), the NetDB (`netdb.dat`) and what each router did for us (`netdb.profiles`) there. Other
   routers remember a router by its identity, so a new identity on every start means starting from
   zero every time. Never point two running routers at one directory.

2. **Stay up.** Routers pick hops among those they have seen for a while, and our RouterInfo reaches
   the floodfills only after a publication round (every 30 minutes, four confirmations wanted).
   Expect transit to start within an hour and to grow over days, not minutes.

3. **Be reachable over both transports.** Forward the same port for TCP (NTCP2) and UDP (SSU2), or
   let `Config::upnp` do it. Check `Status::ntcp2_links_accepted` and `Status::ssu2_links_accepted`:
   a reachable router gets both. If only one grows, the firewall or gateway passes only that
   protocol. `Status::udp_reachability` gives the peer tests' verdict on the UDP side.

4. **Share enough bandwidth.** `Config::share` (KiB/s) sets both what transit may use and the
   bandwidth class we publish, which builders use to choose hops:

   | Share (KiB/s) | Class | Notes |
   |---|---|---|
   | under 12 | K | takes part in no transit tunnel, and says so with `E` |
   | 12 to 48 | L | |
   | 49 to 64 | M | the default, 64, for apps that embed the router |
   | 65 to 128 | N | |
   | 129 to 256 | O | |
   | 257 to 2000 | P | what a dedicated transit router should publish |
   | over 2000 | X | |

   The share also scales how many links the router keeps (50 per transport times the class factor,
   as Java I2P) and how many transit tunnels it accepts. Raise `Config::transit_limit` (1000 by
   default) only if the machine has memory to spare.

   Near the link limit the router behaves as Java I2P does, so that it stays under it rather
   than at it:
   - Idle links stay up to 11 minutes while a third of the limit or fewer are open; past that
     the time shrinks to 2 minutes (`Status::link_idle`).
   - A link that brought hardly anything but a build request we refused or dropped, or that we
     opened only to store our router info, closes after 10 idle seconds.
   - Other routers may not open the last 5% of the links: they are for the next hops of the
     tunnels we carry.
   - Past 81% of the links, it joins no tunnel whose next hop it has no link to; past 96%, a
     refusal to such a next hop is dropped rather than sent.
   - Past 93% of the links, the router publishes `D` in its caps, so that Java routers prefer
     others for their tunnels. Like Java, it publishes a change of congestion letter at most
     every 30 minutes.

5. **Keep the clock right.** Handshakes fail when clocks differ by more than a minute. The router
   corrects itself from the routers it dials (`i2p::clock::SHARED.offset_ms()` says by how much),
   but a computer synchronized with NTP never needs it.

## Reading `Status`

| Field | What a healthy transit router shows |
|---|---|
| `known_routers`, `floodfills` | grow to a few thousand and a few hundred within the first hour; the router keeps exploring until it knows 3000 |
| `router_info_stores_sent`, `router_info_stores_confirmed` | confirmed grows by about four every 30 minutes; if sent grows and confirmed does not, our stores do not reach the floodfills |
| `links_accepted`, `ntcp2_links_accepted`, `ssu2_links_accepted` | all grow; zero means nobody can dial us |
| `transit_accepted`, `transit_refused` | accepted grows; refusals are normal when busy or when one router asks for too many of our tunnels |
| `transit_tunnels`, `transit_limit` | tunnels we carry now, against the limit |
| `transit_tunnels_used`, `transit_bytes` | tunnels that carried data, and the bytes charged to the share |
| `transit_dropped`, `transit_forward_failures` | stay small next to the rest |

We publish congestion as Java I2P does: `D` above 80% of the transit limit, `E` above 90% (or with
no share), so builders go elsewhere before we must refuse.

## Trying it

```sh
I2P_SHARE=300 cargo run --release --example router -- /var/lib/i2p-transit 127.0.0.1:7656
```

The example prints a line now and then with the counters above: `stores=confirmed/sent` and
`clock=` the correction in milliseconds among them. For a router behind a forwarded
port, add the listen and public addresses: `... -- DIR 127.0.0.1:7656 0.0.0.0:PORT PUBLIC_IP:PORT`.
