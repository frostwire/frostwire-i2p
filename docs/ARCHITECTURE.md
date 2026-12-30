# Architecture

| Module | Role |
|---|---|
| `router` | Public API. Owns the tokio runtime, the sockets and the clock. |
| `core` | The brain: a state machine without sockets, clocks or tasks. Takes messages, link events and time; returns `Action`s (dial, send, close). `tunnels` keeps the pools, `lookups` searches the NetDB, `client` runs local destinations, `transit` the tunnels of others that we are a hop of. |
| `transport` | NTCP2: `ntcp2` is the handshake and frames without I/O, `link` the socket. SSU2 in `ssu2`, all without I/O: `header` and `blocks` the packet format, `handshake` both sides of it, `session` the data phase, `endpoint` every session of one UDP socket. The driver in `router` owns the socket. |
| `tunnel` | Build records for creators (`build`) and hops (`hop`), AES layers, fragmentation. |
| `upnp` | Asking the home gateway for its address and a forwarded port; parsers without I/O, then the calls. |
| `garlic` | Payload format, one-way messages to routers, tagged answers; `ratchet` holds sessions. |
| `streaming` | Packets, and the state of one stream. |
| `sam`, `handle` | The bridge, and the channel through which tasks reach the core. |
| `netdb`, `reseed`, `data`, `i2np`, `crypto`, `wire`, `encoding` | What they say. |

All but `router`, `data`, `encoding` and the errors are `#[doc(hidden)]`: public for the tests only.

## Decisions

- **One task owns all state.** Links and SAM clients are tasks that send it messages over bounded
  channels. A full link queue drops messages, as a congested network would.
- **We choose our neighbours.** The last hop of an inbound tunnel is always a router that we dialed,
  as most users are behind a firewall. Others can dial us by default through `Config::listen`
  or at a fixed address set with `Config::incoming`. Dialing us does not make them hops.
  Otherwise whoever wanted to sit next to us could simply knock. Inbound tunnels are built first,
  then outbound ones whose answers come back through them.
- **Either transport.** A router with both an NTCP2 and an SSU2 address is dialed over either, at
  random; after a failed dial we take the other one for ten minutes. Both use one port number, so
  that one UPnP request per protocol opens them.
- **SSU2 starts no handshake with strangers.** A router without a token from us gets a Retry with
  one, so a spoofed source address costs us a packet and an entry in a table of 4096 tokens, not a
  handshake. When the table is full, a new token takes the place of the oldest. Tokens are single
  use.
- **Peer tests decide what we publish over UDP.** UPnP saying it forwards the port, or routers
  saying where they see us, is not enough: the SSU2 address carries a host only once a peer test
  found it reachable, or, for an address from UPnP or `Config::incoming`, until a test finds it is
  not. A test that tells nothing changes nothing and runs again a minute later. We test one
  address at a time, and help others only from a public address (capability `B`).
- **Introductions only when a test says firewalled.** We ask for relay tags, and publish
  introducers instead of a host, only after a peer test found the UDP port firewalled: behind a
  symmetric NAT the hole punch would open the wrong port. We introduce others only from a public
  address (capability `C`), for at most 256 routers. Alice asks one introducer, one she has a
  session with if she can; a router that is introduced is never a hop of our tunnels, only a
  router we pass messages to.
- **IPv6 next to IPv4, never instead.** Each transport gets a second socket on the same port, IPv6
  only (`socket2`), so that the IPv4 one stays as it was on every system. A router with both is
  dialed over IPv4; IPv6 serves routers that have nothing else, and peer tests of our IPv6 address,
  which go through a Bob that we reach over IPv6. Our IPv6 address is published, for both
  transports, only once a test finds it reachable: home gateways commonly filter IPv6. Addresses
  without a host say `caps=46` when we use IPv6: Java routers refuse a handshake over IPv6 from a
  router whose addresses say it talks IPv4 only. A session stays in its family, because datagram
  sizes differ (1452 bytes in IPv6, 1472 in IPv4).
- **A type byte is never trusted alone.** Unmasked with the wrong key, a packet's type is random:
  one in 256 matches. Whatever decides which handshake message a packet is also checks the
  version and network bytes, or the connection IDs.
- **Two routers that dial each other at once** both keep the link that the smaller hash dialed. If each
  chose for itself, they could close both. A second link later replaces the first: the other router
  would not dial if it still had it.
- **Strangers get no answer.** A first message that does not prove to know our keys, or that was seen
  before, is met with silence for a random time. Other routers may open three quarters of our links, and none of the last 5%.
- **Hops** have distinct /16 networks, a version that knows short builds, and no capability that
  says overloaded. Routers that served us are preferred; failures make a router rest for longer and
  longer.
- **Links we did not choose stay out of our tunnels.** Links that others dialed, and links that
  their tunnels made us open, are never the last hop of our inbound tunnels: a stranger could ask
  us to be a hop just to sit next to us.
- **Traffic for others** is accepted only while our own tunnels work, within the share and the
  link budget, and every refusal says "bandwidth" (30). A replayed request gets no answer. Cells
  beyond the share are dropped. An outbound endpoint passes messages on as they came, unread.
- **Reachability** starts after the first link, so that a router that never meets anyone opens no
  port. Our own public address wins; otherwise UPnP, whose description must come from the address
  that answered the search, and whose port mapping is removed when the router stops.
- **Inbound tunnels accept messages for us only.** A message that asks to be passed on is dropped:
  it could be used to find out who we are.
- **Backpressure.** A writer holds one permit per byte until it is acknowledged. A reader that falls
  behind makes the stream ask the peer to stop.

## Limits against hostile input

Every table and queue has a constant next to it that bounds it. Compressed data is cut off at a
limit. Parsers may not index, overflow or panic (`#![deny]` at the top of each file), and each has a
fuzz target. If the core panics all the same, the status goes to `Stopped` with an error.
