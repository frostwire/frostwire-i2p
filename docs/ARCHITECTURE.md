# Architecture

| Module | Role |
|---|---|
| `router` | Public API. Owns the tokio runtime, the sockets and the clock. |
| `core` | The brain: a state machine without sockets, clocks or tasks. Takes messages, link events and time; returns `Action`s (dial, send, close). `tunnels` keeps the pools, `lookups` searches the NetDB, `client` runs local destinations. |
| `transport` | NTCP2: `ntcp2` is the handshake and frames without I/O, `link` the socket. |
| `tunnel` | Build records, AES layers, fragmentation. |
| `garlic` | Payload format, one-way messages to routers, tagged answers; `ratchet` holds sessions. |
| `streaming` | Packets, and the state of one stream. |
| `sam`, `handle` | The bridge, and the channel through which tasks reach the core. |
| `netdb`, `reseed`, `data`, `i2np`, `crypto`, `wire`, `encoding` | What they say. |

All but `router`, `data`, `encoding` and the errors are `#[doc(hidden)]`: public for the tests only.

## Decisions

- **One task owns all state.** Links and SAM clients are tasks that send it messages over bounded
  channels. A full link queue drops messages, as a congested network would.
- **Always firewalled.** Nobody can dial us, so the last hop of an inbound tunnel is always a router
  we already have a link to. Inbound tunnels are built first, then outbound ones whose answers come
  back through them.
- **Hops** have distinct /16 networks, a version that knows short builds, and no capability that
  says overloaded. Routers that served us are preferred; failures make a router rest for longer and
  longer.
- **Inbound tunnels accept messages for us only.** A message that asks to be passed on is dropped:
  it could be used to find out who we are.
- **Backpressure.** A writer holds one permit per byte until it is acknowledged. A reader that falls
  behind makes the stream ask the peer to stop.

## Limits against hostile input

Every table and queue has a constant next to it that bounds it. Compressed data is cut off at a
limit. Parsers may not index, overflow or panic (`#![deny]` at the top of each file), and each has a
fuzz target. If the core panics all the same, the status goes to `Stopped` with an error.
