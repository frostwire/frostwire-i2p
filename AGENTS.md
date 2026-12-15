# Working on frostwire-i2p

Read `docs/ARCHITECTURE.md` and `docs/ENGINEERING.md` first, then `skills/live-network.md` before
you touch the real network.

1. `make gates` before every commit. Never commit on red.
2. `core` stays without sockets, clocks and tasks.
3. No `#[cfg(test)]` in `src/`. A parser of network input needs a fuzz target, a crash a test.
4. Everything from the network is hostile: bound it, and never panic on it.
5. A new dependency needs a line in `DEPENDENCIES.md`; code taken from elsewhere one in `NOTICE`.
   Do not copy from other Rust I2P routers.
6. Publish only capabilities we have. Keep the README's status table honest.
7. Never tag, publish or change the repository's visibility unasked.
