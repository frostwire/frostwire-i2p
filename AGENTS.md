# Working on frostwire-i2p

Read `docs/ARCHITECTURE.md` and `docs/ENGINEERING.md` first, then `skills/live-network.md` before
you touch the real network.

1. `make gates` before every commit. Never commit on red.
2. `core` stays without sockets, clocks and tasks.
3. No `#[cfg(test)]` in `src/`. A parser of network input needs a fuzz target, a crash a test.
4. Everything from the network is hostile: bound it, and never panic on it.
5. A new dependency needs a line in `DEPENDENCIES.md`; code taken from elsewhere one in `NOTICE`.
   Do not copy from other Rust I2P routers.
   The crate stays MIT: never port from a GPL file of Java I2P, not even one inside a public domain
   package. Check the header of each file before you read it; write such a part from the
   specifications, and if they are not enough, stop and ask.
6. Publish only capabilities we have. Keep the README's status table honest.
7. The docs are the manual: the crate page in `src/lib.rs` describes what works today. Change it with
   the behaviour. Examples run unless they need the network; only those are `no_run`.
8. Never tag, publish or change the repository's visibility unasked.
9. Release only with `make release VERSION=X.Y.Z` (the plan) and then `GO=1`, never step by step by
   hand: it publishes the crate, tags, creates the GitHub release and blog post, builds docs.frostwire.com, updates
   the frostwire.com downloads page and verifies each one live. Before it: dated changelog section,
   Cargo.toml and the `src/lib.rs` install snippet bumped, `releases/X.Y.Z.md` written, pushed to master.
