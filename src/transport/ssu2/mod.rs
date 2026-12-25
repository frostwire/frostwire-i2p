// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2: I2P's transport over UDP, without the sockets.
//!
//! See <https://i2p.net/en/docs/specs/ssu2/>. `header` protects packet headers, `blocks` reads and
//! writes payloads, `handshake` makes and reads the handshake and the messages outside sessions,
//! `session` runs the data phase: acknowledgements, fragments, retransmission and congestion;
//! `sessions` knows which of them have something to do;
//! `peer_test` finds out whether others reach us, `relay` introduces routers that nobody can dial,
//! and `endpoint` holds every session and handshake of one UDP socket.

pub mod blocks;
pub mod endpoint;
pub mod handshake;
pub mod header;
pub mod peer_test;
pub mod relay;
pub mod session;
pub mod sessions;
