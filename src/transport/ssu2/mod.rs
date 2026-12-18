// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2: I2P's transport over UDP, without the sockets.
//!
//! See <https://i2p.net/en/docs/specs/ssu2/>. `header` protects packet headers, `blocks` reads and
//! writes payloads, `handshake` makes and reads the handshake and the messages outside sessions,
//! `session` runs the data phase: acknowledgements, fragments, retransmission and congestion.

pub mod blocks;
pub mod handshake;
pub mod header;
pub mod session;
