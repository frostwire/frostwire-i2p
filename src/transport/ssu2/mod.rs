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

use std::collections::HashMap;

use crate::data::Hash;

/// One router, across all its sessions, may use a quarter of a helper table.
fn has_room(total: usize, from_router: usize, limit: usize) -> bool {
    total < limit && from_router < limit / 4
}

/// Count the requester's entries while dropping expired ones.
fn pending_room<T>(
    table: &mut HashMap<u32, T>,
    router: Hash,
    now: u64,
    limit: usize,
    entry: impl Fn(&T) -> (Hash, u64),
) -> bool {
    let mut count = 0usize;
    table.retain(|_, item| {
        let (owner, deadline) = entry(item);
        if deadline <= now {
            return false;
        }
        count = count.saturating_add(usize::from(owner == router));
        true
    });
    has_room(table.len(), count, limit)
}

/// How long Charlie waits for Alice's router info, in milliseconds.
const INFO_FOR: u64 = 3_000;

/// A request from Bob waiting for Alice's router info.
struct Waiting {
    bob: u64,
    bob_hash: Hash,
    alice: Hash,
    data: Vec<u8>,
    deadline: u64,
}

impl Waiting {
    fn enqueue(
        list: &mut Vec<Self>,
        limit: usize,
        context: &peer_test::Context<'_>,
        bob: u64,
        alice: Hash,
        data: Vec<u8>,
    ) {
        let Some((bob_hash, _)) = context.session(bob) else { return };
        let count = list.iter().filter(|request| request.bob_hash == bob_hash).count();
        if has_room(list.len(), count, limit) {
            let deadline = context.now.saturating_add(INFO_FOR);
            list.push(Self { bob, bob_hash, alice, data, deadline });
        }
    }
}
