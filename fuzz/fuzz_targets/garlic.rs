// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Garlic payloads, and ciphertext for routers and sessions.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::garlic::{Payload, open_as_router, open_tagged, ratchet::Sessions};
    if let Ok(payload) = Payload::decode(data) {
        drop(Payload::decode(&payload.encode()).expect("our own encoding"));
    }
    let keys = i2p::crypto::KeyPair::from_secret(&[7; 32]);
    drop(open_as_router(&keys, data));
    drop(open_tagged(&[7; 32], data));
    drop(Sessions::new(keys).decrypt(data, 1_797_336_000_000));
});
