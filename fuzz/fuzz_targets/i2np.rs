// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! I2NP messages with both headers; what parses must encode to itself.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::i2np::{Body, Entry, Message, unpack_router};
    drop(Message::from_standard(data));
    let Ok(message) = Message::from_short(data) else { return };
    if let Body::Store(store) = &message.body
        && let Entry::Router(packed) = &store.entry
    {
        drop(unpack_router(packed));
    }
    let once = message.to_short();
    let again = Message::from_short(&once).expect("our own encoding").to_short();
    assert_eq!(once, again);
});
