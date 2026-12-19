// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SAM commands.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = i2p::sam::datagram::verify(data);
    drop(i2p::sam::i2cp::config(data, 0));
    drop(i2p::sam::i2cp::keys(data, 0));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(i2p::sam::Line::parse(text));
        drop(i2p::sam::proxy::http(text));
    }
});
