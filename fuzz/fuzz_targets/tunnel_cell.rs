// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Tunnel cells with a good checksum and hostile contents.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::tunnel::gateway::Assembler;
    let mut assembler = Assembler::default();
    for (at, body) in data.chunks(1003).enumerate() {
        let mut cell = [1; 1024];
        let start = 1024 - body.len();
        cell[start - 1] = 0;
        cell[start..].copy_from_slice(body);
        let checksum = i2p::crypto::sha256(&[body, &cell[..16]]);
        cell[16..20].copy_from_slice(&checksum[..4]);
        drop(assembler.push(&cell, at as u64));
    }
});
