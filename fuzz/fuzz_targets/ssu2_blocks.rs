// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The blocks of an SSU2 payload. What reads must write back and read again the same, and what a
//! Peer Test block says must read without a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::transport::ssu2::blocks::{Block, read, write};
    use i2p::transport::ssu2::peer_test::parse;
    if let Ok(blocks) = read(data) {
        let again = read(&write(&blocks)).expect("written blocks read back");
        assert_eq!(again, blocks);
        for block in &blocks {
            if let Block::PeerTest { data, .. } = block
                && let Some(parsed) = parse(data)
            {
                assert!(parsed.signed <= data.len());
            }
        }
    }
});
