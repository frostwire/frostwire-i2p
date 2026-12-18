// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The blocks of an SSU2 payload. What reads must write back and read again the same, and what
//! peer test and relay blocks say must read without a panic.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::transport::ssu2::blocks::{Block, read, write};
    use i2p::transport::ssu2::peer_test::parse;
    use i2p::transport::ssu2::relay::{parse_request, parse_response};
    if let Ok(blocks) = read(data) {
        let again = read(&write(&blocks)).expect("written blocks read back");
        assert_eq!(again, blocks);
        for block in &blocks {
            match block {
                Block::PeerTest { data, .. } => {
                    assert!(parse(data).is_none_or(|parsed| parsed.signed <= data.len()));
                }
                Block::RelayRequest(data) | Block::RelayIntro { data, .. } => {
                    assert!(parse_request(data).is_none_or(|request| request.signed <= data.len()));
                }
                Block::RelayResponse { code, data } => {
                    let response = parse_response(data, *code == 0);
                    assert!(response.is_none_or(|response| response.signed <= data.len()));
                }
                _ => {}
            }
        }
    }
});
