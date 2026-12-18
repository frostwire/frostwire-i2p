// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The blocks of an SSU2 payload. What reads must write back and read again the same.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::transport::ssu2::blocks::{read, write};
    if let Ok(blocks) = read(data) {
        let again = read(&write(&blocks)).expect("written blocks read back");
        assert_eq!(again, blocks);
    }
});
