// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Identities, router infos, lease sets and encodings.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else { return };
    match kind % 5 {
        0 => drop(i2p::data::Destination::from_bytes(data)),
        1 => drop(i2p::data::RouterInfo::parse(data)),
        2 => drop(i2p::data::LeaseSet::parse(data, 1_797_336_000)),
        3 => drop(i2p::data::Keys::from_bytes(data)),
        _ => {
            if let Ok(text) = std::str::from_utf8(data) {
                drop(i2p::encoding::base64_decode(text));
                drop(i2p::encoding::base32_decode(text));
                drop(i2p::data::Hash::from_b32(text));
            }
        }
    }
});
