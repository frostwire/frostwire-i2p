// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Data messages and streaming packets, handed to a stream.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::data::Keys;
    use i2p::streaming::{packet::Packet, stream::Stream, unwrap};
    drop(unwrap(data));
    let mut stream = Stream::accept(Keys::destination(), Keys::destination().public().clone(), 0);
    stream.write(&[1; 9000]);
    // Two-byte lengths cut the input into packets.
    let mut rest = data;
    let mut now = 0;
    while let Some((len, after)) = rest.split_first_chunk::<2>() {
        let (raw, after) = after.split_at(after.len().min(usize::from(u16::from_be_bytes(*len))));
        rest = after;
        now += 400;
        if let Ok(packet) = Packet::decode(raw, 1_797_336_000) {
            drop(Packet::decode(&packet.encode(None), 1_797_336_000));
            stream.receive(packet, now);
        }
        stream.poll(now);
    }
});
