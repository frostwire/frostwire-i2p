// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2 packets as they come from the network: a Session Request or Token Request to Bob, and a
//! data packet of a session whose keys the fuzzer knows, so that it reaches the parser behind the
//! authentication. The first byte chooses.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::crypto::{KeyPair, seal};
    use i2p::transport::ssu2::handshake::{DataKeys, DirectionKeys, Responder, connection_id, open_long, unmask_request};
    use i2p::transport::ssu2::header::{DATA, Header, mask_short};
    use i2p::transport::ssu2::session::Session;
    let Some((&choice, rest)) = data.split_first() else { return };
    let intro = [3; 32];
    match choice % 3 {
        0 => {
            let ours = KeyPair::from_secret(&[7; 32]);
            let mut packet = rest.to_vec();
            if connection_id(&mut packet, &intro).is_ok() && unmask_request(&mut packet, &intro).is_ok() {
                let _ = Responder::accept(&ours, &intro, &packet);
            }
        }
        1 => {
            let mut packet = rest.to_vec();
            if connection_id(&mut packet, &intro).is_ok() {
                let _ = open_long(&mut packet, &intro);
            }
        }
        _ => {
            let keys = |n: u8| DirectionKeys { key: [n; 32].into(), k1: intro, k2: [n + 1; 32].into() };
            let at = "192.0.2.1:1".parse().expect("an address");
            let mut session = Session::new(DataKeys { send: keys(5), receive: keys(9) }, 1, at, 0);
            let header = Header::short(DATA, 2, 0, [0; 3]).short_bytes();
            let mut packet = header.to_vec();
            packet.extend_from_slice(&seal(&[9; 32], 0, &header, rest));
            if mask_short(&mut packet, &intro, &[10; 32]).is_ok() && connection_id(&mut packet, &intro).is_ok() {
                let _ = session.receive(&mut packet, at, 1);
                let _ = session.poll(2);
            }
        }
    }
});
