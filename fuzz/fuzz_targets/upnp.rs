// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! What a gateway on the local network answers: searches, HTTP, descriptions and SOAP. The first
//! byte chooses the parser.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::upnp::{
        HttpProgress, Url, control_url, element, fault, http_body, http_progress, location, parse_url,
    };
    let Some((kind, rest)) = data.split_first() else { return };
    let base = Url { host: std::net::Ipv4Addr::new(192, 168, 1, 1), port: 5000, path: "/".into() };
    match kind % 4 {
        0 => drop(location(rest)),
        1 => {
            let _ = http_progress(rest, HttpProgress::Headers);
            drop(http_body(rest));
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                drop(control_url(text, &base));
                let _ = element(text, "NewExternalIPAddress");
                let _ = fault(text);
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(rest) {
                drop(parse_url(text, Some(&base)));
            }
        }
    }
});
