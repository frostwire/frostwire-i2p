// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! First contact, by hand: reseeds (or reads a saved reseed file) and shakes hands with a few routers.
#![allow(clippy::unwrap_used)]
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use i2p::crypto::KeyPair;
use i2p::data::{Address, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::transport::{link, ntcp2};

fn now_ms() -> u64 {
    u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

#[tokio::main]
async fn main() {
    let cache = std::path::PathBuf::from(std::env::args().nth(1).expect("usage: probe CACHE_DIR"));
    std::fs::create_dir_all(&cache).unwrap();
    let mut infos: Vec<RouterInfo> = std::fs::read_dir(&cache)
        .unwrap()
        .filter_map(|entry| RouterInfo::parse(&std::fs::read(entry.unwrap().path()).ok()?).ok())
        .collect();
    if infos.len() < 50 {
        infos = i2p::reseed::reseed(100, 3, now_ms() / 1000, |line| println!("{line}")).unwrap();
        for info in &infos {
            std::fs::write(cache.join(i2p::encoding::base32_encode(&info.hash().0)), info.as_bytes())
                .unwrap();
        }
    }
    let mut versions = std::collections::BTreeMap::<_, usize>::new();
    for info in &infos {
        *versions.entry(info.version()).or_default() += 1;
    }
    println!(
        "{} routers, {} floodfill, {} dialable over NTCP2; versions {versions:?}",
        infos.len(),
        infos.iter().filter(|info| info.is_floodfill()).count(),
        infos.iter().filter(|info| info.ntcp2().is_some()).count()
    );
    let keys = Keys::router();
    let transport = KeyPair::generate();
    let options = Mapping::of(&[("caps", "LUG"), ("netId", "2"), ("router.version", "0.9.71")]);
    let address = Address {
        cost: 14,
        style: "NTCP2".into(),
        options: Mapping::of(&[("s", &base64_encode(transport.public())), ("v", "2")]),
    };
    let ours = RouterInfo::create(&keys, now_ms(), &[address], &options).unwrap();
    for info in infos.iter().filter(|info| info.ntcp2().is_some()).take(12) {
        let address = info.ntcp2().unwrap();
        let peer = ntcp2::Peer {
            hash: info.hash(),
            static_key: address.static_key().unwrap(),
            iv: address.iv().unwrap(),
        };
        let started = Instant::now();
        let clock = || u32::try_from(now_ms() / 1000).unwrap();
        match link::dial(address.socket().unwrap(), &peer, &transport, &ours, clock).await {
            Ok((mut reader, _writer, skew)) => {
                let took = started.elapsed();
                let first = tokio::time::timeout(std::time::Duration::from_secs(5), reader.next()).await;
                println!(
                    "{:?} {:?} up in {took:?}, skew {skew}; first frame {first:?}",
                    info.hash(),
                    info.version()
                );
            }
            Err(error) => println!("{:?} {:?}: {error}", info.hash(), info.version()),
        }
    }
}
