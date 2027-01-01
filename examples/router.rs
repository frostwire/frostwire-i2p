// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Runs a router with a SAM bridge for other programs, such as BitTorrent clients, until standard
//! input ends (Ctrl-D). Prints a line about it now and then.
//!
//! `cargo run --release --example router -- DATA_DIR [SAM_ADDRESS [LISTEN PUBLIC]]`; the address is
//! 127.0.0.1:7656 unless given. LISTEN and PUBLIC are for [`Config::incoming`].
//! With `I2P_TRACE=FILE` it writes one line per destination, stream and tunnel every second,
//! prefixed by the time in milliseconds. See `Core::trace`, `Stream::trace` and `Tunnels::trace`.
//! With `I2P_SHARE=KIB` it shares that many KiB/s with tunnels of others ([`Config::share`]): 257
//! or more makes it a P-class router, which others build through most. See `docs/TRANSIT.md`.

use std::io::{Read as _, Write as _};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use i2p::{Config, Router, Status};

/// How often to print.
const PACE: Duration = Duration::from_secs(10);

/// How to help, shown with the usage and at the start.
const SUPPORT: &str = "Support development: https://www.frostwire.com/give";

/// One line for people.
fn describe(s: &Status) -> String {
    format!(
        "{:>6} s {:?} ready={} links={} ssu2={} idle={}s accepted={} (ntcp2 {}, ssu2 {}) routers={} floodfills={} stores={}/{} clock={}ms tunnels={}/{} built={}/{} granted={} retried={} tests={}/{} destinations={} streams={} received={} sent={} public={} udp={} ipv6={} transit={} ({} accepted, {} refused, {} build responses queued, {} tunnels used, {} forwarding failures: {} builds, {} no room, {} unknown, {} not found, {} unreachable, {} link failed, {} queue full, {} bytes) {}",
        s.uptime.as_secs(),
        s.state,
        s.tunnels_ready,
        s.peers,
        s.ssu2_links,
        s.link_idle.as_secs(),
        s.links_accepted,
        s.ntcp2_links_accepted,
        s.ssu2_links_accepted,
        s.known_routers,
        s.floodfills,
        s.router_info_stores_confirmed,
        s.router_info_stores_sent,
        i2p::clock::SHARED.offset_ms(),
        s.inbound_tunnels,
        s.outbound_tunnels,
        s.builds_succeeded,
        s.builds_sent,
        s.hops_granted_bandwidth,
        s.dials_retried,
        s.tests_passed,
        s.tests_passed + s.tests_failed,
        s.destinations,
        s.streams,
        s.bytes_received,
        s.bytes_sent,
        s.public_address.map_or_else(|| "none".to_owned(), |at| at.to_string()),
        s.udp_reachability.map_or_else(|| "untested".to_owned(), |reach| format!("{reach:?}")),
        s.ipv6_reachability.map_or_else(|| "untested".to_owned(), |reach| format!("{reach:?}")),
        s.transit_tunnels,
        s.transit_accepted,
        s.transit_refused,
        s.transit_builds_queued,
        s.transit_tunnels_used,
        s.transit_forward_failures,
        s.transit_failures.builds,
        s.transit_failures.no_room,
        s.transit_failures.unknown,
        s.transit_failures.not_found,
        s.transit_failures.unreachable,
        s.transit_failures.link_failed,
        s.transit_failures.queue_full,
        s.transit_bytes,
        s.last_error.as_deref().unwrap_or_default()
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let Some(data_dir) = args.next() else {
        eprintln!("usage: router DATA_DIR [SAM_ADDRESS]\n\n{SUPPORT}");
        std::process::exit(2);
    };
    let at = args.next().unwrap_or_else(|| "127.0.0.1:7656".to_owned()).parse()?;
    let mut config = Config::new(data_dir).sam(at);
    if let Some(share) = std::env::var("I2P_SHARE").ok().and_then(|share| share.parse().ok()) {
        config = config.share(share);
    }
    if let (Some(listen), Some(public)) = (args.next(), args.next()) {
        config = config.incoming(listen.parse()?, public.parse()?);
    }
    let router = Router::start(config)?;
    println!("SAM bridge at {at}; close standard input to stop\n{SUPPORT}");

    let (closed, input_closed) = channel();
    std::thread::spawn(move || {
        let _ = std::io::stdin().read_to_end(&mut Vec::new());
        let _ = closed.send(());
    });
    let mut trace = std::env::var_os("I2P_TRACE").map(std::fs::File::create).transpose()?;
    let pace = if trace.is_some() { Duration::from_secs(1) } else { PACE };
    let mut printed = Instant::now();
    while let Err(RecvTimeoutError::Timeout) = input_closed.recv_timeout(pace) {
        if let Some(file) = &mut trace {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
            for line in router.trace() {
                writeln!(file, "{now},{line}")?;
            }
        }
        if printed.elapsed() >= PACE {
            printed = Instant::now();
            println!("{}", describe(&router.status()));
        }
    }
    router.stop();
    println!("stopped");
    Ok(())
}
