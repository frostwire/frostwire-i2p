// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Milestone check, by hand: joins the real network and fetches a page from an eepsite through
//! the SAM bridge, printing what it measures. Never run by CI.
//!
//! `cargo run --release --example live -- DATA_DIR [HOST ...]`; a host is a `.b32.i2p` name or one
//! that `DATA_DIR/hosts.txt` lists. Without hosts it only watches the tunnels for five minutes.
#![allow(clippy::unwrap_used, clippy::cast_precision_loss)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use i2p::{Config, Router};

/// Opens a connection to the bridge and says hello.
fn sam(at: SocketAddr) -> BufReader<TcpStream> {
    let mut sam = BufReader::new(TcpStream::connect(at).unwrap());
    let hello = ask(&mut sam, "HELLO VERSION MIN=3.1 MAX=3.1");
    assert!(hello.contains("RESULT=OK"), "{hello}");
    sam
}

/// Sends a command and returns the reply.
fn ask(sam: &mut BufReader<TcpStream>, command: &str) -> String {
    sam.get_mut().write_all(format!("{command}\n").as_bytes()).unwrap();
    let mut reply = String::new();
    sam.read_line(&mut reply).unwrap();
    reply.trim_end().to_owned()
}

/// The start of a reply, without the long keys.
fn short(reply: &str) -> &str {
    reply.get(..110).unwrap_or(reply)
}

/// Prints one line about the router.
fn show(router: &Router, started: Instant) {
    let s = router.status();
    println!(
        "{:>4} s  {:?} ready={} peers={} routers={} ff={} tunnels={}in/{}out builds={} ok={} refused={} lost={} tests={}/{} streams={} rx={} tx={} {}",
        started.elapsed().as_secs(),
        s.state,
        s.tunnels_ready,
        s.peers,
        s.known_routers,
        s.floodfills,
        s.inbound_tunnels,
        s.outbound_tunnels,
        s.builds_sent,
        s.builds_succeeded,
        s.builds_refused,
        s.builds_lost,
        s.tests_passed,
        s.tests_passed + s.tests_failed,
        s.streams,
        s.bytes_received,
        s.bytes_sent,
        s.last_error.unwrap_or_default()
    );
}

/// Opens a session and keeps its connection, which keeps it open.
fn session(at: SocketAddr, id: &str) -> Option<BufReader<TcpStream>> {
    let asked = Instant::now();
    let mut session = sam(at);
    // What libtorrent sends with its default settings.
    let command = format!(
        "SESSION CREATE STYLE=STREAM ID={id} DESTINATION=TRANSIENT SIGNATURE_TYPE=7 \
         i2cp.leaseSetEncType=4,0 inbound.quantity=3 outbound.quantity=3 inbound.length=3 outbound.length=3"
    );
    let reply = ask(&mut session, &command);
    println!("session {id}: {} after {:?}", reply.get(..24).unwrap_or(&reply), asked.elapsed());
    reply.contains("RESULT=OK").then_some(session)
}

/// Sends data from one of our destinations to another, through twelve strangers' routers.
fn transfer(at: SocketAddr, live: &mut BufReader<TcpStream>) -> Option<()> {
    const SIZE: usize = 1024 * 1024;
    let _other = session(at, "other")?;
    let me = ask(live, "NAMING LOOKUP NAME=ME");
    let destination = me.split_once("VALUE=")?.1.to_owned();
    let receiver = std::thread::spawn(move || {
        let mut stream = sam(at);
        assert!(ask(&mut stream, "STREAM ACCEPT ID=live SILENT=false").contains("RESULT=OK"));
        let mut peer = String::new();
        stream.read_line(&mut peer).unwrap();
        let mut data = Vec::new();
        stream.get_mut().set_read_timeout(Some(Duration::from_secs(120))).unwrap();
        let ended = stream.read_to_end(&mut data);
        (peer.len(), data, ended)
    });
    let asked = Instant::now();
    let mut stream = sam(at);
    let reply = ask(&mut stream, &format!("STREAM CONNECT ID=other DESTINATION={destination} SILENT=false"));
    println!("connect to ourselves: {} after {:?}", short(&reply), asked.elapsed());
    if !reply.contains("RESULT=OK") {
        return None;
    }
    // Random, because the protocol compresses: a pattern would flatter the rate.
    let mut sent = vec![0; SIZE];
    i2p::crypto::random_fill(&mut sent);
    let started = Instant::now();
    stream.get_mut().write_all(&sent).unwrap();
    stream.get_mut().shutdown(std::net::Shutdown::Write).unwrap();
    let (peer, got, ended) = receiver.join().unwrap();
    let took = started.elapsed();
    let rate = got.len() as f64 / 1024.0 / took.as_secs_f64();
    println!(
        "received {} of {SIZE} bytes, intact: {}, from a peer named in {peer} letters, in {took:?} ({rate:.0} KiB/s), {ended:?}",
        got.len(),
        got == sent
    );
    Some(())
}

/// Fetches the front page of a host through a session.
fn fetch(at: SocketAddr, host: &str) -> bool {
    let started = Instant::now();
    let reply = ask(&mut sam(at), &format!("NAMING LOOKUP NAME={host}"));
    println!("lookup {host}: {} after {:?}", short(&reply), started.elapsed());
    let Some((_, destination)) = reply.split_once("VALUE=") else { return false };
    let started = Instant::now();
    let mut stream = sam(at);
    let reply = ask(&mut stream, &format!("STREAM CONNECT ID=live DESTINATION={destination} SILENT=false"));
    println!("connect {host}: {} after {:?}", short(&reply), started.elapsed());
    if !reply.contains("RESULT=OK") {
        return false;
    }
    let started = Instant::now();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: MYOB/6.66 (AN/ON)\r\nConnection: close\r\n\r\n"
    );
    stream.get_mut().write_all(request.as_bytes()).unwrap();
    stream.get_mut().set_read_timeout(Some(Duration::from_secs(90))).unwrap();
    let mut page = Vec::new();
    let ended = stream.read_to_end(&mut page);
    let took = started.elapsed();
    let text = String::from_utf8_lossy(&page);
    println!("page {host}: {} bytes in {took:?}, {ended:?}", page.len());
    for line in text.lines().take(6) {
        println!("    {}", line.chars().take(100).collect::<String>());
    }
    page.starts_with(b"HTTP/1.")
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("usage: live DATA_DIR [HOST ...]");
    let hosts: Vec<String> = args.collect();
    let started = Instant::now();
    let router = Router::start(Config::new(dir).sam("127.0.0.1:0".parse().unwrap())).unwrap();
    let at = router.sam_address().unwrap();
    let mut ready = false;
    while started.elapsed() < Duration::from_secs(300) && (!ready || hosts.is_empty()) {
        std::thread::sleep(Duration::from_secs(1));
        let status = router.status();
        if started.elapsed().as_secs().is_multiple_of(5) || (status.tunnels_ready && !ready) {
            show(&router, started);
        }
        ready |= status.tunnels_ready;
    }
    if ready && !hosts.is_empty() {
        let Some(mut live) = session(at, "live") else { return };
        show(&router, started);
        let fetched = hosts.iter().filter(|host| fetch(at, host)).count();
        println!("{fetched} of {} hosts answered", hosts.len());
        show(&router, started);
        transfer(at, &mut live);
    }
    show(&router, started);
    let stopping = Instant::now();
    router.stop();
    println!("stopped in {:?}", stopping.elapsed());
}
