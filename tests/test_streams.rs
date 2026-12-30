// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Streams and datagrams between whole routers in memory when a side goes quiet, goes away, reads
//! slowly or never answers.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::net::Net;
use i2p::Result;
use i2p::core::{ClientId, ClientSettings, StreamHandle};
use i2p::data::{Destination, Keys};
use tokio::sync::{mpsc, oneshot};

const SETTINGS: ClientSettings = ClientSettings { quantity: 2, length: 2 };

/// A destination on one of the cores.
struct Site {
    core: usize,
    client: ClientId,
    keys: Keys,
    incoming: mpsc::Receiver<StreamHandle>,
}

/// Waits for an answer while the network runs.
fn wait<T>(net: &mut Net, seconds: u64, mut answer: oneshot::Receiver<T>) -> T {
    let mut got = None;
    net.run(seconds, |_| {
        got = answer.try_recv().ok();
        got.is_some()
    });
    got.expect("an answer in time")
}

fn open_with(net: &mut Net, core: usize, keys: Keys) -> (Site, Result<()>) {
    let (inbound, incoming) = mpsc::channel(64);
    let (ready, is_ready) = oneshot::channel();
    let now = net.now;
    let client = net.cores[core].1.open_client(keys.clone(), SETTINGS, inbound, ready, now);
    let outcome = wait(net, 120, is_ready);
    (Site { core, client, keys, incoming }, outcome)
}

fn open(net: &mut Net, core: usize) -> Site {
    let (site, outcome) = open_with(net, core, Keys::destination());
    outcome.unwrap();
    site
}

fn dial(net: &mut Net, from: &Site, to: &Destination) -> oneshot::Receiver<Result<StreamHandle>> {
    let (reply, answer) = oneshot::channel();
    let now = net.now;
    net.cores[from.core].1.connect_stream(from.client, to.clone(), reply, now);
    answer
}

/// Two routers, and both ends of a stream from the first to the second.
fn stream() -> (Net, StreamHandle, StreamHandle) {
    let mut net = Net::new(40, 2, 40);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let answer = dial(&mut net, &alice, bob.keys.public());
    let near = wait(&mut net, 120, answer).unwrap();
    let far = bob.incoming.try_recv().unwrap();
    (net, near, far)
}

/// Writes what the permits allow; returns how many bytes that was.
fn write(net: &mut Net, core: usize, stream: &StreamHandle, data: &[u8]) -> usize {
    let len = data.len().min(stream.permits.available_permits());
    let Ok(permits) = stream.permits.try_acquire_many(len as u32) else { return 0 };
    permits.forget();
    let now = net.now;
    net.cores[core].1.write(stream.client, stream.id, &data[..len], now);
    len
}

fn close(net: &mut Net, core: usize, stream: &StreamHandle) {
    let now = net.now;
    net.cores[core].1.close_stream(stream.client, stream.id, now);
}

/// Takes what is there; true at the end of the stream.
fn take(stream: &mut StreamHandle, into: &mut Vec<u8>) -> bool {
    loop {
        match stream.incoming.try_recv() {
            Ok(piece) => {
                stream.buffered.fetch_sub(piece.len(), Ordering::AcqRel);
                into.extend(piece);
            }
            Err(error) => return error == mpsc::error::TryRecvError::Disconnected,
        }
    }
}

/// Reads until the end, or for at most `seconds`.
fn read(net: &mut Net, stream: &mut StreamHandle, seconds: u64) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let ended = net.run(seconds, |_| take(stream, &mut data));
    (data, ended)
}

fn streams(net: &Net, core: usize) -> usize {
    net.cores[core].1.counters().streams
}

#[test]
fn test_polling_open_streams_costs_about_the_same_with_ten_times_as_many_ticks() {
    let mut net = Net::new(40, 2, 40);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let mut pairs = Vec::new();
    // Open in batches so even the first streams stay below the keepalive interval.
    for _ in 0..16 {
        let answers: Vec<_> = (0..16).map(|_| dial(&mut net, &alice, bob.keys.public())).collect();
        for answer in answers {
            pairs.push((wait(&mut net, 120, answer).unwrap(), bob.incoming.try_recv().unwrap()));
        }
    }
    net.run(2, |_| false); // Let the last acknowledgements arrive.
    assert_eq!(streams(&net, 0), pairs.len());

    let mut second = |step: u64| {
        let start = Instant::now();
        for _ in 0..1000 / step {
            net.now += step;
            net.cores[0].1.tick(net.now);
        }
        start.elapsed()
    };
    let (mut frequent, mut sparse) = (Duration::MAX, Duration::MAX);
    for _ in 0..5 {
        frequent = frequent.min(second(1));
        sparse = sparse.min(second(10));
    }
    assert!(frequent < sparse * 3, "1000 ticks took {frequent:?}, 100 ticks took {sparse:?}");
}

/// Regression: whoever asked, said that this was all, and then heard nothing for a minute was told
/// that the answer had ended, although it had not arrived.
#[test]
fn test_an_answer_arrives_after_a_minute_of_silence_although_we_have_closed() {
    let (mut net, mut near, mut far) = stream();
    write(&mut net, 0, &near, b"GET /");
    close(&mut net, 0, &near);
    assert_eq!(read(&mut net, &mut far, 10), (b"GET /".to_vec(), true));
    let page: Vec<u8> = (0..100_000_u32).map(|at| (at / 5) as u8).collect();
    // The server thinks, and the signs of life that it gives get lost.
    net.loss = 1000;
    net.run(70, |_| false);
    net.loss = 0;
    assert_eq!(write(&mut net, 1, &far, &page), page.len());
    close(&mut net, 1, &far);
    let (got, ended) = read(&mut net, &mut near, 280);
    assert!(got == page && ended, "{} of {}, ended: {ended}", got.len(), page.len());
    assert!(!near.broken.load(Ordering::Acquire));
}

#[test]
fn test_a_peer_that_died_is_let_go_and_the_reader_hears_of_it() {
    let (mut net, mut near, _far) = stream();
    write(&mut net, 0, &near, b"GET /");
    close(&mut net, 0, &near);
    net.run(10, |_| false);
    net.loss = 1000;
    let start = net.now;
    let (got, ended) = read(&mut net, &mut near, 400);
    assert!(got.is_empty() && ended, "after {} s", (net.now - start) / 1000);
    assert!(near.broken.load(Ordering::Acquire), "an answer that never came is no empty answer");
    assert_eq!(streams(&net, 0), 0);
}

/// Regression: the rest of a download that nobody wanted any more went on, and a peer that sent
/// something once a minute kept the stream for ever.
#[test]
fn test_a_cancelled_download_ends_on_both_sides() {
    let (mut net, near, far) = stream();
    close(&mut net, 0, &near);
    drop(near);
    net.run(5, |_| false);
    write(&mut net, 1, &far, &vec![7; 100_000]);
    assert!(net.run(20, |net| streams(net, 0) + streams(net, 1) == 0));
    assert!(far.permits.is_closed(), "the writer is told");
}

#[test]
fn test_a_silent_peer_does_not_keep_a_stream_that_nobody_reads() {
    let (mut net, near, _far) = stream();
    close(&mut net, 0, &near);
    drop(near);
    assert!(net.run(90, |net| streams(net, 0) + streams(net, 1) == 0));
}

#[test]
fn test_what_was_written_before_leaving_still_arrives() {
    let (mut net, near, mut far) = stream();
    // The other side sends all the while, and nobody reads that.
    write(&mut net, 1, &far, &vec![7; 200_000]);
    let page = vec![3; 200_000];
    assert_eq!(write(&mut net, 0, &near, &page), page.len());
    close(&mut net, 0, &near);
    drop(near);
    let (got, ended) = read(&mut net, &mut far, 60);
    assert!(got == page && ended, "{} bytes, ended: {ended}", got.len());
}

/// Regression: a sender obeyed "stop" for 15 s, and then sent more to a reader that had not moved,
/// for as long as there was something to send.
#[test]
fn test_a_slow_reader_gets_every_byte_and_little_waits_for_it() {
    let (mut net, mut near, far) = stream();
    let data: Vec<u8> = (0..3_000_000_u32).map(|at| (at / 7) as u8 ^ (at >> 9) as u8).collect();
    close(&mut net, 0, &near); // Which must not make a pause look like the end.
    let mut sent = 0;
    let mut most = 0;
    // For six minutes nobody reads.
    for _ in 0..360 {
        sent += write(&mut net, 1, &far, &data[sent..]);
        net.run(1, |_| false);
        most = most.max(near.buffered.load(Ordering::Acquire));
    }
    assert!((500_000..1_000_000).contains(&most), "{most} bytes waited");
    let mut got = Vec::new();
    let mut ended = false;
    for _ in 0..300 {
        sent += write(&mut net, 1, &far, &data[sent..]);
        if sent == data.len() {
            close(&mut net, 1, &far);
        }
        net.run(1, |_| false);
        ended = take(&mut near, &mut got);
        if ended {
            break;
        }
    }
    assert!(got == data && ended, "{} of {}", got.len(), data.len());
    assert!(!near.broken.load(Ordering::Acquire));
}

/// Regression: whoever only sent datagrams never got a session, because nothing answered the
/// handshake, and was soon held back for minutes.
#[test]
fn test_datagrams_flow_although_nobody_answers_them() {
    let mut net = Net::new(40, 2, 40);
    let (alice, bob) = (open(&mut net, 0), open(&mut net, 1));
    let (sender, _unused) = mpsc::channel(1);
    let (receiver, mut arrived) = mpsc::channel(400);
    net.cores[0].1.subscribe(alice.client, sender);
    net.cores[1].1.subscribe(bob.client, receiver);
    for _ in 0..150 {
        let now = net.now;
        net.cores[0].1.send_payload(alice.client, bob.keys.public().hash(), vec![7], now).unwrap();
        net.run(1, |_| false);
    }
    net.run(5, |_| false);
    let mut count = 0;
    while arrived.try_recv().is_ok() {
        count += 1;
    }
    assert_eq!(count, 150);
}

/// Regression: a caller that had given up kept its stream, and the attempts to open it, for five
/// minutes.
#[test]
fn test_an_attempt_that_nobody_waits_for_ends() {
    let mut net = Net::new(40, 2, 40);
    let (alice, bob) = (open(&mut net, 0), open(&mut net, 1));
    net.cores[1].1.close_client(bob.client);
    let answer = dial(&mut net, &alice, bob.keys.public());
    net.run(5, |_| false);
    assert_eq!(streams(&net, 0), 1);
    drop(answer);
    assert!(net.run(2, |net| streams(net, 0) == 0));
}

/// Two sessions with one key would publish lease sets that contradict each other.
#[test]
fn test_a_destination_is_open_once_at_a_time() {
    let mut net = Net::new(40, 1, 40);
    let first = open(&mut net, 0);
    let (_, second) = open_with(&mut net, 0, first.keys.clone());
    assert!(second.is_err());
    net.cores[0].1.close_client(first.client);
    open_with(&mut net, 0, first.keys.clone()).1.unwrap();
}
