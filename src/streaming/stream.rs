// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! One stream: sequence numbers, acknowledgements, retransmission and congestion control.

use std::collections::{BTreeMap, VecDeque};

use super::packet::{CLOSE, NO_ACK, Packet, RESET, SYN};
use crate::crypto::random_id;
use crate::data::{Destination, Keys};

/// The largest payload we send and take: what fits into two tunnel cells with its wrapping.
pub const MAX_PAYLOAD: u16 = 1812;
/// The smallest payload size we let a peer ask for.
const MIN_PAYLOAD: u16 = 512;
/// First retransmission timeout, in milliseconds.
const INITIAL_RTO: u64 = 7_000;
/// Bounds of the retransmission timeout, in milliseconds.
const RTO_RANGE: (u64, u64) = (1_000, 45_000);
/// Transmissions of one packet after which the stream is dead.
const MAX_TRIES: u32 = 9;
/// Packets in flight at the start, and at most.
const WINDOW: (f64, f64) = (6.0, 128.0);
/// How long an acknowledgement may wait for company, in milliseconds.
const ACK_DELAY: u64 = 250;
/// Packets received after which an acknowledgement does not wait.
const ACK_EVERY: u32 = 4;
/// How far beyond the next expected packet we keep early ones.
const MAX_EARLY: u32 = 256;
/// A delay above this means "stop sending".
const CHOKED: u16 = 60_000;
/// How long we obey a choke without hearing more, in milliseconds.
const CHOKE_LIMIT: u64 = 15_000;
/// How long a closed stream lingers for the other side, in milliseconds.
const LINGER: u64 = 60_000;
/// How long a stream may be silent before we show that we are still here, in milliseconds.
const KEEPALIVE: u64 = 60_000;
/// How long both sides may be silent before the stream is dead, in milliseconds.
const DEAD_AFTER: u64 = 300_000;

/// A packet that is not acknowledged yet.
struct Sent {
    /// What it carries.
    payload: Vec<u8>,
    /// `SYN` or `CLOSE`.
    flags: u16,
    /// When it was last sent, in milliseconds.
    at: u64,
    /// How often it was sent.
    tries: u32,
    /// Acknowledgements that said it is missing.
    nacked: u32,
}

/// What came of a received packet.
#[derive(Debug, Default)]
pub struct Heard {
    /// New data, in order.
    pub data: Vec<Vec<u8>>,
    /// Bytes of ours that the peer has.
    pub acknowledged: usize,
    /// The peer has answered our opening packet.
    pub opened: bool,
    /// The peer will send no more.
    pub finished: bool,
}

/// The state of one stream.
#[expect(clippy::struct_excessive_bools, reason = "independent facts about the two directions")]
pub struct Stream {
    /// Its number on our side.
    pub id: u32,
    /// Its number on the peer's side; 0 while unknown.
    peer_id: u32,
    /// The peer.
    pub peer: Destination,
    /// Our destination's keys.
    keys: Keys,
    /// Whether the peer opened it.
    inbound: bool,
    /// Whether both sides know of it.
    open: bool,
    /// Data not packed yet.
    unsent: VecDeque<u8>,
    /// Packets without acknowledgement.
    in_flight: BTreeMap<u32, Sent>,
    /// Sequence number of the next packet.
    next_seq: u32,
    /// Payload size in use.
    payload_size: usize,
    /// Congestion window, in packets.
    window: f64,
    /// Where slow start ends.
    threshold: f64,
    /// Packets sent before this number do not shrink the window again.
    recovery: u32,
    /// Smoothed round trip and its deviation, in milliseconds.
    rtt: Option<(f64, f64)>,
    /// Retransmission timeout, in milliseconds.
    rto: u64,
    /// Since when the peer wants us to stop, in milliseconds.
    choked: Option<u64>,
    /// The next sequence number we wait for.
    expected: u32,
    /// Packets that came early.
    early: BTreeMap<u32, Packet>,
    /// When the next acknowledgement is due, in milliseconds.
    ack_at: Option<u64>,
    /// Packets received since the last acknowledgement.
    unacked: u32,
    /// Whether we asked the peer to stop.
    pub choking: bool,
    /// Whether our side is done writing.
    closing: bool,
    /// Whether `CLOSE` is on its way.
    close_sent: bool,
    /// Whether the peer's data has ended.
    finished: bool,
    /// When our side closed, in milliseconds.
    closed_at: Option<u64>,
    /// Whether it ended badly.
    dead: bool,
    /// When we last sent and last heard something, in milliseconds.
    last: (u64, u64),
    /// Set when retransmissions suggest another path.
    pub stuck: bool,
    /// Packets sent again.
    pub retransmitted: u64,
}

impl Stream {
    /// A stream to or from `peer`.
    fn new(keys: Keys, peer: Destination, inbound: bool, now: u64) -> Self {
        let syn = Sent { payload: Vec::new(), flags: SYN, at: 0, tries: 0, nacked: 0 };
        Self {
            id: random_id(),
            peer_id: 0,
            peer,
            keys,
            inbound,
            open: inbound,
            unsent: VecDeque::new(),
            in_flight: BTreeMap::from([(0, syn)]),
            next_seq: 1,
            payload_size: usize::from(MAX_PAYLOAD),
            window: WINDOW.0,
            threshold: WINDOW.1,
            recovery: 0,
            rtt: None,
            rto: INITIAL_RTO,
            choked: None,
            expected: 0,
            early: BTreeMap::new(),
            ack_at: None,
            unacked: 0,
            choking: false,
            closing: false,
            close_sent: false,
            finished: false,
            closed_at: None,
            dead: false,
            last: (now, now),
            stuck: false,
            retransmitted: 0,
        }
    }

    /// Opens a stream to `peer`. The opening packet goes out with the next [`Stream::poll`].
    pub fn connect(keys: Keys, peer: Destination, now: u64) -> Self {
        Self::new(keys, peer, false, now)
    }

    /// Accepts a stream that `peer` opened. Pass the opening packet to [`Stream::receive`] next.
    pub fn accept(keys: Keys, peer: Destination, now: u64) -> Self {
        Self::new(keys, peer, true, now)
    }

    /// The stream's number on the peer's side.
    pub const fn peer_id(&self) -> u32 {
        self.peer_id
    }

    /// Whether the opening packet was answered.
    pub const fn is_open(&self) -> bool {
        self.open
    }

    /// Whether nothing is left to do, for better or worse.
    pub fn is_over(&self, now: u64) -> bool {
        let done = self.close_sent && self.in_flight.is_empty() && self.finished;
        let lingered = self
            .closed_at
            .is_some_and(|at| now.saturating_sub(at) > LINGER && now.saturating_sub(self.last.1) > LINGER);
        self.dead || (done && self.ack_at.is_none()) || lingered
    }

    /// Whether the stream broke instead of ending.
    pub const fn is_dead(&self) -> bool {
        self.dead
    }

    /// Adds data to send.
    pub fn write(&mut self, data: &[u8]) {
        if !self.closing {
            self.unsent.extend(data);
        }
    }

    /// Ends our side once everything is sent.
    pub fn close(&mut self, now: u64) {
        self.closing = true;
        self.closed_at.get_or_insert(now);
    }

    /// Tells the peer to stop or go on.
    pub fn choke(&mut self, stop: bool, now: u64) {
        if self.choking != stop {
            self.choking = stop;
            self.ack_at = Some(now);
        }
    }

    /// Handles a packet of this stream. The caller has checked who sent it, and the signatures of
    /// `SYN`, `CLOSE` and `RESET`.
    pub fn receive(&mut self, packet: Packet, now: u64) -> Heard {
        let mut heard = Heard::default();
        self.last.1 = now;
        if packet.has(RESET) {
            self.dead = true;
            return heard;
        }
        if packet.has(SYN) {
            self.peer_id = packet.from;
        }
        if let Some(size) = packet.max_size {
            self.payload_size = usize::from(size.clamp(MIN_PAYLOAD, MAX_PAYLOAD));
        }
        match packet.delay {
            Some(delay) if delay > CHOKED => self.choked = Some(now),
            _ => self.choked = None,
        }
        if !packet.has(NO_ACK) && self.peer_id != 0 {
            heard.acknowledged = self.acknowledge(&packet, now);
            if !self.open && !self.in_flight.contains_key(&0) {
                self.open = true;
                heard.opened = true;
            }
        }
        if packet.seq == 0 && !packet.has(SYN) {
            return heard; // Only an acknowledgement.
        }
        self.unacked += 1;
        let hurry = packet.seq != self.expected || self.unacked >= ACK_EVERY || packet.has(CLOSE);
        let due = if hurry { now } else { now + ACK_DELAY };
        self.ack_at = Some(self.ack_at.map_or(due, |at| at.min(due)));
        if packet.seq >= self.expected && packet.seq < self.expected.saturating_add(MAX_EARLY) {
            self.early.entry(packet.seq).or_insert(packet);
        }
        while let Some(packet) = self.early.remove(&self.expected) {
            self.expected = self.expected.saturating_add(1);
            if self.finished {
                continue;
            }
            if packet.has(CLOSE) {
                self.finished = true;
                heard.finished = true;
            }
            if !packet.payload.is_empty() {
                heard.data.push(packet.payload);
            }
        }
        heard
    }

    /// Takes acknowledged packets out of flight. Returns how many bytes they carried.
    fn acknowledge(&mut self, packet: &Packet, now: u64) -> usize {
        // An opening packet's NACKs are the receiver's hash, not sequence numbers.
        let nacks: &[u32] = if packet.has(SYN) { &[] } else { &packet.nacks };
        let acked: Vec<u32> = self
            .in_flight
            .range(..=packet.ack_through)
            .filter(|(seq, sent)| sent.tries > 0 && !nacks.contains(seq))
            .map(|(seq, _)| *seq)
            .collect();
        let mut bytes = 0;
        for seq in &acked {
            let Some(sent) = self.in_flight.remove(seq) else { continue };
            bytes += sent.payload.len();
            if sent.tries == 1 {
                self.measure(now.saturating_sub(sent.at));
            }
            if self.window < self.threshold {
                self.window += 1.0;
            } else {
                self.window += 1.0 / self.window;
            }
            self.window = self.window.min(WINDOW.1);
        }
        if !acked.is_empty() {
            self.stuck = false;
            // A backed-off timeout returns to what was measured once packets get through.
            self.update_rto();
        }
        for seq in nacks {
            if let Some(sent) = self.in_flight.get_mut(seq) {
                sent.nacked += 1;
            }
        }
        bytes
    }

    /// Learns from a round trip, in milliseconds.
    #[expect(clippy::cast_precision_loss, reason = "round trips are far below 2^52 ms")]
    fn measure(&mut self, took: u64) {
        let took = took.min(60_000) as f64;
        self.rtt = Some(match self.rtt {
            None => (took, took / 2.0),
            Some((mean, deviation)) => {
                let error = took - mean;
                (error.mul_add(0.125, mean), (error.abs() - deviation).mul_add(0.25, deviation))
            }
        });
        self.update_rto();
    }

    /// Sets the timeout from the measured round trips.
    fn update_rto(&mut self) {
        if let Some((mean, deviation)) = self.rtt {
            self.rto = (whole(4.0_f64.mul_add(deviation, mean)) + ACK_DELAY).clamp(RTO_RANGE.0, RTO_RANGE.1);
        }
    }

    /// Reduces the window once per round trip.
    fn shrink(&mut self, seq: u32, factor: f64) {
        if seq >= self.recovery {
            self.recovery = self.next_seq;
            self.threshold = (self.window * factor).max(2.0);
            self.window = self.threshold;
        }
    }

    /// The smoothed round trip in milliseconds, once measured.
    pub fn round_trip(&self) -> Option<f64> {
        self.rtt.map(|(mean, _)| mean)
    }

    /// Everything that has to go out now, encoded.
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.dead {
            return out;
        }
        if now.saturating_sub(self.last.1) > DEAD_AFTER {
            self.dead = true;
            return vec![self.reset()];
        }
        self.resend(now, &mut out);
        if self.dead {
            return vec![self.reset()];
        }
        self.send_new(now, &mut out);
        let silent = self.open && now.saturating_sub(self.last.0) > KEEPALIVE;
        if out.is_empty() && self.peer_id != 0 && (silent || self.ack_at.is_some_and(|at| at <= now)) {
            // Whatever carries data carries the acknowledgement too; this one stands alone.
            let packet = self.packet(0, 0, Vec::new());
            out.push(packet.encode(None));
        }
        if !out.is_empty() {
            self.last.0 = now;
            if self.peer_id != 0 {
                self.ack_at = None;
                self.unacked = 0;
            }
        }
        out
    }

    /// Sends lost packets again.
    fn resend(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        let rto = self.rto;
        // Tunnels reorder packets: one that others overtook is lost only if it had the time to
        // arrive and be acknowledged.
        let patience = self.rtt.map_or(rto, |(mean, deviation)| whole(2.0_f64.mul_add(deviation, mean)));
        let due: Vec<(u32, bool)> = self
            .in_flight
            .iter()
            .filter_map(|(seq, sent)| {
                let late = sent.tries > 0 && now.saturating_sub(sent.at) >= rto;
                let missing = sent.nacked >= 3 && now.saturating_sub(sent.at) >= patience;
                (sent.tries == 0 || late || missing).then_some((*seq, late))
            })
            .take(8)
            .collect();
        let late = due.iter().find(|(_, late)| *late).map(|(seq, _)| *seq);
        let mut lost = None;
        for (seq, _) in due {
            let Some(sent) = self.in_flight.get_mut(&seq) else { continue };
            if sent.tries >= MAX_TRIES {
                self.dead = true;
                return;
            }
            self.retransmitted += u64::from(sent.tries > 0);
            lost = lost.max((sent.tries > 0).then_some(seq));
            self.stuck |= sent.tries > 0;
            sent.tries += 1;
            sent.at = now;
            sent.nacked = 0;
            let (flags, payload) = (sent.flags, sent.payload.clone());
            let packet = self.packet(seq, flags, payload);
            out.push(self.encode(&packet));
        }
        if let Some(seq) = late {
            self.shrink(seq, 0.5);
            self.rto = (self.rto * 2).min(RTO_RANGE.1);
        } else if let Some(seq) = lost {
            self.shrink(seq, 0.6);
        }
    }

    /// Packs and sends new data as far as the window allows.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "between 1 and 128")]
    fn send_new(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        let choked = self.choked.is_some_and(|since| now.saturating_sub(since) < CHOKE_LIMIT);
        if !self.open || choked {
            return;
        }
        while self.in_flight.len() < self.window as usize {
            let size = self.unsent.len().min(self.payload_size);
            let last = self.closing && size == self.unsent.len() && !self.close_sent;
            if size == 0 && !last {
                return;
            }
            let payload: Vec<u8> = self.unsent.drain(..size).collect();
            let flags = if last { CLOSE } else { 0 };
            self.close_sent |= last;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            let packet = self.packet(seq, flags, payload.clone());
            out.push(self.encode(&packet));
            self.in_flight.insert(seq, Sent { payload, flags, at: now, tries: 1, nacked: 0 });
        }
    }

    /// A packet with the current acknowledgements.
    fn packet(&self, seq: u32, flags: u16, payload: Vec<u8>) -> Packet {
        let mut packet = Packet { to: self.peer_id, from: self.id, seq, flags, payload, ..Packet::default() };
        if self.peer_id == 0 {
            packet.flags |= NO_ACK;
        } else {
            let highest = self.early.keys().next_back().copied().unwrap_or(0);
            packet.ack_through = highest.max(self.expected.saturating_sub(1));
            packet.nacks = (self.expected..packet.ack_through)
                .filter(|seq| !self.early.contains_key(seq))
                .take(255)
                .collect();
        }
        if flags & SYN != 0 {
            packet.sender = Some(self.keys.public().clone());
            packet.max_size = Some(MAX_PAYLOAD);
            if !self.inbound {
                packet.nacks = Packet::receiver_nacks(&self.peer.hash());
            }
        }
        packet.delay = self.choking.then_some(u16::MAX);
        packet
    }

    /// Encodes a packet and signs it if its flags ask for that.
    fn encode(&self, packet: &Packet) -> Vec<u8> {
        packet.encode((packet.flags & (SYN | CLOSE | RESET) != 0).then_some(&self.keys))
    }

    /// A packet that tells the peer the stream is gone.
    pub fn reset(&self) -> Vec<u8> {
        self.encode(&Packet { to: self.peer_id, from: self.id, flags: RESET | NO_ACK, ..Packet::default() })
    }
}

/// Whole milliseconds of a measured time.
#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "between 0 and a few minutes")]
const fn whole(ms: f64) -> u64 {
    ms.max(0.0) as u64
}
