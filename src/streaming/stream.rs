// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! One stream: sequence numbers, acknowledgements, retransmission and congestion control.
#![expect(clippy::arithmetic_side_effects, reason = "Stream counters, window sizes and timers.")]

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
/// The shortest retransmission timeout, in milliseconds.
const MIN_RTO: u64 = 1_000;
/// The longest retransmission timeout for a round trip of up to 30 s, and until one is measured, in
/// milliseconds. Two slow tunnels can make a round trip take a minute.
const MAX_RTO: (u64, u64) = (45_000, 90_000);
/// Transmissions of one packet after which the stream is dead.
const MAX_TRIES: u32 = 9;
/// How long to stay on a path although packets come twice, in milliseconds.
const REROUTE_PAUSE: u64 = 5_000;
/// Packets sent again when nothing is acknowledged any more.
const PROBES: usize = 3;
/// Packets sent again at one time.
const MAX_AGAIN: usize = 8;
/// Packets in flight at the start, and at most.
const WINDOW: (f64, f64) = (6.0, 128.0);
/// How far we send beyond the oldest packet in flight once the peer told us to stop. It has to keep
/// all that follows a lost packet, and Java I2P drops what exceeds 235,560 bytes.
const MAX_AHEAD: u32 = 128;
/// What is left of the window after a loss, and how fast it grows again (RFC 9438, CUBIC).
const CUBIC: (f64, f64) = (0.7, 0.4);
/// How long an acknowledgement may wait for company, in milliseconds.
const ACK_DELAY: u64 = 250;
/// How long it waits when the peer asks for an answer without delay, in milliseconds, unless a
/// sixteenth of the round trip is shorter. Tunnels shuffle packets that are sent together, so an answer
/// to each would call many missing that are only late.
const HASTY_DELAY: u64 = 60;
/// For how many more packets that holds once the peer no longer asks. Java I2P leaves it out now and
/// then, and our own streams ask only for a moment after a "stop".
const HASTY_FOR: u32 = 32;
/// How long nothing has to arrive before we call a packet missing again, in milliseconds, unless half
/// a round trip is longer. Every time after the third it is twice as long, up to 16 times.
const REMIND_AFTER: u64 = 1_000;
/// Packets received after which an acknowledgement does not wait, unless the peer is hasty.
const ACK_EVERY: u32 = 4;
/// How far beyond the next expected packet we keep early ones.
const MAX_EARLY: u32 = 256;
/// A delay above this means "stop sending".
const CHOKED: u16 = 60_000;
/// How long we obey a choke without hearing more, in milliseconds.
const CHOKE_LIMIT: u64 = 15_000;
/// How often we say "stop" again while it holds, in milliseconds. It has to be well below
/// [`CHOKE_LIMIT`], or the peer goes on.
const CHOKE_AGAIN: u64 = 5_000;
/// How often we say "go on", in case the first ones get lost.
const RELEASES: u32 = 3;
/// How long a stream lingers for the other side once all that matters has arrived, in milliseconds.
const LINGER: u64 = 60_000;
/// How long a stream may be silent before we show that we are still here, in milliseconds.
const KEEPALIVE: u64 = 60_000;
/// How long both sides may be silent before the stream is dead, in milliseconds. Once we have closed,
/// signs of life do not count: only data does, in either direction.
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
    /// Whether an acknowledgement said it is missing.
    missing: bool,
    /// How often it was sent again because of that.
    reported: u32,
}

/// How a stream deals with a silence that was longer than its timeout.
///
/// Tunnels are chains of TCP links: when one of those stalls, nothing arrives for seconds and then
/// everything does. So a timeout sends a few packets again and waits for what the answer says.
#[derive(Clone, Copy)]
enum Recovery {
    /// All is well.
    None,
    /// The oldest packets went out again, for the first time at this time.
    Probing(u64),
    /// The packets sent before this time are lost, and go out again as the window allows.
    Refilling(u64),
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
    shrunk: u32,
    /// Window and threshold before they last shrank, in case that was a mistake.
    before: (f64, f64),
    /// When the window last shrank, in milliseconds.
    shrunk_at: u64,
    /// The shortest round trip, in milliseconds.
    shortest: u64,
    /// What became of the last timeout.
    recovery: Recovery,
    /// When an acknowledgement last got us further, in milliseconds.
    progress: u64,
    /// Smoothed round trip and its deviation, in milliseconds.
    rtt: Option<(f64, f64)>,
    /// Retransmission timeout, in milliseconds.
    rto: u64,
    /// Since when the peer wants us to stop, in milliseconds.
    choked: Option<u64>,
    /// How often we asked since then whether we may go on.
    asked: u32,
    /// Whether it ever told us to stop.
    cramped: bool,
    /// How often we called a packet missing since the last one arrived.
    reminders: u32,
    /// The next sequence number we wait for.
    expected: u32,
    /// Packets that came early.
    early: BTreeMap<u32, Packet>,
    /// When the next acknowledgement is due, in milliseconds.
    ack_at: Option<u64>,
    /// For how many more packets the peer counts as hasty: it asked for answers without delay. Java I2P
    /// does when less than a third of its window is left, so in a large transfer with losses nearly always.
    hasty: u32,
    /// Packets received since the last acknowledgement.
    unacked: u32,
    /// Whether we asked the peer to stop.
    pub choking: bool,
    /// Whether so much waits for the reader that we take no more data, though the peer sends it.
    pub full: bool,
    /// When to say "stop" or "go on" again, in milliseconds.
    signal_at: Option<u64>,
    /// Whether every packet says "go on", because no data has shown yet that the peer heard it.
    releasing: bool,
    /// How often "go on" was said.
    releases: u32,
    /// Whether our side is done writing.
    closing: bool,
    /// Whether `CLOSE` is on its way.
    close_sent: bool,
    /// Whether the peer's data has ended.
    finished: bool,
    /// When our side closed, in milliseconds.
    closed_at: Option<u64>,
    /// Whether nobody on our side reads any more.
    unread: bool,
    /// Whether the peer sent data after that, when there was nothing left for us to say.
    refused: bool,
    /// When data last got through in either direction, in milliseconds.
    moved: u64,
    /// Whether it ended badly.
    dead: bool,
    /// When we last sent and last heard something, in milliseconds.
    last: (u64, u64),
    /// Set when the path to the peer seems broken: nothing is acknowledged, or the peer repeats
    /// itself because our acknowledgements do not arrive.
    pub stuck: bool,
    /// When repeated packets last made us choose another path, in milliseconds.
    rerouted: u64,
    /// Packets sent again.
    pub retransmitted: u64,
    /// What happened so far, for measurements.
    tally: Tally,
}

/// Totals of a stream, for measurements.
#[derive(Default)]
struct Tally {
    /// Packets sent for the first time.
    sent: u64,
    /// Packets sent again because no acknowledgement came in time.
    late: u64,
    /// Packets that came although we had them.
    repeated: u64,
    /// Bytes the peer has.
    acknowledged: u64,
}

impl Stream {
    /// A stream to or from `peer`.
    fn new(keys: Keys, peer: Destination, inbound: bool, now: u64) -> Self {
        let syn = Sent { payload: Vec::new(), flags: SYN, at: 0, tries: 0, missing: false, reported: 0 };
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
            shrunk: 0,
            before: WINDOW,
            shrunk_at: now,
            shortest: u64::MAX,
            recovery: Recovery::None,
            progress: now,
            rtt: None,
            rto: INITIAL_RTO,
            choked: None,
            asked: 0,
            cramped: false,
            reminders: 0,
            expected: 0,
            early: BTreeMap::new(),
            ack_at: None,
            hasty: 0,
            unacked: 0,
            choking: false,
            full: false,
            signal_at: None,
            releasing: false,
            releases: 0,
            closing: false,
            close_sent: false,
            finished: false,
            closed_at: None,
            unread: false,
            refused: false,
            moved: now,
            dead: false,
            last: (now, now),
            stuck: false,
            rerouted: 0,
            retransmitted: 0,
            tally: Tally::default(),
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
        let silent = |at: u64| now.saturating_sub(at) > LINGER;
        // Whoever has heard all of us and is done forgets the stream, so when its last
        // acknowledgement gets lost, there will be no other.
        let lingered = self.closed_at.is_some_and(silent) && silent(self.last.1);
        let ended = self.finished && self.delivered() && (self.in_flight.is_empty() || lingered);
        self.dead || (ended && (lingered || self.ack_at.is_none()))
    }

    /// Whether we have closed and the peer has all our data, though perhaps not the news that this
    /// was all.
    fn delivered(&self) -> bool {
        self.close_sent && self.in_flight.values().all(|sent| sent.payload.is_empty())
    }

    /// Whether to give up although the peer may still be there. We have closed; it neither takes our
    /// data nor sends any of its own. A server may need minutes for an answer, but if nobody
    /// waits for one, there is no reason to. A peer that we told to stop is not at fault.
    fn is_pointless(&self, now: u64) -> bool {
        let patience = if self.unread && self.delivered() { LINGER } else { DEAD_AFTER };
        !self.choking && self.closed_at.is_some_and(|at| now.saturating_sub(at.max(self.moved)) > patience)
    }

    /// Nobody reads any more. Once we have closed too and the peer has all our data, whatever else it
    /// sends resets the stream.
    pub const fn abandon(&mut self) {
        self.unread = true;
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
            self.moved = now; // The peer's time starts again when it may go on.
            self.signal_at = Some(now);
            self.releases = 0;
            self.releasing = !stop;
        }
    }

    /// Whether the peer told us to stop, and lately enough that we obey.
    fn is_choked(&self, now: u64) -> bool {
        self.choked.is_some_and(|since| now.saturating_sub(since) < CHOKE_LIMIT)
    }

    /// Notes that we have just said "stop" or "go on", and when to say it again.
    fn signalled(&mut self, now: u64) {
        self.releases += u32::from(!self.choking);
        self.signal_at = (self.choking || self.releases < RELEASES).then_some(now + CHOKE_AGAIN);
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
            Some(delay) if delay > CHOKED => {
                self.choked = Some(now);
                self.cramped = true;
            }
            _ => {
                if self.choked.take().is_some() {
                    self.asked = 0;
                    // What it dropped meanwhile was no loss, so the tries begin again.
                    for sent in self.in_flight.values_mut() {
                        sent.tries = sent.tries.min(2);
                        sent.reported = 0;
                    }
                }
            }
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
        let new = packet.seq >= self.expected && !packet.payload.is_empty();
        if new && self.unread && self.delivered() {
            self.refused = true; // The next poll says so.
            return heard;
        }
        if new && self.full {
            // As if it had got lost; it will come again. We told the peer to stop long before.
            self.ack_at.get_or_insert(now + ACK_DELAY);
            return heard;
        }
        self.unacked += 1;
        self.reminders = 0;
        if new && self.signal_at.is_none() {
            self.releasing = false; // What was on its way when we said "go on" has long arrived.
        }
        let repeated = packet.seq < self.expected || self.early.contains_key(&packet.seq);
        if repeated {
            self.tally.repeated += 1;
            if now.saturating_sub(self.rerouted) >= REROUTE_PAUSE {
                self.rerouted = now;
                self.stuck = true;
            }
        }
        // Java I2P takes a packet for lost when three acknowledgements call it missing. Tunnels make
        // packets late, so these are not hurried; the one that says it came is. A hasty peer gets one
        // answer to all that comes within a short time instead.
        let next = packet.seq == self.expected;
        let hurry =
            repeated || packet.has(CLOSE) || next && (self.unacked >= ACK_EVERY || !self.early.is_empty());
        self.hasty = if packet.delay == Some(0) { HASTY_FOR } else { self.hasty.saturating_sub(1) };
        let due = if self.hasty > 0 && !packet.has(CLOSE) {
            now + self.rtt.map_or(0, |(mean, _)| whole(mean / 16.0)).min(HASTY_DELAY)
        } else if hurry {
            now
        } else {
            now + ACK_DELAY
        };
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
                if !self.unread {
                    self.moved = now;
                }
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
        let probing = if let Recovery::Probing(since) = self.recovery { Some(since) } else { None };
        // Packets of which the original arrived, although we gave them up.
        let mut mistaken = false;
        // One measurement per acknowledgement, of the packet sent last. One for each packet would make
        // the average follow the last acknowledgement of a large window, and leave no deviation.
        let mut measured = None;
        for seq in &acked {
            let Some(sent) = self.in_flight.remove(seq) else { continue };
            bytes += sent.payload.len();
            self.tally.acknowledged += sent.payload.len() as u64;
            let took = now.saturating_sub(sent.at);
            match probing {
                Some(since) if sent.at < since => mistaken = true,
                _ if sent.tries == 1 => measured = Some(took),
                // Nothing is answered that fast: this is about the original.
                _ => mistaken |= took < self.shortest,
            }
            self.grow(now);
        }
        if let Some(took) = measured {
            self.measure(took);
        }
        if !acked.is_empty() {
            self.progress = now;
            self.moved = now;
            self.judge(mistaken);
            // A backed-off timeout returns to what was measured once packets get through.
            self.update_rto();
        }
        for seq in nacks {
            if let Some(sent) = self.in_flight.get_mut(seq) {
                sent.missing = true;
            }
        }
        bytes
    }

    /// Decides what a timeout or a gap was, now that something is acknowledged again.
    fn judge(&mut self, mistaken: bool) {
        if mistaken {
            // Late, not lost. Be more patient for a while.
            self.recovery = Recovery::None;
            self.window = self.window.max(self.before.0);
            self.threshold = self.threshold.max(self.before.1);
            self.rtt = self.rtt.map(|(mean, deviation)| (mean, deviation.max(mean / 4.0)));
        } else if let Recovery::Probing(since) = self.recovery {
            // Only what we sent again arrived.
            self.recovery = Recovery::Refilling(since);
        }
    }

    /// Learns from a round trip, in milliseconds.
    #[expect(clippy::cast_precision_loss, reason = "round trips are far below 2^52 ms")]
    fn measure(&mut self, took: u64) {
        self.shortest = self.shortest.min(took);
        let took = took.min(DEAD_AFTER) as f64;
        self.rtt = Some(match self.rtt {
            None => (took, took / 2.0),
            Some((mean, deviation)) => {
                let error = took - mean;
                (error.mul_add(0.125, mean), (error.abs() - deviation).mul_add(0.25, deviation))
            }
        });
        self.update_rto();
    }

    /// The longest timeout. It has to be above the round trip, or every packet goes out again.
    fn max_rto(&self) -> u64 {
        self.rtt.map_or(MAX_RTO.1, |(mean, _)| MAX_RTO.0.max(whole(mean * 1.5)))
    }

    /// The timeout that the measured round trips give.
    fn measured_rto(&self) -> Option<u64> {
        let (mean, deviation) = self.rtt?;
        Some((whole(4.0_f64.mul_add(deviation, mean)) + ACK_DELAY).clamp(MIN_RTO, self.max_rto()))
    }

    /// Sets the timeout from the measured round trips.
    fn update_rto(&mut self) {
        if let Some(rto) = self.measured_rto() {
            self.rto = rto;
        }
    }

    /// How long to wait at least before we send a packet again that was reported missing and sent
    /// again this often. The peer reports it with all it sends, so on a fast path the tries would not
    /// last a second. After two of them each wait is twice as long.
    fn pause(&self, reported: u32) -> u64 {
        let Some(doubled) = reported.checked_sub(2) else { return 0 };
        (self.measured_rto().unwrap_or(INITIAL_RTO) << doubled.min(MAX_TRIES)).min(self.max_rto())
    }

    /// Widens the window for one acknowledged packet.
    ///
    /// After a loss it returns to its old size along the curve of RFC 9438, which depends on the
    /// time and not on the round trip. One packet per round trip takes half a minute here.
    #[expect(clippy::cast_precision_loss, reason = "times are far below 2^52 ms")]
    fn grow(&mut self, now: u64) {
        let step = if self.window < self.threshold {
            1.0
        } else {
            let (peak, scale) = (self.before.0, CUBIC.1);
            let since = now.saturating_sub(self.shrunk_at) as f64 / 1000.0;
            let way = since - ((peak - self.threshold).max(0.0) / scale).cbrt();
            let target = scale.mul_add(way.powi(3), peak).min(self.window * 1.5);
            (target - self.window).max(1.0) / self.window
        };
        self.window = (self.window + step).min(WINDOW.1);
    }

    /// Reduces the window once per round trip.
    fn shrink(&mut self, seq: u32, factor: f64, now: u64) {
        if seq >= self.shrunk {
            self.shrunk = self.next_seq;
            self.shrunk_at = now;
            self.before = (self.window, self.threshold);
            self.threshold = (self.window * factor).max(2.0);
            self.window = self.threshold;
        }
    }

    /// Whether packets went out again and nothing has been acknowledged since.
    pub const fn is_waiting(&self) -> bool {
        matches!(self.recovery, Recovery::Probing(_))
    }

    /// There is a new way to the peer. If nothing got through lately, there is no reason to wait
    /// as long as the last attempts suggest.
    pub fn path_changed(&mut self) {
        if self.is_waiting() {
            self.rto = INITIAL_RTO;
            self.update_rto();
        }
    }

    /// The smoothed round trip in milliseconds, once measured.
    pub fn round_trip(&self) -> Option<f64> {
        self.rtt.map(|(mean, _)| mean)
    }

    /// One line of numbers for measurements: window, threshold, packets in flight, bytes unsent,
    /// round trip, its deviation, timeout, then totals: packets sent, sent again, of these late,
    /// received twice, waiting for an earlier one, and bytes acknowledged.
    pub fn trace(&self) -> String {
        let (mean, deviation) = self.rtt.unwrap_or_default();
        let Tally { sent, late, repeated, acknowledged } = self.tally;
        format!(
            "{:.1},{:.1},{},{},{mean:.0},{deviation:.0},{},{sent},{},{late},{repeated},{},{acknowledged}",
            self.window,
            self.threshold,
            self.in_flight.len(),
            self.unsent.len(),
            self.rto,
            self.retransmitted,
            self.early.len(),
        )
    }

    /// Everything that has to go out now, encoded.
    pub fn poll(&mut self, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if self.dead {
            return out;
        }
        if self.refused || self.is_pointless(now) || now.saturating_sub(self.last.1) > DEAD_AFTER {
            self.dead = true;
            return vec![self.reset()];
        }
        self.resend(now, &mut out);
        if self.dead {
            return vec![self.reset()];
        }
        self.send_new(now, &mut out);
        let silent = self.open && now.saturating_sub(self.last.0) > KEEPALIVE;
        let remind = self.reminds(now);
        self.reminders += u32::from(remind);
        let signal = self.peer_id != 0 && self.signal_at.is_some_and(|at| at <= now);
        if out.is_empty()
            && self.peer_id != 0
            && (silent || remind || signal || self.ack_at.is_some_and(|at| at <= now))
        {
            // Whatever carries data carries the acknowledgement too; this one stands alone.
            let packet = self.packet(0, 0, Vec::new());
            out.push(packet.encode(None));
        }
        if signal {
            self.signalled(now);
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

    /// Whether it is time to call a packet missing again. Java I2P waits for the third time, and after
    /// a burst of losses nothing else arrives that we would answer.
    fn reminds(&self, now: u64) -> bool {
        if self.early.is_empty() {
            return false;
        }
        let pause = self.rtt.map_or(0, |(mean, _)| whole(mean / 2.0)).max(REMIND_AFTER);
        let pause = pause << self.reminders.saturating_sub(2).min(4);
        now.saturating_sub(self.last.0.max(self.last.1)) >= pause
    }

    /// Sends lost packets again.
    fn resend(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        let Some((oldest, sent)) = self.in_flight.first_key_value() else { return };
        let (oldest, tries) = (*oldest, sent.tries);
        // Tunnels reorder packets: one that others overtook is lost only if it had ample time to
        // arrive and be acknowledged. Peers report seldom, so counting reports would take long.
        let patience = self.rtt.map_or(self.rto, |(mean, deviation)| whole(6.0_f64.mul_add(deviation, mean)));
        if self.is_choked(now) {
            // Its buffer is full and it drops what we send. Java I2P says "go on" only when a packet
            // comes that it can take, so ask with the oldest.
            let pause = (patience.max(MIN_RTO) << self.asked.min(MAX_TRIES)).min(CHOKE_AGAIN.max(patience));
            if now.saturating_sub(sent.at) >= pause {
                self.asked += 1;
                self.send_again(oldest, now, out);
            }
            return;
        }
        let quiet = now.saturating_sub(sent.at.max(self.progress));
        if tries > 0 && quiet >= self.rto.max(self.pause(sent.reported)) {
            if !matches!(self.recovery, Recovery::Probing(_)) {
                self.recovery = Recovery::Probing(now);
                self.shrunk = 0;
                self.shrink(oldest, 0.5, now);
            }
            self.stuck = true;
            let probes: Vec<u32> = self.in_flight.keys().copied().take(PROBES).collect();
            for seq in probes {
                self.tally.late += 1;
                self.send_again(seq, now, out);
            }
            self.rto = (self.rto * 2).min(self.max_rto());
            return;
        }
        let missing: Vec<u32> = self
            .in_flight
            .iter()
            .filter(|(_, sent)| {
                sent.missing && now.saturating_sub(sent.at) >= patience.max(self.pause(sent.reported))
            })
            .map(|(seq, _)| *seq)
            .take(MAX_AGAIN)
            .collect();
        for seq in &missing {
            if let Some(sent) = self.in_flight.get_mut(seq) {
                sent.reported += 1;
            }
            self.send_again(*seq, now, out);
        }
        if let Some(seq) = missing.last() {
            self.shrink(*seq, CUBIC.0, now);
        }
        self.refill(now, out);
        if tries == 0 {
            self.send_again(0, now, out); // The opening packet, for the first time.
        }
    }

    /// Sends again what a broken path swallowed, as far as the window allows.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "between 1 and 128")]
    fn refill(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        let Recovery::Refilling(since) = self.recovery else { return };
        let lost: Vec<u32> =
            self.in_flight.iter().filter(|(_, sent)| sent.at < since).map(|(seq, _)| *seq).collect();
        if lost.is_empty() {
            self.recovery = Recovery::None;
        }
        let room = (self.window as usize).saturating_sub(self.in_flight.len() - lost.len());
        for seq in lost.into_iter().take(room.min(MAX_AGAIN)) {
            self.send_again(seq, now, out);
        }
    }

    /// Sends one packet in flight, or ends the stream if that was tried too often.
    fn send_again(&mut self, seq: u32, now: u64, out: &mut Vec<Vec<u8>>) {
        let choked = self.is_choked(now);
        let Some(sent) = self.in_flight.get_mut(&seq) else { return };
        if sent.tries >= MAX_TRIES && !choked {
            self.dead = true;
            return;
        }
        self.retransmitted += u64::from(sent.tries > 0);
        sent.tries += 1;
        sent.at = now;
        sent.missing = false;
        let (flags, payload) = (sent.flags, sent.payload.clone());
        let packet = self.packet(seq, flags, payload);
        out.push(self.encode(&packet));
    }

    /// Packs and sends new data as far as the window allows.
    #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "between 1 and 128")]
    fn send_new(&mut self, now: u64, out: &mut Vec<Vec<u8>>) {
        if !self.open || self.is_choked(now) {
            return;
        }
        if self.in_flight.is_empty() {
            self.progress = now; // The timeout counts from here.
        }
        while self.in_flight.len() < self.window as usize {
            let oldest = self.in_flight.first_key_value().map_or(self.next_seq, |(seq, _)| *seq);
            if self.cramped && self.next_seq.saturating_sub(oldest) >= MAX_AHEAD {
                return;
            }
            let size = self.unsent.len().min(self.payload_size);
            let last = self.closing && size == self.unsent.len() && !self.close_sent;
            if size == 0 && !last {
                return;
            }
            let payload: Vec<u8> = self.unsent.drain(..size).collect();
            let flags = if last { CLOSE } else { 0 };
            self.close_sent |= last;
            self.tally.sent += 1;
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            let packet = self.packet(seq, flags, payload.clone());
            out.push(self.encode(&packet));
            self.in_flight
                .insert(seq, Sent { payload, flags, at: now, tries: 1, missing: false, reported: 0 });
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
        // Java I2P goes on only when it is told so: a packet without a delay changes nothing for it.
        packet.delay = if self.choking { Some(u16::MAX) } else { self.releasing.then_some(0) };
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
