// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The data phase of an SSU2 session, without sockets or clocks.
//!
//! [`Session::receive`] takes a packet and returns what it brought: messages, and blocks for the
//! peer test and relay machinery. [`Session::send`] queues a message; [`Session::poll`] makes the
//! packets that should go out now: new data within the congestion window, data of lost packets
//! again in new packets, acknowledgements, keepalives. Every packet has a new number, as the spec
//! requires; what a lost packet carried is sent again, the packet itself never.
//!
//! Congestion control counts bytes, as TCP's NewReno does (RFC 5681, RFC 9002): slow start, half
//! the window at a loss once per round trip, a retransmission timeout after RFC 6298.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;

use super::blocks::{self, Block, MAX_CHALLENGE};
use super::handshake::{DataKeys, MAX_PACKET};
use super::header::{DATA, Header, SHORT, mask_rest, mask_short};
use crate::crypto::{TAG_LEN, open, random, seal};
use crate::error::{Error, Result};
use crate::i2np::Message;

/// The largest payload of a data packet.
pub const MAX_PAYLOAD: usize = MAX_PACKET - SHORT - TAG_LEN;
/// Room kept in each data packet for acknowledgements and small blocks.
const RESERVE: usize = 64;
/// The smallest packet we make: what an IPv6 path of the smallest MTU, 1280, carries.
pub const MIN_PACKET: usize = 1280 - 48;
/// The most fragments of one message: 64 KiB in fragments of about 1.3 KiB.
const MAX_FRAGMENTS: usize = 64;
/// Bytes of messages waiting to be sent before new ones are dropped, as a congested link would.
const MAX_QUEUED: usize = 512 * 1024;
/// Blocks that must arrive, waiting to be sent, before new ones are dropped. More than all the peer
/// tests and introductions we help with at once need.
const MAX_CONTROLS: usize = 256;
/// Messages being put together at once.
const MAX_PARTIAL: usize = 64;
/// How long a message may take to arrive whole, in milliseconds.
const PARTIAL_FOR: u64 = 20_000;
/// The largest message we put together.
const MAX_MESSAGE: usize = 64 * 1024;
/// Message IDs remembered to drop a message that comes twice.
const MAX_RECENT: usize = 2048;
/// Packet numbers below the highest received that we still track.
const WINDOW: u32 = 512;
/// Ranges in an acknowledgement we send.
const MAX_ACK_RANGES: usize = 32;
/// The congestion window at the start, in bytes.
const INITIAL_WINDOW: usize = 8 * MAX_PACKET;
/// The smallest congestion window.
const MIN_WINDOW: usize = 2 * MAX_PACKET;
/// The largest congestion window.
const MAX_WINDOW: usize = 512 * 1024;
/// The retransmission timeout before any round trip was measured, and its bounds, in ms.
const RTO: (u64, u64, u64) = (1_000, 250, 30_000);
/// A packet is lost when this many later ones were acknowledged.
const REORDER: u32 = 3;
/// After this many timeouts in a row without hearing anything, the session is dead.
const MAX_TIMEOUTS: u32 = 8;
/// How long without receiving anything before the session is dead, in ms.
const SILENT_FOR: u64 = 5 * 60_000;
/// Send something at least this often, so that NATs keep their mapping open, in ms.
const KEEPALIVE: u64 = 20_000;
/// How long without hearing anything before a keepalive asks for an answer, in ms. Otherwise a
/// peer with nothing to say would stay silent, and the session would look dead.
const PING_AFTER: u64 = 60_000;
/// How long we wait before acknowledging, at most, in ms.
const ACK_DELAY: u64 = 150;
/// How long a path challenge to a new address may take, in ms.
const PATH_FOR: u64 = 5_000;
/// How often the challenge goes out again while unanswered, in ms.
const PATH_AGAIN: u64 = 1_000;
/// The termination reason "termination received".
pub const TERMINATION_RECEIVED: u8 = 1;

/// What a received packet brought.
#[derive(Debug)]
pub enum Event {
    /// A message, whole.
    Message(Message),
    /// A block for the peer test or relay machinery, or a token, tag or address.
    Block(Block),
    /// The other side closed the session for this reason.
    Closed(u8),
    /// The other side moved to this address, and proved it.
    Moved(SocketAddr),
}

/// A message being sent.
struct Outgoing {
    /// Its ID.
    id: u32,
    /// Its fragments: data, whether acknowledged, whether in a packet not yet acknowledged or lost.
    fragments: Vec<Fragment>,
    /// When it expires, in ms.
    expires: u64,
}

/// A challenge to an address the other side seems to have moved to.
struct Probe {
    /// The new address.
    at: SocketAddr,
    /// What must come back.
    data: Vec<u8>,
    /// When we give up, in ms.
    deadline: u64,
    /// When to send the challenge (again), in ms.
    next: u64,
}

/// One fragment of a message being sent.
struct Fragment {
    /// The block to send.
    block: Block,
    /// Acknowledged.
    acked: bool,
    /// In a packet that is neither acknowledged nor lost.
    flying: bool,
}

/// A packet sent and not yet acknowledged or lost.
struct Sent {
    /// When, in ms.
    at: u64,
    /// Its size, as far as it counts in `in_flight`: 0 after a retransmission timeout.
    size: usize,
    /// Whether it counts for congestion control and must be acknowledged.
    eliciting: bool,
    /// The fragments it carried: message ID and index.
    fragments: Vec<(u32, usize)>,
    /// Blocks that must arrive and are sent again if lost: relay, peer test.
    controls: Vec<Block>,
}

/// A message being put together.
struct Partial {
    /// Header and first part.
    first: Option<Vec<u8>>,
    /// Later parts by number.
    rest: BTreeMap<u8, Vec<u8>>,
    /// The number of the last part, once known.
    last: Option<u8>,
    /// Bytes so far.
    size: usize,
    /// When the first piece came.
    started: u64,
}

/// The data phase of one session.
pub struct Session {
    /// Keys.
    keys: DataKeys,
    /// The connection ID we send to.
    theirs_id: u64,
    /// Where the other side is.
    pub peer: SocketAddr,
    /// The largest packet we send to it.
    max_packet: usize,
    /// The number of our next packet.
    next: u32,
    /// The highest packet number received, and which of the [`WINDOW`] below it came.
    top: Option<u32>,
    /// Bit `i` set: packet `top - 1 - i` came.
    below: u128x4,
    /// Packets received that elicit an acknowledgement we have not sent.
    unacked: u32,
    /// When an acknowledgement is due, in ms.
    ack_due: Option<u64>,
    /// Messages waiting or in flight.
    outgoing: VecDeque<Outgoing>,
    /// Bytes waiting in `outgoing`.
    queued: usize,
    /// Packets in flight by number.
    flying: BTreeMap<u32, Sent>,
    /// Bytes in flight that count for congestion.
    in_flight: usize,
    /// Congestion window, and slow start threshold.
    window: (usize, usize),
    /// Packets numbered at or below this are part of the last loss we reacted to.
    recovery: Option<u32>,
    /// Smoothed round trip, its variation, and the retransmission timeout, in ms.
    rtt: (Option<u64>, u64, u64),
    /// Timeouts in a row.
    timeouts: u32,
    /// Blocks to send that must arrive.
    controls: VecDeque<Block>,
    /// Blocks to send once: path responses, tokens, addresses.
    once: VecDeque<Block>,
    /// Messages being put together.
    partial: HashMap<u32, Partial>,
    /// IDs of messages received lately, oldest first.
    recent: (VecDeque<u32>, HashSet<u32>),
    /// When we last sent and received, in ms.
    last: (u64, u64),
    /// A challenge to a new address.
    probe: Option<Probe>,
    /// Packets received from the other side.
    pub received: u64,
    /// Whether we sent or received a termination.
    pub closed: bool,
}

/// A 512-bit set.
#[derive(Default, Clone, Copy)]
#[allow(non_camel_case_types)]
struct u128x4([u128; 4]);

impl u128x4 {
    /// Whether bit `i` is set.
    fn get(&self, i: u32) -> bool {
        let (word, bit) = (usize::try_from(i / 128).unwrap_or(usize::MAX), i % 128);
        self.0.get(word).is_some_and(|w| w >> bit & 1 == 1)
    }

    /// Sets bit `i`.
    fn set(&mut self, i: u32) {
        let (word, bit) = (usize::try_from(i / 128).unwrap_or(usize::MAX), i % 128);
        if let Some(w) = self.0.get_mut(word) {
            *w |= 1 << bit;
        }
    }

    /// Moves every bit up by `n`, and sets bit `n - 1` if `fill`: the old top.
    fn shift(&mut self, n: u32, fill: bool) {
        if n > WINDOW {
            *self = Self::default();
            return;
        }
        for _ in 0..n {
            let mut carry = 0;
            for w in &mut self.0 {
                let next = *w >> 127;
                *w = (*w << 1) | carry;
                carry = next;
            }
        }
        if fill && n > 0 {
            self.set(n.saturating_sub(1));
        }
    }
}

impl Session {
    /// A session after the handshake, sending to `theirs_id` at `peer`.
    pub fn new(keys: DataKeys, theirs_id: u64, peer: SocketAddr, now: u64) -> Self {
        Self {
            keys,
            theirs_id,
            peer,
            max_packet: super::handshake::max_packet(peer, None),
            next: 0,
            top: None,
            below: u128x4::default(),
            unacked: 0,
            ack_due: None,
            outgoing: VecDeque::new(),
            queued: 0,
            flying: BTreeMap::new(),
            in_flight: 0,
            window: (INITIAL_WINDOW, MAX_WINDOW),
            recovery: None,
            rtt: (None, 0, RTO.0),
            timeouts: 0,
            controls: VecDeque::new(),
            once: VecDeque::new(),
            partial: HashMap::new(),
            recent: (VecDeque::new(), HashSet::new()),
            last: (now, now),
            probe: None,
            received: 0,
            closed: false,
        }
    }

    /// Sends no packet larger than `size` bytes: for a peer whose MTU is below 1500, or one we
    /// reach over IPv6. Kept between [`MIN_PACKET`] and the largest we make.
    pub fn set_max_packet(&mut self, size: usize) {
        self.max_packet = size.clamp(MIN_PACKET, MAX_PACKET);
    }

    /// The payload of our largest packet.
    const fn max_payload(&self) -> usize {
        self.max_packet.saturating_sub(SHORT + TAG_LEN)
    }

    /// Alice's first packet number is 1: Session Confirmed was 0.
    pub const fn skip_first(&mut self) {
        self.next = 1;
    }

    /// Bob acknowledges Session Confirmed, packet 0, right away.
    pub fn confirmed(&mut self, now: u64) {
        self.mark_received(0);
        self.ack_due = Some(now);
    }

    /// Returns whether the message fit in the send queue.
    pub fn send(&mut self, message: &Message, now: u64) -> bool {
        let short = message.to_short();
        if self.queued.saturating_add(short.len()) > MAX_QUEUED || short.len() > MAX_MESSAGE {
            return false;
        }
        let id = message.id;
        // Room for the block headers, the acknowledgement and small blocks.
        let first_data = self.max_payload().saturating_sub(RESERVE + 3);
        let follow_data = first_data.saturating_sub(5);
        let fragments = if short.len() <= first_data {
            vec![Fragment { block: Block::I2np(short.clone()), acked: false, flying: false }]
        } else {
            let (first, rest) = short.split_at(first_data);
            let mut fragments = vec![Fragment {
                block: Block::FirstFragment { id, data: first.to_vec() },
                acked: false,
                flying: false,
            }];
            let parts: Vec<&[u8]> = rest.chunks(follow_data).collect();
            let count = parts.len();
            if count >= MAX_FRAGMENTS {
                return false;
            }
            for (number, part) in (1u8..).zip(parts) {
                let last = usize::from(number) == count;
                let block = Block::FollowOn { id, number, last, data: part.to_vec() };
                fragments.push(Fragment { block, acked: false, flying: false });
            }
            fragments
        };
        self.queued = self.queued.saturating_add(fragments.iter().map(|f| f.block.size()).sum::<usize>());
        let expires = message.expires.max(now.saturating_add(1000));
        self.outgoing.push_back(Outgoing { id, fragments, expires });
        true
    }

    /// Whether a packet holds this block. What counts is its size as [`Block::size`] gives it: that
    /// of a router info before it is zipped.
    pub fn fits(&self, block: &Block) -> bool {
        block.size() <= self.max_payload().saturating_sub(RESERVE)
    }

    /// Queues a block that must arrive, such as a relay or peer test block. One too big for a
    /// packet is dropped, as is one more than [`MAX_CONTROLS`].
    pub fn send_control(&mut self, block: Block) {
        // A block that no packet holds would block the queue for good. The limit is for a peer that
        // goes on asking and acknowledges none of our answers.
        if self.fits(&block) && self.controls.len() < MAX_CONTROLS {
            self.controls.push_back(block);
        }
    }

    /// Queues a block to send once.
    pub fn send_once(&mut self, block: Block) {
        self.once.push_back(block);
    }

    /// Whether a packet's connection ID belongs to this session; the packet's ID is unmasked.
    /// Takes the packet and returns what it brought.
    ///
    /// # Errors
    /// If the packet fails to decrypt or is a duplicate; the session goes on.
    pub fn receive(&mut self, packet: &mut [u8], from: SocketAddr, now: u64) -> Result<Vec<Event>> {
        let mut copy = packet.to_vec();
        mask_rest(&mut copy, &self.keys.receive.k2)?;
        let header = Header::read_short(&copy)?;
        if header.kind != DATA {
            return Err(Error::Invalid("not a data packet"));
        }
        if self.seen(header.number) {
            return Err(Error::Invalid("duplicate packet"));
        }
        let (bytes, sealed) = copy.split_at_checked(SHORT).ok_or(Error::Truncated)?;
        let payload = open(&self.keys.receive.key, u64::from(header.number), bytes, sealed)?;
        let read = blocks::read(&payload)?;
        self.mark_received(header.number);
        self.received = self.received.saturating_add(1);
        self.last.1 = now;
        self.timeouts = 0;
        let mut events = Vec::new();
        let eliciting = read.iter().any(Block::elicits_ack);
        if eliciting {
            self.unacked = self.unacked.saturating_add(1);
            let immediate = header.flags[0] & 1 == 1 || self.unacked >= 2;
            let due = if immediate { now } else { now.saturating_add(self.ack_delay()) };
            self.ack_due = Some(self.ack_due.map_or(due, |at| at.min(due)));
        }
        if from != self.peer
            && from.is_ipv4() == self.peer.is_ipv4()
            && self.probe.as_ref().is_none_or(|probe| probe.at != from)
        {
            // A new address: it must answer a challenge before we send there. A session stays in
            // its address family, as the specification allows: packet sizes differ.
            let data = random::<16>().to_vec();
            self.probe = Some(Probe { at: from, data, deadline: now.saturating_add(PATH_FOR), next: now });
        }
        for block in read {
            let ends = matches!(block, Block::Termination { .. });
            self.take(block, now, &mut events);
            // Only padding may follow it; whatever else does gets no say.
            if ends {
                break;
            }
        }
        Ok(events)
    }

    /// Handles one received block.
    fn take(&mut self, block: Block, now: u64, events: &mut Vec<Event>) {
        match block {
            Block::I2np(data) => self.deliver(&data, events),
            Block::FirstFragment { id, data } => self.piece(id, None, data, false, now, events),
            Block::FollowOn { id, number, last, data } => {
                self.piece(id, Some(number), data, last, now, events);
            }
            Block::Ack { through, count, ranges } => self.acked(through, count, &ranges, now),
            Block::Termination { reason, .. } => {
                if !self.closed && reason != TERMINATION_RECEIVED {
                    self.once.push_back(Block::Termination {
                        received: self.received,
                        reason: TERMINATION_RECEIVED,
                    });
                }
                self.closed = true;
                events.push(Event::Closed(reason));
            }
            Block::PathChallenge(data) if data.len() <= MAX_CHALLENGE => {
                self.once.push_back(Block::PathResponse(data));
            }
            Block::PathResponse(data) => {
                if self.probe.as_ref().is_some_and(|probe| probe.data == data)
                    && let Some(probe) = self.probe.take()
                {
                    self.peer = probe.at;
                    events.push(Event::Moved(probe.at));
                }
            }
            Block::DateTime(_)
            | Block::Padding(_)
            | Block::FirstPacketNumber(_)
            | Block::Congestion(_)
            | Block::PathChallenge(_) => {}
            other => events.push(Event::Block(other)),
        }
    }

    /// A whole message in short form.
    fn deliver(&mut self, data: &[u8], events: &mut Vec<Event>) {
        if let Ok(message) = Message::from_short(data)
            && self.first_time(message.id)
        {
            events.push(Event::Message(message));
        }
    }

    /// Whether a message ID is new; remembers it.
    fn first_time(&mut self, id: u32) -> bool {
        let (order, set) = &mut self.recent;
        if !set.insert(id) {
            return false;
        }
        order.push_back(id);
        if order.len() > MAX_RECENT
            && let Some(old) = order.pop_front()
        {
            set.remove(&old);
        }
        true
    }

    /// A piece of a message: the first (`number` none) or a later one.
    fn piece(
        &mut self,
        id: u32,
        number: Option<u8>,
        data: Vec<u8>,
        last: bool,
        now: u64,
        events: &mut Vec<Event>,
    ) {
        if self.recent.1.contains(&id) {
            return;
        }
        if !self.partial.contains_key(&id) {
            self.forget_partial(now);
            if self.partial.len() >= MAX_PARTIAL {
                return;
            }
        }
        let partial = self.partial.entry(id).or_insert_with(|| Partial {
            first: None,
            rest: BTreeMap::new(),
            last: None,
            size: 0,
            started: now,
        });
        let known = number.map_or(partial.first.is_some(), |number| partial.rest.contains_key(&number));
        if known {
            // Sent again, as our acknowledgement was lost. It must not count twice.
            return;
        }
        let size = partial.size.saturating_add(data.len());
        if size > MAX_MESSAGE || usize::from(number.unwrap_or(0)) >= MAX_FRAGMENTS {
            self.partial.remove(&id);
            return;
        }
        partial.size = size;
        match number {
            None => partial.first = Some(data),
            Some(number) => {
                if last {
                    partial.last = Some(number);
                }
                partial.rest.insert(number, data);
            }
        }
        let complete = partial.first.is_some()
            && partial.last.is_some_and(|last| (1..=last).all(|n| partial.rest.contains_key(&n)));
        if !complete {
            return;
        }
        let Some(partial) = self.partial.remove(&id) else { return };
        let mut whole = partial.first.unwrap_or_default();
        for part in partial.rest.into_values() {
            whole.extend_from_slice(&part);
        }
        self.deliver(&whole, events);
    }

    /// Forgets messages that take too long to arrive whole.
    fn forget_partial(&mut self, now: u64) {
        self.partial.retain(|_, partial| now.saturating_sub(partial.started) < PARTIAL_FOR);
    }

    /// Whether a packet number came already, or is too old to tell.
    fn seen(&self, number: u32) -> bool {
        match self.top {
            None => false,
            Some(top) if number > top => false,
            Some(top) if number == top => true,
            Some(top) => {
                let distance = top.saturating_sub(number);
                distance > WINDOW || self.below.get(distance.saturating_sub(1))
            }
        }
    }

    /// Records a received packet number.
    fn mark_received(&mut self, number: u32) {
        match self.top {
            None => self.top = Some(number),
            Some(top) if number > top => {
                self.below.shift(number.saturating_sub(top), true);
                self.top = Some(number);
            }
            Some(top) => {
                let distance = top.saturating_sub(number);
                if distance > 0 && distance <= WINDOW {
                    self.below.set(distance.saturating_sub(1));
                }
            }
        }
    }

    /// The acknowledgement block for what we received.
    fn ack_block(&self) -> Option<Block> {
        let top = self.top?;
        let limit = top.min(WINDOW);
        let mut i = 0u32;
        let mut count = 0u8;
        while i < limit && count < u8::MAX && self.below.get(i) {
            count = count.saturating_add(1);
            i = i.saturating_add(1);
        }
        let mut ranges = Vec::new();
        while i < limit && ranges.len() < MAX_ACK_RANGES {
            let mut missing = 0u8;
            while i < limit && missing < u8::MAX && !self.below.get(i) {
                missing = missing.saturating_add(1);
                i = i.saturating_add(1);
            }
            let mut got = 0u8;
            while i < limit && got < u8::MAX && self.below.get(i) {
                got = got.saturating_add(1);
                i = i.saturating_add(1);
            }
            if got == 0 {
                break;
            }
            ranges.push((missing, got));
        }
        Some(Block::Ack { through: top, count, ranges })
    }

    /// How long an acknowledgement may wait.
    fn ack_delay(&self) -> u64 {
        self.rtt.0.map_or(ACK_DELAY, |rtt| (rtt / 6).clamp(10, ACK_DELAY))
    }

    /// The packets in flight that an acknowledgement names. Only those are looked at: one block can
    /// name a hundred thousand numbers.
    fn named(&self, through: u32, count: u8, ranges: &[(u8, u8)]) -> Vec<u32> {
        let mut numbers: Vec<u32> = Vec::new();
        let Some(&lowest) = self.flying.keys().next() else { return numbers };
        // The numbers that a run of `n` from `top` down names, and what comes below it.
        let mut run = |top: u32, n: u32| {
            let below = top.checked_sub(n);
            if n > 0 {
                let bottom = below.map_or(0, |below| below.saturating_add(1));
                numbers.extend(self.flying.range(bottom..=top).map(|(number, _)| *number));
            }
            below
        };
        let mut at = run(through, u32::from(count).saturating_add(1));
        for &(missing, got) in ranges {
            let Some(top) = at.and_then(|at| at.checked_sub(u32::from(missing))) else { break };
            if top < lowest {
                break;
            }
            at = run(top, u32::from(got));
        }
        numbers
    }

    /// Takes an acknowledgement of our packets.
    fn acked(&mut self, through: u32, count: u8, ranges: &[(u8, u8)], now: u64) {
        // Nobody can have received what we have not sent.
        if through >= self.next {
            return;
        }
        let numbers = self.named(through, count, ranges);
        let mut newest: Option<(u32, u64, bool)> = None;
        for number in numbers {
            let Some(sent) = self.flying.remove(&number) else { continue };
            if newest.is_none_or(|(n, ..)| number > n) {
                newest = Some((number, sent.at, sent.eliciting));
            }
            if sent.eliciting {
                self.in_flight = self.in_flight.saturating_sub(sent.size);
                self.grow(sent.size, number);
            }
            for (id, index) in sent.fragments {
                self.fragment_acked(id, index);
            }
        }
        if let Some((_, sent_at, true)) = newest {
            self.sample(now.saturating_sub(sent_at));
        }
        self.timeouts = 0;
        // Older packets than three acknowledged ones are lost.
        let lost: Vec<u32> = self
            .flying
            .keys()
            .copied()
            .filter(|n| through >= REORDER && *n <= through.saturating_sub(REORDER))
            .collect();
        if !lost.is_empty() {
            self.lose(&lost);
        }
        self.outgoing.retain(|message| !message.fragments.iter().all(|fragment| fragment.acked));
        self.recount();
    }

    /// Marks a fragment acknowledged.
    fn fragment_acked(&mut self, id: u32, index: usize) {
        if let Some(fragment) = self
            .outgoing
            .iter_mut()
            .find(|message| message.id == id)
            .and_then(|message| message.fragments.get_mut(index))
        {
            fragment.acked = true;
            fragment.flying = false;
        }
    }

    /// Grows the window for `size` acknowledged bytes.
    fn grow(&mut self, size: usize, number: u32) {
        if self.recovery.is_some_and(|recovery| number <= recovery) {
            return;
        }
        let (window, threshold) = self.window;
        let more = if window < threshold {
            size
        } else {
            MAX_PACKET.saturating_mul(size).checked_div(window).unwrap_or(size)
        };
        self.window.0 = window.saturating_add(more).min(MAX_WINDOW);
    }

    /// Takes a round trip sample, as RFC 6298 does.
    fn sample(&mut self, rtt: u64) {
        let (srtt, var) = match self.rtt.0 {
            None => (rtt, rtt / 2),
            Some(srtt) => {
                let var = (self.rtt.1.saturating_mul(3) / 4).saturating_add(srtt.abs_diff(rtt) / 4);
                ((srtt.saturating_mul(7) / 8).saturating_add(rtt / 8), var)
            }
        };
        let rto = srtt.saturating_add(var.saturating_mul(4).max(10)).clamp(RTO.1, RTO.2);
        self.rtt = (Some(srtt), var, rto);
    }

    /// Packets declared lost: their fragments and controls go out again in new packets.
    fn lose(&mut self, numbers: &[u32]) {
        let mut last = None;
        for number in numbers {
            let Some(sent) = self.flying.remove(number) else { continue };
            if sent.eliciting {
                self.in_flight = self.in_flight.saturating_sub(sent.size);
                last = last.max(Some(*number));
            }
            for (id, index) in sent.fragments {
                if let Some(fragment) = self
                    .outgoing
                    .iter_mut()
                    .find(|message| message.id == id)
                    .and_then(|message| message.fragments.get_mut(index))
                {
                    fragment.flying = false;
                }
            }
            for block in sent.controls {
                self.controls.push_front(block);
            }
        }
        // React once per round trip: packets sent before we reacted belong to the same loss, even if
        // theirs shows only after later ones were acknowledged.
        if last > self.recovery {
            let half = (self.window.0 / 2).max(MIN_WINDOW);
            self.window = (half, half);
            self.recovery = Some(self.next.saturating_sub(1));
        }
    }

    /// When [`Session::poll`] has something to do next, in ms.
    pub fn wakeup(&self) -> u64 {
        // To keep the session alive, and to end it once the other side has been silent too long.
        let silent = self.last.1.saturating_add(SILENT_FOR).saturating_add(1);
        let mut at = self.last.0.saturating_add(KEEPALIVE).min(silent);
        if let Some(due) = self.ack_due {
            at = at.min(due);
        }
        if let Some(oldest) = self.flying.values().filter(|sent| sent.eliciting).map(|sent| sent.at).min() {
            at = at.min(oldest.saturating_add(self.rtt.2));
        }
        if let Some(probe) = &self.probe {
            at = at.min(probe.next.min(probe.deadline));
        }
        // What expires makes room, for what we send and in our memory.
        let expiring = self.outgoing.iter().map(|message| message.expires);
        let forgotten = self.partial.values().map(|partial| partial.started.saturating_add(PARTIAL_FOR));
        expiring.chain(forgotten).fold(at, u64::min)
    }

    /// Whether the session is dead: silent too long, or too many timeouts.
    pub fn is_dead(&self, now: u64) -> bool {
        now.saturating_sub(self.last.1) > SILENT_FOR || self.timeouts >= MAX_TIMEOUTS
    }

    /// The packets to send now, with where to send them.
    pub fn poll(&mut self, now: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        self.expire(now);
        self.forget_partial(now);
        // A retransmission timeout: what waited that long is lost, the window starts over.
        let rto = self.rtt.2;
        let timed_out: Vec<u32> = self
            .flying
            .iter()
            .filter(|(_, sent)| sent.eliciting && now.saturating_sub(sent.at) >= rto)
            .map(|(n, _)| *n)
            .collect();
        if !timed_out.is_empty() {
            self.lose(&timed_out);
            self.window.0 = MIN_WINDOW;
            // Packets sent a little later may still be acknowledged, but no longer count: they
            // would fill the small window, and nothing could go out until they time out too, after
            // twice the wait.
            for sent in self.flying.values_mut() {
                sent.size = 0;
            }
            self.in_flight = 0;
            self.rtt.2 = self.rtt.2.saturating_mul(2).min(RTO.2);
            self.timeouts = self.timeouts.saturating_add(1);
        }
        // A challenge to a new address goes there; nothing else does until it is answered.
        if self.probe.as_ref().is_some_and(|probe| now >= probe.deadline) {
            self.probe = None;
        }
        if let Some(probe) = self.probe.as_mut().filter(|probe| now >= probe.next) {
            probe.next = now.saturating_add(PATH_AGAIN);
            let (at, data) = (probe.at, probe.data.clone());
            if let Some((packet, _)) = self.packet(vec![Block::PathChallenge(data)], false, now) {
                out.push((at, packet));
            }
        }
        loop {
            let (blocks, fragments, controls, eliciting) = self.fill(now);
            if blocks.is_empty() {
                break;
            }
            let Some((packet, number)) = self.packet(blocks, eliciting, now) else { break };
            if eliciting {
                self.in_flight = self.in_flight.saturating_add(packet.len());
                self.flying
                    .insert(number, Sent { at: now, size: packet.len(), eliciting, fragments, controls });
            }
            out.push((self.peer, packet));
        }
        if out.is_empty() && now.saturating_sub(self.last.0) >= KEEPALIVE && !self.closed {
            // Keeps NAT mappings open; elicits nothing, unless we have heard nothing for a while:
            // then a path challenge asks for a path response.
            let mut blocks = vec![Block::DateTime(crate::i2np::seconds(now))];
            if now.saturating_sub(self.last.1) >= PING_AFTER {
                blocks.push(Block::PathChallenge(random::<8>().to_vec()));
            }
            if let Some((packet, _)) = self.packet(blocks, false, now) {
                out.push((self.peer, packet));
            }
        }
        out
    }

    /// Counts again the bytes waiting to be sent.
    fn recount(&mut self) {
        self.queued = self
            .outgoing
            .iter()
            .map(|message| message.fragments.iter().map(|f| f.block.size()).sum::<usize>())
            .sum();
    }

    /// Drops messages that expired.
    fn expire(&mut self, now: u64) {
        let before = self.outgoing.len();
        self.outgoing.retain(|message| message.expires > now);
        if self.outgoing.len() != before {
            self.recount();
        }
    }

    /// Chooses the blocks of the next packet.
    #[allow(clippy::type_complexity)]
    fn fill(&mut self, now: u64) -> (Vec<Block>, Vec<(u32, usize)>, Vec<Block>, bool) {
        let mut blocks = Vec::new();
        let mut room = self.max_payload();
        let ack_now = self.ack_due.is_some_and(|due| due <= now);
        let mut fragments = Vec::new();
        let mut controls = Vec::new();
        while let Some(block) = self.once.front() {
            let len = block.size();
            if len > room {
                break;
            }
            room = room.saturating_sub(len);
            if let Some(block) = self.once.pop_front() {
                blocks.push(block);
            }
        }
        let window_open = self.in_flight < self.window.0;
        if window_open {
            while let Some(block) = self.controls.front() {
                let len = block.size();
                if len > room.saturating_sub(RESERVE / 2) {
                    break;
                }
                room = room.saturating_sub(len);
                if let Some(block) = self.controls.pop_front() {
                    controls.push(block.clone());
                    blocks.push(block);
                }
            }
            'messages: for message in &mut self.outgoing {
                for (index, fragment) in message.fragments.iter_mut().enumerate() {
                    if fragment.acked || fragment.flying {
                        continue;
                    }
                    let len = fragment.block.size();
                    if len > room.saturating_sub(RESERVE / 2) {
                        break 'messages;
                    }
                    room = room.saturating_sub(len);
                    fragment.flying = true;
                    fragments.push((message.id, index));
                    blocks.push(fragment.block.clone());
                }
            }
        }
        let eliciting = blocks.iter().any(Block::elicits_ack);
        if (ack_now || eliciting || !blocks.is_empty())
            && let Some(ack) = self.ack_block()
            && ack.size() <= room
        {
            blocks.push(ack);
            self.ack_due = None;
            self.unacked = 0;
        }
        (blocks, fragments, controls, eliciting)
    }

    /// Seals blocks into the next packet. Returns it and its number.
    fn packet(&mut self, mut blocks: Vec<Block>, eliciting: bool, now: u64) -> Option<(Vec<u8>, u32)> {
        let number = self.next;
        self.next = self.next.checked_add(1)?;
        let mut payload = blocks::write(&blocks);
        if payload.len() < 8 {
            Block::Padding(8usize.saturating_sub(payload.len())).write(&mut payload);
        }
        blocks.clear();
        // Ask for an immediate acknowledgement when the window is nearly full.
        let immediate = eliciting && self.in_flight.saturating_mul(3) >= self.window.0.saturating_mul(2);
        let header = Header::short(DATA, self.theirs_id, number, [u8::from(immediate), 0, 0]).short_bytes();
        let mut packet = header.to_vec();
        packet.extend_from_slice(&seal(&self.keys.send.key, u64::from(number), &header, &payload));
        mask_short(&mut packet, &self.keys.send.k1, &self.keys.send.k2).ok()?;
        self.last.0 = now;
        Some((packet, number))
    }

    /// A packet that closes the session for `reason`.
    pub fn close(&mut self, reason: u8, now: u64) -> Option<Vec<u8>> {
        self.closed = true;
        let mut blocks = vec![Block::Termination { received: self.received, reason }];
        if let Some(ack) = self.ack_block() {
            blocks.insert(0, ack);
        }
        self.packet(blocks, false, now).map(|(packet, _)| packet)
    }

    /// Messages waiting to be sent or acknowledged.
    pub fn backlog(&self) -> usize {
        self.outgoing.len()
    }
}
