// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The open SSU2 sessions of an endpoint, and which of them have something to do.
//!
//! A busy router has hundreds of sessions, and every datagram concerns one. Looking at all of them
//! each time is what most of its processor time went to. So each session is filed under the time at
//! which it next has something to do, and whoever takes a session to change it files it under "now":
//! there is no other way to change one, so none can be forgotten.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;

use super::session::Session;
use crate::crypto::Key;
use crate::data::Hash;

/// An open session as peer tests and relays see it: ID, router and address.
pub type Listed = (u64, Hash, SocketAddr);

/// The open sessions, as peer tests and relays see them.
pub trait Links {
    /// The router and address of a session.
    fn link(&self, id: u64) -> Option<(Hash, SocketAddr)>;

    /// All of them, in no particular order.
    fn links(&self) -> Box<dyn Iterator<Item = Listed> + '_>;
}

impl Links for Vec<Listed> {
    fn link(&self, id: u64) -> Option<(Hash, SocketAddr)> {
        self.iter().find(|(ours, ..)| *ours == id).map(|(_, router, at)| (*router, *at))
    }

    fn links(&self) -> Box<dyn Iterator<Item = Listed> + '_> {
        Box::new(self.iter().copied())
    }
}

/// A session after its handshake.
pub(super) struct Open {
    /// The router.
    pub(super) router: Hash,
    /// The data phase.
    pub(super) session: Session,
    /// Alice: Session Confirmed, sent again until Bob sends anything.
    pub(super) confirming: Option<Confirming>,
    /// Bob: the key of Session Confirmed headers, to acknowledge one that comes again.
    pub(super) confirmed_k2: Option<Key>,
}

/// Session Confirmed, until Bob answers.
pub(super) struct Confirming {
    /// Its packets.
    pub(super) packets: Vec<Vec<u8>>,
    /// When to send them again, and the wait after that.
    pub(super) again: (u64, u64),
    /// When we give up on the session.
    pub(super) deadline: u64,
}

impl Open {
    /// When it has something to do next, in ms, if nothing happens before.
    fn wakeup(&self) -> u64 {
        let at = self.session.wakeup();
        self.confirming.as_ref().map_or(at, |it| at.min(it.again.0).min(it.deadline))
    }
}

/// The open sessions by our connection ID.
#[derive(Default)]
pub(super) struct Sessions {
    /// Each with the time under which it is filed in `due`.
    open: HashMap<u64, (Open, u64)>,
    /// When each has something to do, in ms, and its ID; 0 if it has now.
    due: BTreeSet<(u64, u64)>,
}

impl Sessions {
    /// How many there are.
    pub(super) fn len(&self) -> usize {
        self.open.len()
    }

    /// Whether there is one with this ID.
    pub(super) fn contains(&self, id: u64) -> bool {
        self.open.contains_key(&id)
    }

    /// The IDs.
    pub(super) fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        self.open.keys().copied()
    }

    /// The routers.
    pub(super) fn routers(&self) -> impl Iterator<Item = Hash> + '_ {
        self.open.values().map(|(open, _)| open.router)
    }

    /// Adds a session, which has something to do now.
    pub(super) fn insert(&mut self, id: u64, open: Open) {
        self.remove(id);
        self.open.insert(id, (open, 0));
        self.due.insert((0, id));
    }

    /// Takes a session out.
    pub(super) fn remove(&mut self, id: u64) -> Option<Open> {
        let (open, at) = self.open.remove(&id)?;
        self.due.remove(&(at, id));
        Some(open)
    }

    /// A session to change, which has something to do now.
    pub(super) fn get_mut(&mut self, id: u64) -> Option<&mut Open> {
        let (open, at) = self.open.get_mut(&id)?;
        if *at != 0 {
            self.due.remove(&(*at, id));
            self.due.insert((0, id));
            *at = 0;
        }
        Some(open)
    }

    /// The sessions that have something to do at `now`. Call [`Sessions::settle`] for each after.
    pub(super) fn due(&self, now: u64) -> Vec<u64> {
        self.due.iter().take_while(|(at, _)| *at <= now).map(|(_, id)| *id).collect()
    }

    /// Files a session that has done all it had to do at `now` under the next time.
    pub(super) fn settle(&mut self, id: u64, now: u64) {
        let Some((open, at)) = self.open.get_mut(&id) else { return };
        self.due.remove(&(*at, id));
        *at = open.wakeup().max(now.saturating_add(1));
        self.due.insert((*at, id));
    }

    /// When the first one has something to do, in ms.
    pub(super) fn wakeup(&self) -> Option<u64> {
        self.due.first().map(|(at, _)| *at)
    }
}

impl Links for Sessions {
    fn link(&self, id: u64) -> Option<(Hash, SocketAddr)> {
        self.open.get(&id).map(|(open, _)| (open.router, open.session.peer))
    }

    fn links(&self) -> Box<dyn Iterator<Item = Listed> + '_> {
        Box::new(self.open.iter().map(|(id, (open, _))| (*id, open.router, open.session.peer)))
    }
}
