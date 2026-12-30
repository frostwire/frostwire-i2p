// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Key changes in one direction of a garlic session.

use crate::crypto::{Key, KeyPair};

/// Our half of the Diffie-Hellman ratchet in one direction.
#[derive(Default)]
pub(super) struct Ratchet {
    /// Our newest key and its number.
    pub(super) ours: Option<(u16, KeyPair)>,
    /// The peer's newest key and its number.
    pub(super) theirs: Option<(u16, [u8; 32])>,
}

impl Ratchet {
    /// Generates our next key unless the direction has used every key number.
    pub(super) fn advance(&mut self) -> Option<()> {
        let id = self.ours.as_ref().map_or(Some(0), |(id, _)| id.checked_add(1))?;
        self.ours = Some((id, KeyPair::generate()));
        Some(())
    }

    /// Both keys' shared secret and the number of the tag set it makes.
    pub(super) fn agree(&self) -> Option<(Key, u16)> {
        let (our_id, ours) = self.ours.as_ref()?;
        let (their_id, theirs) = self.theirs.as_ref()?;
        let id = our_id.checked_add(*their_id)?.checked_add(1)?;
        Some((ours.dh(theirs).ok()?, id))
    }
}
