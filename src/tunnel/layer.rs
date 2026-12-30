// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The AES layer each hop adds to a tunnel cell.
//!
//! Every hop encrypts the IV, then the data with that IV, then the IV again. The creator undoes
//! the layers of an inbound tunnel, and undoes them in advance for an outbound one, so that the
//! last hop reveals the plaintext.
#![expect(clippy::expect_used, reason = "A fixed cell always contains its IV.")]

use crate::crypto::AesCbc;
use crate::i2np::TUNNEL_DATA_LEN;

/// The IV and data of one tunnel cell.
pub type Cell = [u8; TUNNEL_DATA_LEN];

/// The two AES keys a hop uses.
pub struct LayerKeys {
    /// Encrypts the data.
    layer: AesCbc,
    /// Encrypts the IV.
    iv: AesCbc,
}

impl LayerKeys {
    /// Expands the keys.
    pub fn new(layer: &[u8; 32], iv: &[u8; 32]) -> Self {
        Self { layer: AesCbc::new(layer), iv: AesCbc::new(iv) }
    }

    /// What the hop does to a passing cell.
    pub fn encrypt(&self, cell: &mut Cell) {
        let (iv, data) = split(cell);
        self.iv.encrypt_block(iv);
        self.layer.encrypt(iv, data);
        self.iv.encrypt_block(iv);
    }

    /// Takes the hop's layer off.
    pub fn decrypt(&self, cell: &mut Cell) {
        let (iv, data) = split(cell);
        self.iv.decrypt_block(iv);
        self.layer.decrypt(iv, data);
        self.iv.decrypt_block(iv);
    }
}

/// Takes off the layers of all hops, the last hop's first.
pub fn peel(hops: &[LayerKeys], cell: &mut Cell) {
    for hop in hops.iter().rev() {
        hop.decrypt(cell);
    }
}

/// The IV and the data of a cell.
fn split(cell: &mut Cell) -> (&mut [u8; 16], &mut [u8]) {
    cell.split_first_chunk_mut().expect("a cell is longer than its IV")
}
