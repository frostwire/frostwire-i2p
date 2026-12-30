// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The cryptographic building blocks of I2P, each a thin wrapper over a well-known crate.

pub mod sign;

use aes::Aes256;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit as _};
use chacha20::cipher::{KeyIvInit as _, StreamCipher as _};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, Tag};
use getrandom::rand_core::UnwrapErr;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// Length of a Poly1305 tag.
pub const TAG_LEN: usize = 16;

/// A 32-byte secret that is wiped when dropped.
pub type Key = Zeroizing<[u8; 32]>;

/// Fills an array from the operating system's generator.
///
/// # Panics
///
/// When the operating system has no randomness to give: nothing here may run without it.
pub fn random<const N: usize>() -> [u8; N] {
    let mut out = [0; N];
    random_fill(&mut out);
    out
}

/// Fills a slice from the operating system's generator.
///
/// # Panics
///
/// When the operating system has no randomness to give: nothing here may run without it.
#[expect(clippy::expect_used, reason = "Randomness requires the system RNG.")]
pub fn random_fill(out: &mut [u8]) {
    getrandom::fill(out).expect("the operating system provides random bytes");
}

/// A uniformly random number below `bound`, or 0 when `bound` is 0.
#[expect(clippy::arithmetic_side_effects, reason = "The zero bound returns early.")]
pub fn random_below(bound: usize) -> usize {
    if bound == 0 {
        return 0;
    }
    // 64 bits reduced modulo a small bound: the bias is far below anything measurable.
    let bound = u64::try_from(bound).unwrap_or(u64::MAX);
    usize::try_from(u64::from_le_bytes(random()) % bound).unwrap_or(0)
}

/// A random nonzero 32-bit identifier, as tunnel, message and stream IDs need.
pub fn random_id() -> u32 {
    loop {
        let id = u32::from_le_bytes(random()) & 0x7fff_ffff;
        if id != 0 {
            return id;
        }
    }
}

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// HKDF-SHA256 with one 32-byte output.
#[expect(clippy::expect_used, reason = "One key fits the HKDF output limit.")]
pub fn hkdf1(salt: &[u8; 32], input: &[u8], info: &str) -> Key {
    let mut out = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), input)
        .expand(info.as_bytes(), out.as_mut())
        .expect("32 bytes is a valid HKDF length");
    out
}

/// HKDF-SHA256 with two 32-byte outputs.
#[expect(clippy::expect_used, clippy::indexing_slicing, reason = "Two keys fit HKDF and split at byte 32.")]
pub fn hkdf2(salt: &[u8; 32], input: &[u8], info: &str) -> (Key, Key) {
    let mut out = Zeroizing::new([0; 64]);
    Hkdf::<Sha256>::new(Some(salt), input)
        .expand(info.as_bytes(), out.as_mut())
        .expect("64 bytes is a valid HKDF length");
    let mut first = Zeroizing::new([0; 32]);
    let mut second = Zeroizing::new([0; 32]);
    first.copy_from_slice(&out[..32]);
    second.copy_from_slice(&out[32..]);
    (first, second)
}

/// The 12-byte ChaCha20 nonce Noise uses: four zero bytes and a little-endian counter.
fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Encrypts `data[from..]` in place with ChaCha20-Poly1305 and appends the tag.
#[expect(
    clippy::indexing_slicing,
    clippy::expect_used,
    reason = "Callers supply a valid offset and bounded plaintext."
)]
pub fn seal_in_place(key: &[u8; 32], counter: u64, ad: &[u8], data: &mut Vec<u8>, from: usize) {
    let cipher = ChaCha20Poly1305::new(&Array::from(*key));
    let tag = cipher
        .encrypt_inout_detached(&Array::from(nonce(counter)), ad, (&mut data[from..]).into())
        .expect("messages are far below the ChaCha20 limit");
    data.extend_from_slice(&tag);
}

/// Encrypts with ChaCha20-Poly1305; the tag follows the ciphertext.
#[expect(clippy::arithmetic_side_effects, reason = "Capacity includes the authentication tag.")]
pub fn seal(key: &[u8; 32], counter: u64, ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    seal_in_place(key, counter, ad, &mut out, 0);
    out
}

/// Checks and decrypts what [`seal`] made.
pub fn open(key: &[u8; 32], counter: u64, ad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let split = sealed.len().checked_sub(TAG_LEN).ok_or(Error::Truncated)?;
    let (ciphertext, tag) = sealed.split_at(split);
    let tag = Tag::<ChaCha20Poly1305>::try_from(tag).map_err(|_| Error::Truncated)?;
    let mut out = ciphertext.to_vec();
    ChaCha20Poly1305::new(&Array::from(*key))
        .decrypt_inout_detached(&Array::from(nonce(counter)), ad, out.as_mut_slice().into(), &tag)
        .map_err(|_| Error::Crypto("ChaCha20-Poly1305 tag"))?;
    Ok(out)
}

/// Applies the plain ChaCha20 keystream (RFC 7539, initial block counter 1), as the build records
/// of other hops are encrypted.
pub fn chacha20_xor(key: &[u8; 32], counter: u64, data: &mut [u8]) {
    let mut cipher = chacha20::ChaCha20::new(&Array::from(*key), &Array::from(nonce(counter)));
    // Block 0 is the Poly1305 key block; I2P's ChaCha20 starts at block 1 like the AEAD does.
    let mut skipped = [0; 64];
    cipher.apply_keystream(&mut skipped);
    cipher.apply_keystream(data);
}

/// Applies the plain ChaCha20 keystream for a 12-byte `iv`, from block 1 like
/// [`chacha20_xor`]: SSU2 masks its headers so, with an IV taken from the end of each packet.
pub fn chacha20_iv_xor(key: &[u8; 32], iv: &[u8; 12], data: &mut [u8]) {
    let mut cipher = chacha20::ChaCha20::new(&Array::from(*key), &Array::from(*iv));
    let mut skipped = [0; 64];
    cipher.apply_keystream(&mut skipped);
    cipher.apply_keystream(data);
}

/// AES-256-CBC without padding, over whole blocks. A trailing partial block is left alone.
pub struct AesCbc(Aes256);

impl AesCbc {
    /// Expands a key.
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Aes256::new(&Array::from(*key)))
    }

    /// Encrypts in place.
    pub fn encrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut previous = *iv;
        for block in data.as_chunks_mut::<16>().0 {
            for (byte, mask) in block.iter_mut().zip(previous) {
                *byte ^= mask;
            }
            self.encrypt_block(block);
            previous = *block;
        }
    }

    /// Decrypts in place.
    pub fn decrypt(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut previous = *iv;
        for block in data.as_chunks_mut::<16>().0 {
            let ciphertext = *block;
            self.decrypt_block(block);
            for (byte, mask) in block.iter_mut().zip(previous) {
                *byte ^= mask;
            }
            previous = ciphertext;
        }
    }

    /// Encrypts one block (ECB), as tunnel IVs are.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut value = Array::from(*block);
        self.0.encrypt_block(&mut value);
        *block = value.into();
    }

    /// Decrypts one block (ECB).
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut value = Array::from(*block);
        self.0.decrypt_block(&mut value);
        *block = value.into();
    }
}

/// An X25519 key pair. The secret half is wiped when dropped.
#[derive(Clone)]
pub struct KeyPair {
    /// The secret half.
    secret: StaticSecret,
    /// The public half.
    public: [u8; 32],
}

impl KeyPair {
    /// Makes a fresh pair.
    pub fn generate() -> Self {
        Self::from_secret(&Zeroizing::new(random()))
    }

    /// Restores a pair from its secret half.
    pub fn from_secret(secret: &[u8; 32]) -> Self {
        let secret = StaticSecret::from(*secret);
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }

    /// The public half.
    pub const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// The secret half, for saving to disk.
    pub fn secret(&self) -> Key {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Diffie-Hellman with a peer's public key. A peer that sends a low-order point, which would
    /// make the result predictable, is refused.
    pub fn dh(&self, peer: &[u8; 32]) -> Result<Key> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer));
        if !shared.was_contributory() {
            return Err(Error::Crypto("low-order X25519 key"));
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

/// An ephemeral key pair whose public half travels as 32 uniformly random-looking bytes
/// (Elligator2).
pub struct HiddenKeyPair {
    /// The pair; its public half is the point both sides hash.
    pub pair: KeyPair,
    /// What goes on the wire.
    pub wire: [u8; 32],
}

impl HiddenKeyPair {
    /// Makes a fresh pair.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness to give.
    #[expect(clippy::expect_used, reason = "Key generation requires an encodable pair.")]
    pub fn generate() -> Self {
        let hidden =
            elligator2::generate(&mut UnwrapErr(getrandom::SysRng)).expect("half of all keys are encodable");
        let pair = KeyPair { secret: StaticSecret::from(*hidden.secret_bytes()), public: *hidden.point() };
        Self { pair, wire: *hidden.representative() }
    }

    /// Recovers the public key from its wire form. Every 32-byte string decodes to some key.
    pub fn decode(wire: &[u8; 32]) -> [u8; 32] {
        elligator2::from_representative(wire)
    }
}

/// The symmetric state of a Noise handshake: the transcript hash and the chaining key.
#[derive(Clone)]
pub struct Noise {
    /// Transcript hash, used as associated data.
    h: [u8; 32],
    /// Chaining key.
    ck: [u8; 32],
}

impl Drop for Noise {
    fn drop(&mut self) {
        self.ck.zeroize();
    }
}

impl Noise {
    /// Starts from a protocol name, with an empty prologue, and mixes in the responder's static
    /// key, which every pattern used by I2P (XK, IK, N) knows in advance.
    #[expect(clippy::indexing_slicing, reason = "The protocol name length is checked before copying.")]
    pub fn new(protocol: &str, responder: &[u8; 32]) -> Self {
        let mut h = [0; 32];
        let name = protocol.as_bytes();
        if name.len() <= h.len() {
            h[..name.len()].copy_from_slice(name);
        } else {
            h = sha256(&[name]);
        }
        let ck = h;
        let mut noise = Self { h: sha256(&[&h]), ck };
        noise.mix_hash(responder);
        noise
    }

    /// Mixes public data into the transcript.
    pub fn mix_hash(&mut self, data: &[u8]) {
        self.h = sha256(&[&self.h, data]);
    }

    /// Mixes a Diffie-Hellman result into the chaining key and returns the next cipher key.
    pub fn mix_key(&mut self, shared: &[u8; 32]) -> Key {
        let (ck, key) = hkdf2(&self.ck, shared, "");
        self.ck = *ck;
        key
    }

    /// Encrypts with the transcript as associated data, then mixes in the ciphertext.
    pub fn seal(&mut self, key: &[u8; 32], counter: u64, plaintext: &[u8]) -> Vec<u8> {
        let sealed = seal(key, counter, &self.h, plaintext);
        self.mix_hash(&sealed);
        sealed
    }

    /// The inverse of [`Noise::seal`].
    pub fn open(&mut self, key: &[u8; 32], counter: u64, sealed: &[u8]) -> Result<Vec<u8>> {
        let plaintext = open(key, counter, &self.h, sealed)?;
        self.mix_hash(sealed);
        Ok(plaintext)
    }

    /// The transcript hash.
    pub const fn hash(&self) -> &[u8; 32] {
        &self.h
    }

    /// The chaining key.
    pub const fn chaining_key(&self) -> &[u8; 32] {
        &self.ck
    }
}
