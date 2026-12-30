// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Signature types: Ed25519 for what we sign, and what live routers and destinations still use for
//! what we verify.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Point encoding and odd-length hex padding."
)]

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, UnparsedPublicKey, VerificationAlgorithm,
};

use crate::error::{Error, Result};

/// A signature algorithm, by its I2P number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigType {
    /// DSA with SHA-1 (type 0): old destinations, such as long-lived trackers.
    DsaSha1,
    /// ECDSA P-256 with SHA-256 (type 1).
    EcdsaP256,
    /// ECDSA P-384 with SHA-384 (type 2).
    EcdsaP384,
    /// ECDSA P-521 with SHA-512 (type 3). Parsed, not verified.
    EcdsaP521,
    /// RSA-2048 with SHA-256 (type 4). Parsed, not verified.
    Rsa2048,
    /// RSA-3072 with SHA-384 (type 5). Parsed, not verified.
    Rsa3072,
    /// RSA-4096 with SHA-512 (type 6): only in reseed files, see [`verify_su3_rsa`].
    Rsa4096,
    /// Ed25519 (type 7): nearly everything today.
    Ed25519,
    /// RedDSA over Ed25519 (type 11): verified exactly like Ed25519.
    RedDsa,
}

impl SigType {
    /// Looks a type up by its number.
    pub const fn from_code(code: u16) -> Result<Self> {
        Ok(match code {
            0 => Self::DsaSha1,
            1 => Self::EcdsaP256,
            2 => Self::EcdsaP384,
            3 => Self::EcdsaP521,
            4 => Self::Rsa2048,
            5 => Self::Rsa3072,
            6 => Self::Rsa4096,
            7 => Self::Ed25519,
            11 => Self::RedDsa,
            _ => return Err(Error::Unsupported("signature type")),
        })
    }

    /// The type's number.
    pub const fn code(self) -> u16 {
        match self {
            Self::DsaSha1 => 0,
            Self::EcdsaP256 => 1,
            Self::EcdsaP384 => 2,
            Self::EcdsaP521 => 3,
            Self::Rsa2048 => 4,
            Self::Rsa3072 => 5,
            Self::Rsa4096 => 6,
            Self::Ed25519 => 7,
            Self::RedDsa => 11,
        }
    }

    /// Length of a public key in bytes.
    pub const fn public_len(self) -> usize {
        match self {
            Self::DsaSha1 => 128,
            Self::EcdsaP256 => 64,
            Self::EcdsaP384 => 96,
            Self::EcdsaP521 => 132,
            Self::Rsa2048 => 256,
            Self::Rsa3072 => 384,
            Self::Rsa4096 => 512,
            Self::Ed25519 | Self::RedDsa => 32,
        }
    }

    /// Length of a signature in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::DsaSha1 => 40,
            Self::EcdsaP256 | Self::Ed25519 | Self::RedDsa => 64,
            Self::EcdsaP384 => 96,
            Self::EcdsaP521 => 132,
            Self::Rsa2048 => 256,
            Self::Rsa3072 => 384,
            Self::Rsa4096 => 512,
        }
    }

    /// Checks a signature over `message` by the holder of `public`.
    pub fn verify(self, public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
        if public.len() != self.public_len() || signature.len() != self.signature_len() {
            return Err(Error::Invalid("key or signature length"));
        }
        match self {
            Self::Ed25519 | Self::RedDsa => verify_ed25519(public, message, signature),
            Self::EcdsaP256 => verify_ecdsa(&ECDSA_P256_SHA256_FIXED, public, message, signature),
            Self::EcdsaP384 => verify_ecdsa(&ECDSA_P384_SHA384_FIXED, public, message, signature),
            Self::DsaSha1 => verify_dsa(public, message, signature),
            Self::EcdsaP521 => Err(Error::Unsupported("ECDSA P-521 signatures")),
            Self::Rsa2048 | Self::Rsa3072 | Self::Rsa4096 => Err(Error::Unsupported("RSA identities")),
        }
    }
}

/// The error every failed check returns.
const BAD: Error = Error::Crypto("signature");

/// Ed25519, as RFC 8032 has it.
fn verify_ed25519(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let public = <[u8; 32]>::try_from(public).map_err(|_| BAD)?;
    let signature = Signature::from_slice(signature).map_err(|_| BAD)?;
    VerifyingKey::from_bytes(&public).and_then(|key| key.verify_strict(message, &signature)).map_err(|_| BAD)
}

/// ECDSA with I2P's bare `x || y` keys and `r || s` signatures.
fn verify_ecdsa(
    algorithm: &'static dyn VerificationAlgorithm,
    public: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let mut point = Vec::with_capacity(public.len() + 1);
    point.push(4);
    point.extend_from_slice(public);
    UnparsedPublicKey::new(algorithm, point).verify(message, signature).map_err(|_| BAD)
}

/// Checks the signature of an su3 file: RSA-4096, PKCS#1 v1.5 padding around the bare SHA-512 of
/// the message. Java calls it `NONEwithRSA`; unlike standard RSA signatures the padding does not
/// name the hash. `modulus` is big-endian and the exponent is always 65537.
pub fn verify_su3_rsa(modulus: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use sha2::Digest as _;
    let modulus = rsa::BoxedUint::from_be_slice(modulus, 4096).map_err(|_| BAD)?;
    rsa::PublicKey::new(modulus, rsa::BoxedUint::from(65_537_u32))
        .and_then(|key| {
            key.verify(rsa::Pkcs1v15Sign::new_unprefixed(), &sha2::Sha512::digest(message), signature)
        })
        .map_err(|_| BAD)
}

/// An Ed25519 signing key. It is wiped when dropped.
#[derive(Clone)]
pub struct Signer(SigningKey);

impl Signer {
    /// Makes a fresh key.
    pub fn generate() -> Self {
        Self::from_seed(&zeroize::Zeroizing::new(super::random()))
    }

    /// Restores a key from its 32-byte seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The seed, for saving to disk.
    pub fn seed(&self) -> super::Key {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// The public key.
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Signs a message.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.0.sign(message).to_bytes()
    }
}

/// I2P's fixed DSA group: the prime `p`.
const DSA_P: &str = "9c05b2aa960d9b97b8931963c9cc9e8c3026e9b8ed92fad0a69cc886d5bf8015fcadae31\
    a0ad18fab3f01b00a358de237655c4964afaa2b337e96ad316b9fb1cc564b5aec5b69a9f\
    f6c3e4548707fef8503d91dd8602e867e6d35d2235c1869ce2479c3b9d5401de04e0727f\
    b33d6511285d4cf29538d9e3b6051f5b22cc1c93";
/// I2P's fixed DSA group: the order `q`.
const DSA_Q: &str = "a5dfc28fef4ca1e286744cd8eed9d29d684046b7";
/// I2P's fixed DSA group: the generator `g`.
const DSA_G: &str = "0c1f4d27d40093b429e962d7223824e0bbc47e7c832a39236fc683af84889581075ff9082\
    ed32353d4374d7301cda1d23c431f4698599dda02451824ff369752593647cc3ddc197de\
    985e43d136cdcfc6bd5409cd2f450821142a5e6f8eb1c3ab5d0484b8129fcf17bce4f7f3\
    3321c3cb3dbb14a905e7b2b3e93be4708cbcc82";

/// Parses one of the constants. `BoxedUint::from_be_hex` panics unless the digits fill whole
/// 64-bit limbs, which the 160 bits of `q` do not.
fn hex_number(hex: &str) -> Option<dsa::BoxedUint> {
    let digits: Option<Vec<u8>> =
        hex.chars().map(|digit| digit.to_digit(16).and_then(|digit| u8::try_from(digit).ok())).collect();
    let digits = digits?;
    let odd = digits.len() % 2;
    let bytes: Vec<u8> =
        [&[0][..odd], &digits].concat().as_chunks().0.iter().map(|[high, low]| high << 4 | low).collect();
    let bits = u32::try_from(bytes.len().checked_mul(8)?).ok()?;
    dsa::BoxedUint::from_be_slice(&bytes, bits).ok()
}

/// I2P's DSA group as the `dsa` crate wants it.
fn dsa_group() -> Option<dsa::Components> {
    dsa::Components::from_components(hex_number(DSA_P)?, hex_number(DSA_Q)?, hex_number(DSA_G)?).ok()
}

/// DSA-SHA1 over I2P's fixed 1024-bit group. Weak by today's standards, and only ever used to
/// check destinations that were made with it.
fn verify_dsa(public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use dsa::signature::hazmat::PrehashVerifier as _;
    use sha1::Digest as _;
    let check = || {
        let y = dsa::BoxedUint::from_be_slice(public, 1024).ok()?;
        let key = dsa::VerifyingKey::from_components(dsa_group()?, y).ok()?;
        let (r, s) = signature.split_at(20);
        let signature = dsa::Signature::from_components(
            dsa::BoxedUint::from_be_slice(r, 160).ok()?,
            dsa::BoxedUint::from_be_slice(s, 160).ok()?,
        )?;
        key.verify_prehash(&sha1::Sha1::digest(message), &signature).ok()
    };
    check().ok_or(BAD)
}
