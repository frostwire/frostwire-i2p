// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Router identities and destinations: the same bytes with different names.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::fmt;
use std::sync::Arc;

use zeroize::Zeroizing;

use super::Hash;
use crate::crypto::sign::{SigType, Signer};
use crate::crypto::{Key, KeyPair, random};
use crate::encoding::{base64_decode, base64_encode};
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// Length of the fixed part: a 256-byte encryption key field and a 128-byte signing key field.
const KEYS_LEN: usize = 384;
/// Length of the encryption key field.
const CRYPTO_LEN: usize = 256;
/// Length of the signing key field.
const SIGNING_LEN: usize = 128;
/// Certificate type that names the key types.
const KEY_CERTIFICATE: u8 = 5;
/// Encryption type: ElGamal, unused today but still the placeholder in destinations.
const ELGAMAL: u16 = 0;
/// Encryption type: ECIES-X25519.
const X25519: u16 = 4;

/// A public identity: an encryption key, a signing key and a certificate. Cheap to clone.
///
/// The same structure names a router (then it is a *router identity*) and an endpoint of
/// anonymous traffic (then it is a [`Destination`]).
///
/// ```
/// use i2p::data::{Destination, Keys};
///
/// let keys = Keys::destination();
/// let text = keys.public().to_base64();
/// assert_eq!(Destination::from_base64(&text).unwrap(), *keys.public());
/// ```
#[derive(Clone)]
pub struct Identity(Arc<Inner>);

/// An [`Identity`] that names an endpoint of anonymous traffic.
///
/// ```
/// let destination: i2p::data::Destination = i2p::data::Keys::destination().public().clone();
/// assert!(destination.hash().b32().ends_with(".b32.i2p"));
/// ```
pub type Destination = Identity;

/// The parsed fields of an [`Identity`].
struct Inner {
    /// The exact bytes, which the hash and other signatures cover.
    raw: Vec<u8>,
    /// SHA-256 of `raw`.
    hash: Hash,
    /// How this identity signs.
    sig_type: SigType,
    /// The signing public key.
    signing: Vec<u8>,
    /// The X25519 encryption key, when the identity has one.
    x25519: Option<[u8; 32]>,
}

impl Identity {
    /// Reads an identity from the front of `reader`.
    #[doc(hidden)]
    pub fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let mut whole = reader.clone();
        let crypto_field = reader.bytes(CRYPTO_LEN)?;
        let signing_field = reader.bytes(SIGNING_LEN)?;
        let cert_type = reader.u8()?;
        let cert_len = usize::from(reader.u16()?);
        let mut cert = Reader::new(reader.bytes(cert_len)?);
        let (sig_type, crypto_type) = match cert_type {
            KEY_CERTIFICATE => (SigType::from_code(cert.u16()?)?, cert.u16()?),
            0 => (SigType::DsaSha1, ELGAMAL),
            _ => return Err(Error::Unsupported("certificate type")),
        };
        let x25519 = match crypto_type {
            X25519 => Some(Reader::new(crypto_field).array()?),
            _ => None,
        };
        // Short keys sit at the end of their field; keys over 128 bytes continue in the certificate.
        let key_len = sig_type.public_len();
        let signing = if let Some(padding) = SIGNING_LEN.checked_sub(key_len) {
            signing_field.get(padding..).ok_or(Error::Truncated)?.to_vec()
        } else {
            let excess = cert.bytes(key_len.saturating_sub(SIGNING_LEN))?;
            [signing_field, excess].concat()
        };
        let len = KEYS_LEN.saturating_add(3).saturating_add(cert_len);
        let raw = whole.bytes(len)?.to_vec();
        Ok(Self(Arc::new(Inner { hash: Hash::of(&raw), raw, sig_type, signing, x25519 })))
    }

    /// Reads an identity that fills `data` exactly.
    #[doc(hidden)]
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let identity = Self::read(&mut reader)?;
        if reader.is_empty() { Ok(identity) } else { Err(Error::Invalid("bytes after the identity")) }
    }

    /// Parses the base64 form that address books and SAM use.
    ///
    /// ```
    /// assert!(i2p::data::Destination::from_base64("AAAA").is_err());
    /// ```
    pub fn from_base64(text: &str) -> Result<Self> {
        Self::from_bytes(&base64_decode(text)?)
    }

    /// The base64 form.
    ///
    /// ```
    /// assert_eq!(i2p::data::Keys::destination().public().to_base64().len(), 524);
    /// ```
    pub fn to_base64(&self) -> String {
        base64_encode(&self.0.raw)
    }

    /// The exact bytes.
    ///
    /// ```
    /// assert_eq!(i2p::data::Keys::destination().public().as_bytes().len(), 391);
    /// ```
    pub fn as_bytes(&self) -> &[u8] {
        &self.0.raw
    }

    /// The hash that names this identity on the network.
    ///
    /// ```
    /// let keys = i2p::data::Keys::destination();
    /// assert_eq!(keys.public().hash(), i2p::data::Hash::of(keys.public().as_bytes()));
    /// ```
    pub fn hash(&self) -> Hash {
        self.0.hash
    }

    /// How this identity signs.
    #[doc(hidden)]
    pub fn sig_type(&self) -> SigType {
        self.0.sig_type
    }

    /// The signing public key.
    #[doc(hidden)]
    pub fn signing_key(&self) -> &[u8] {
        &self.0.signing
    }

    /// The X25519 encryption key, if the identity carries one (routers do).
    #[doc(hidden)]
    pub fn x25519(&self) -> Option<&[u8; 32]> {
        self.0.x25519.as_ref()
    }

    /// Checks a signature made by this identity.
    #[doc(hidden)]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        self.0.sig_type.verify(&self.0.signing, message, signature)
    }
}

impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.0.raw == other.0.raw
    }
}

impl Eq for Identity {}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({:?})", self.0.hash)
    }
}

/// An [`Identity`] with its private keys.
///
/// ```
/// use i2p::data::Keys;
///
/// let keys = Keys::destination();
/// let same = Keys::from_base64(&keys.to_base64()).unwrap();
/// assert_eq!(keys.public(), same.public());
/// ```
#[derive(Clone)]
pub struct Keys {
    /// The public half.
    public: Identity,
    /// Signs for the identity.
    signer: Signer,
    /// Decrypts for a router identity. Destinations publish separate keys in their lease sets.
    crypto: Option<KeyPair>,
}

impl Keys {
    /// Assembles an Ed25519 identity around an optional X25519 key.
    fn build(signer: Signer, crypto: Option<KeyPair>) -> Result<Self> {
        // The unused key space repeats one random 32-byte string, so identities compress well
        // (proposal 161) and look like everyone else's.
        let filler: [u8; 32] = random();
        let mut raw = Vec::with_capacity(KEYS_LEN.saturating_add(7));
        for _ in 0..12_u8 {
            raw.put(&filler);
        }
        if let Some(pair) = &crypto {
            raw.splice(..32, *pair.public());
        }
        raw.truncate(KEYS_LEN.saturating_sub(32));
        raw.put(&signer.public());
        raw.put_u8(KEY_CERTIFICATE);
        raw.put_u16(4);
        raw.put_u16(SigType::Ed25519.code());
        raw.put_u16(if crypto.is_some() { X25519 } else { ELGAMAL });
        Ok(Self { public: Identity::from_bytes(&raw)?, signer, crypto })
    }

    /// Makes a new destination.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness to give.
    ///
    /// ```
    /// assert_ne!(i2p::data::Keys::destination().public(), i2p::data::Keys::destination().public());
    /// ```
    pub fn destination() -> Self {
        #[allow(clippy::expect_used)] // Our own encoder and decoder agree on a fixed-size structure.
        Self::build(Signer::generate(), None).expect("a generated identity parses")
    }

    /// Makes a new router identity.
    ///
    /// # Panics
    ///
    /// When the operating system has no randomness to give.
    #[doc(hidden)]
    pub fn router() -> Self {
        #[allow(clippy::expect_used)] // As above.
        Self::build(Signer::generate(), Some(KeyPair::generate())).expect("a generated identity parses")
    }

    /// The public half.
    ///
    /// ```
    /// let keys = i2p::data::Keys::destination();
    /// println!("reach me at {}", keys.public().hash().b32());
    /// ```
    pub const fn public(&self) -> &Identity {
        &self.public
    }

    /// Signs as this identity.
    #[doc(hidden)]
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signer.sign(message)
    }

    /// The X25519 pair of a router identity.
    #[doc(hidden)]
    pub const fn crypto(&self) -> Option<&KeyPair> {
        self.crypto.as_ref()
    }

    /// The private form SAM clients keep: the destination, its encryption private key and its
    /// signing private key, in base64. Treat it like a password.
    ///
    /// ```
    /// assert!(i2p::data::Keys::destination().to_base64().len() > 524);
    /// ```
    pub fn to_base64(&self) -> String {
        base64_encode(&self.to_bytes())
    }

    /// The bytes behind [`Keys::to_base64`].
    #[doc(hidden)]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(self.public.as_bytes().to_vec());
        match &self.crypto {
            Some(pair) => out.put(pair.secret().as_ref()),
            // A destination's ElGamal key was never used; other routers only check its length.
            None => out.put(&[0; CRYPTO_LEN]),
        }
        out.put(self.signer.seed().as_ref());
        out
    }

    /// Parses what [`Keys::to_base64`] or another router's `DEST GENERATE` made. Only Ed25519
    /// destinations can be used as our own.
    ///
    /// ```
    /// assert!(i2p::data::Keys::from_base64("AAAA").is_err());
    /// ```
    pub fn from_base64(text: &str) -> Result<Self> {
        Self::from_bytes(&Zeroizing::new(base64_decode(text)?))
    }

    /// Parses the bytes behind [`Keys::from_base64`].
    #[doc(hidden)]
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let public = Identity::read(&mut reader)?;
        if public.sig_type() != SigType::Ed25519 {
            return Err(Error::Unsupported("private keys other than Ed25519"));
        }
        let crypto = if let Some(expected) = public.x25519() {
            let pair = KeyPair::from_secret(&Key::new(reader.array()?));
            if pair.public() != expected {
                return Err(Error::Invalid("encryption key does not match the identity"));
            }
            Some(pair)
        } else {
            reader.bytes(CRYPTO_LEN)?;
            None
        };
        let signer = Signer::from_seed(&Key::new(reader.array()?));
        if signer.public().as_slice() != public.signing_key() {
            return Err(Error::Invalid("signing key does not match the identity"));
        }
        if !reader.is_empty() {
            return Err(Error::Unsupported("offline signatures in private keys"));
        }
        Ok(Self { public, signer, crypto })
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Keys({:?})", self.public)
    }
}
