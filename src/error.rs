// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The crate's error type.

use std::fmt;

/// What went wrong.
///
/// ```
/// use i2p::{Error, encoding};
///
/// assert!(matches!(encoding::base64_decode("not base64!"), Err(Error::Invalid(_))));
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before the structure did.
    Truncated,
    /// Input that breaks the format; the text says which rule.
    Invalid(&'static str),
    /// A signature, MAC or key check failed.
    Crypto(&'static str),
    /// Something this crate does not implement.
    Unsupported(&'static str),
    /// The operating system said no.
    Io(std::io::Error),
    /// A reseed host or a peer could not be used.
    Network(String),
    /// The router is stopped, or stopping.
    Stopped,
    /// An operation took too long.
    Timeout,
    /// A peer's clock is this many seconds ahead of ours, too far to talk to it.
    Skew(i64),
}

/// Shorthand for results with this crate's [`Error`].
///
/// ```
/// fn port(text: &str) -> i2p::Result<u16> {
///     text.parse().map_err(|_| i2p::Error::Invalid("port"))
/// }
/// assert_eq!(port("7656").unwrap(), 7656);
/// ```
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "input ended too early"),
            Self::Invalid(what) => write!(f, "invalid input: {what}"),
            Self::Crypto(what) => write!(f, "cryptographic check failed: {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Io(error) => write!(f, "{error}"),
            Self::Network(what) => write!(f, "network: {what}"),
            Self::Stopped => write!(f, "the router is stopped"),
            Self::Timeout => write!(f, "timed out"),
            Self::Skew(seconds) => write!(f, "clocks differ by {seconds} s"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}
