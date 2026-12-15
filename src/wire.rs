// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Bounds-checked reading and writing of big-endian wire data.
//!
//! Every parser of network input in this crate goes through [`Reader`], which never indexes and
//! never does unchecked arithmetic: a short or lying input is an [`Error::Truncated`], not a panic.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use crate::error::{Error, Result};

/// A cursor over untrusted bytes.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    /// What has not been read yet.
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Starts reading at the beginning of `data`.
    pub const fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    /// How many bytes are left.
    pub const fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Whether everything has been read.
    pub const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Takes the next `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Truncated)?;
        self.rest = tail;
        Ok(head)
    }

    /// Takes the next `N` bytes as an array.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self.rest.split_first_chunk::<N>().ok_or(Error::Truncated)?;
        self.rest = tail;
        Ok(*head)
    }

    /// Takes everything that is left.
    pub fn take_rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.rest)
    }

    /// Reads one byte.
    pub fn u8(&mut self) -> Result<u8> {
        let [value] = self.array()?;
        Ok(value)
    }

    /// Reads a two-byte integer.
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// Reads a four-byte integer.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Reads an eight-byte integer.
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// Reads an I2P string: a length byte and that many bytes of UTF-8.
    pub fn string(&mut self) -> Result<&'a str> {
        let len = usize::from(self.u8()?);
        std::str::from_utf8(self.bytes(len)?).map_err(|_| Error::Invalid("string is not UTF-8"))
    }
}

/// The big-endian writers used by every encoder in this crate.
pub trait Put {
    /// Appends raw bytes.
    fn put(&mut self, data: &[u8]);
    /// Appends one byte.
    fn put_u8(&mut self, value: u8) {
        self.put(&[value]);
    }
    /// Appends a two-byte integer.
    fn put_u16(&mut self, value: u16) {
        self.put(&value.to_be_bytes());
    }
    /// Appends a four-byte integer.
    fn put_u32(&mut self, value: u32) {
        self.put(&value.to_be_bytes());
    }
    /// Appends an eight-byte integer.
    fn put_u64(&mut self, value: u64) {
        self.put(&value.to_be_bytes());
    }
    /// Appends a two-byte length; a length over 65535 is the caller's bug and saturates, which the
    /// receiver then rejects.
    fn put_len16(&mut self, len: usize) {
        self.put_u16(u16::try_from(len).unwrap_or(u16::MAX));
    }
    /// Appends an I2P string, cut at 255 bytes.
    fn put_string(&mut self, value: &str) {
        let data = value.as_bytes();
        let data = data.get(..255).unwrap_or(data);
        self.put_u8(u8::try_from(data.len()).unwrap_or(u8::MAX));
        self.put(data);
    }
}

impl Put for Vec<u8> {
    fn put(&mut self, data: &[u8]) {
        self.extend_from_slice(data);
    }
}
