// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! An embeddable I2P router.
#![forbid(unsafe_code)]

#[doc(hidden)]
pub mod core;
#[doc(hidden)]
pub mod crypto;
pub mod data;
pub mod encoding;
mod error;
#[doc(hidden)]
pub mod garlic;
#[doc(hidden)]
pub mod handle;
#[doc(hidden)]
pub mod i2np;
#[doc(hidden)]
pub mod netdb;
#[doc(hidden)]
pub mod reseed;
mod router;
#[doc(hidden)]
pub mod sam;
#[doc(hidden)]
pub mod streaming;
#[doc(hidden)]
pub mod transport;
#[doc(hidden)]
pub mod tunnel;
#[doc(hidden)]
pub mod wire;

pub use error::{Error, Result};
pub use router::{Config, Router, State, Status};
