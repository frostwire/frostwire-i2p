// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SAM commands: two words, then `KEY=value` options.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use crate::error::{Error, Result};

/// The most options of one command.
const MAX_OPTIONS: usize = 64;

/// A parsed command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Line {
    /// The first word, in capitals.
    pub verb: String,
    /// The second word, in capitals; empty if there is none.
    pub action: String,
    /// The options, in order.
    options: Vec<(String, String)>,
}

impl Line {
    /// Parses a line without its end. Values may be in double quotes, with `\` before quotes and
    /// backslashes inside.
    pub fn parse(text: &str) -> Result<Self> {
        let mut line = Self::default();
        let mut chars = text.chars().peekable();
        loop {
            while chars.next_if(char::is_ascii_whitespace).is_some() {}
            if chars.peek().is_none() {
                return Ok(line);
            }
            let mut key = String::new();
            while let Some(char) = chars.next_if(|char| !char.is_ascii_whitespace() && *char != '=') {
                key.push(char);
            }
            let mut value = String::new();
            if chars.next_if_eq(&'=').is_some() {
                let mut quoted = false;
                while let Some(char) = chars.next_if(|char| quoted || !char.is_ascii_whitespace()) {
                    match char {
                        '"' => quoted = !quoted,
                        '\\' if quoted => value.extend(chars.next()),
                        _ => value.push(char),
                    }
                }
                if quoted {
                    return Err(Error::Invalid("SAM value without its closing quote"));
                }
            } else if line.verb.is_empty() {
                line.verb = key.to_ascii_uppercase();
                continue;
            } else if line.action.is_empty() && line.options.is_empty() {
                line.action = key.to_ascii_uppercase();
                continue;
            }
            if line.options.len() >= MAX_OPTIONS {
                return Err(Error::Invalid("too many SAM options"));
            }
            line.options.push((key, value));
        }
    }

    /// Whether this is a given command.
    pub fn is(&self, verb: &str, action: &str) -> bool {
        self.verb == verb && self.action == action
    }

    /// The value of an option; of the last one if it is repeated.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.options.iter().rev().find(|(name, _)| name == key).map(|(_, value)| value.as_str())
    }
}
