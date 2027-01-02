//! The crate manual lists every public router setting and SAM option.

#[test]
fn settings_cover_config_fields() {
    let (_, config) = include_str!("../src/router.rs").split_once("pub struct Config {").unwrap();
    let mut fields = Vec::new();
    let mut hidden = false;
    for line in config.lines().map(str::trim).take_while(|line| *line != "}") {
        if line == "#[doc(hidden)]" {
            hidden = true;
        } else if let Some((name, _)) = line.strip_prefix("pub ").and_then(|s| s.split_once(':')) {
            if !hidden {
                fields.push(name);
            }
            hidden = false;
        }
    }
    assert!(fields.contains(&"data_dir") && fields.contains(&"ipv6"));

    let (_, manual) = include_str!("../src/lib.rs").split_once("//! # Settings").unwrap();
    let (settings, _) = manual.split_once("//! # ").unwrap();
    for field in fields {
        let link = format!("[`Config::{field}`]");
        assert!(settings.contains(&link), "Settings is missing {link}");
    }
}

#[test]
fn sam_covers_options() {
    use std::collections::BTreeSet;

    let mut options = BTreeSet::new();
    for source in [include_str!("../src/sam.rs"), include_str!("../src/sam/datagram.rs")] {
        for prefix in [".get(\"", "port(\""] {
            for tail in source.split(prefix).skip(1) {
                let (name, _) = tail.split_once('"').unwrap();
                if name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()) {
                    options.insert(name);
                }
            }
        }
    }
    assert!(!options.is_empty());

    let (_, manual) = include_str!("../src/lib.rs").split_once("//! # Carrying traffic through SAM").unwrap();
    let (sam, _) = manual.split_once("//! ## I2CP sessions").unwrap();
    let words: BTreeSet<_> = sam.split(|c: char| !c.is_ascii_alphanumeric() && c != '_').collect();
    let missing: Vec<_> = options.difference(&words).collect();
    assert!(missing.is_empty(), "SAM is missing {missing:?}");
}
