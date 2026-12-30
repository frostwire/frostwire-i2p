//! The crate manual lists every public router setting.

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
