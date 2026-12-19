#!/usr/bin/env python3
# Created by Angel Leon (@gubatron)
"""Tests of scripts/release.py that need no network: run with `make release-test`."""

import io
import json
import sys
import tarfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release  # noqa: E402

CONFIG = """$RUST_LIBRARIES = [
  'icebridge-rs' => [
    'crate' => 'icebridge-rs', 'version' => '0.0.4', 'icon' => 'broadcast-tower',
    'docs' => 'https://docs.rs/icebridge-rs/0.0.4/icebridge/', 'release' => false,
  ],
  'frostwire-i2p' => [
    'crate' => 'frostwire-i2p', 'version' => '0.1.6', 'icon' => 'shield-alt',
    'description' => 'Embed an experimental I2P router in Rust.',
    'docs' => 'https://docs.frostwire.com/i2p/0.1.6/i2p/', 'release' => true,
  ],
];
$FW_CLI_VERSION = '0.1.1';
"""


def crate_with(vcs):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for name, body in (("frostwire-i2p-0.1.7/Cargo.toml", b"[package]\n"),
                           ("frostwire-i2p-0.1.7/.cargo_vcs_info.json", json.dumps(vcs).encode())):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    return data.getvalue()


class ConfigTest(unittest.TestCase):
    def test_bumps_version_and_docs_of_the_i2p_entry_only(self):
        updated = release.update_config(CONFIG, "0.1.7")
        self.assertIn("'crate' => 'frostwire-i2p', 'version' => '0.1.7'", updated)
        self.assertIn("'docs' => 'https://docs.frostwire.com/i2p/0.1.7/i2p/'", updated)
        self.assertIn("'version' => '0.0.4'", updated)
        self.assertIn("$FW_CLI_VERSION = '0.1.1';", updated)
        self.assertEqual(CONFIG.replace("0.1.6", "0.1.7"), updated)

    def test_same_version_changes_nothing(self):
        self.assertEqual(CONFIG, release.update_config(CONFIG, "0.1.6"))

    def test_refuses_to_downgrade(self):
        with self.assertRaises(release.Stop):
            release.update_config(CONFIG, "0.1.5")

    def test_compares_versions_as_numbers(self):
        self.assertIn("'version' => '0.1.10'", release.update_config(CONFIG, "0.1.10"))

    def test_missing_entry_stops(self):
        with self.assertRaises(release.Stop):
            release.update_config(CONFIG.replace("'frostwire-i2p' => [", "'other' => ["), "0.1.7")


class ChangelogTest(unittest.TestCase):
    def test_reads_a_dated_header(self):
        self.assertEqual(("0.1.7", "2027-01-07"), release.changelog_header("0.1.7 2027-01-07\n\n  - Added x\n"))

    def test_undated_or_unreleased_header_stops(self):
        for text in ("Unreleased\n  - x\n", "0.1.7\n", "0.1.7 2027-13-40\n", ""):
            with self.assertRaises((release.Stop, ValueError), msg=text):
                release.changelog_header(text)


class NotesTest(unittest.TestCase):
    def test_title_and_body(self):
        title, body = release.release_notes("# FrostWire I2P 0.1.7 — faster\n\nBody.\n", "0.1.7")
        self.assertEqual("FrostWire I2P 0.1.7 — faster", title)
        self.assertEqual("Body.\n", body)

    def test_title_must_name_the_version(self):
        with self.assertRaises(release.Stop):
            release.release_notes("# FrostWire I2P 0.1.6 — old\n\nBody\n", "0.1.7")

    def test_empty_body_stops(self):
        with self.assertRaises(release.Stop):
            release.release_notes("# FrostWire I2P 0.1.7\n\n", "0.1.7")


class CrateTest(unittest.TestCase):
    def test_reads_the_recorded_commit(self):
        self.assertEqual("abc123", release.vcs_commit(crate_with({"git": {"sha1": "abc123"}, "path_in_vcs": ""})))

    def test_crate_without_vcs_info(self):
        self.assertIsNone(release.vcs_commit(crate_with({})))


class DownloadsPageTest(unittest.TestCase):
    PAGE = ('<a href="https://github.com/frostwire/frostwire-i2p/releases/tag/v0.1.7">'
            '<a href="https://crates.io/crates/frostwire-i2p/0.1.7">'
            '<a href="https://docs.frostwire.com/i2p/0.1.7/i2p/">')

    def test_complete_page(self):
        self.assertEqual([], release.downloads_page_offers(self.PAGE, "0.1.7"))

    def test_stale_page_lists_every_missing_link(self):
        self.assertEqual(3, len(release.downloads_page_offers(self.PAGE.replace("0.1.7", "0.1.6"), "0.1.7")))

    def test_prefix_of_a_newer_version_does_not_count(self):
        page = self.PAGE.replace("0.1.7", "0.1.70")
        self.assertEqual(3, len(release.downloads_page_offers(page, "0.1.7")))


if __name__ == "__main__":
    unittest.main()
