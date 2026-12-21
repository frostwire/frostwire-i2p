#!/usr/bin/env python3
# Created by Angel Leon (@gubatron)
"""Tests of scripts/release.py that need no network: run with `make release-test`."""

import io
import json
import sys
import tarfile
import unittest
from pathlib import Path
from unittest import mock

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


class ResumeTest(unittest.TestCase):
    """`check` in a checkout whose master is at `head`, with crates.io and git answering from memory."""

    VERSION = release.tomllib.loads((release.ROOT / "Cargo.toml").read_text())["package"]["version"]

    def check(self, head, origin, built_from=None, on_master=True):
        def run(*args, **_):
            if args[:2] == ("git", "merge-base"):
                return args[3] if on_master else "0" * 9
            return {("git", "rev-parse", "HEAD"): head, ("git", "rev-parse", "origin/master"): origin,
                    ("git", "branch", "--show-current"): "master"}.get(args, "")

        def http(url, *_, **__):
            if built_from is None:
                return 404, b""
            vcs = {"git": {"sha1": built_from}} if built_from else {}
            return 200, crate_with(vcs) if url.endswith(".crate") else b"{}"

        with mock.patch.multiple(release, run=run, http=http, release_notes=lambda *_: ("t", "b"),
                                 changelog_header=lambda _: (self.VERSION, "2027-01-07")), \
                mock.patch.object(Path, "exists", lambda _: True), \
                mock.patch.object(Path, "read_text", self.read_text), \
                mock.patch("sys.stderr", io.StringIO()):
            made = release.Release(self.VERSION, go=False)
            made.check()
            return made.sha

    @staticmethod
    def read_text(path, *_):
        if path.suffix == ".md":
            return ""
        with open(path, encoding="utf-8") as file:
            return file.read()

    def test_unpublished_version_is_released_from_the_head_of_master(self):
        self.assertEqual("aaa", self.check("aaa", "aaa"))
        with self.assertRaises(release.Stop):
            self.check("aaa", "bbb")

    def test_published_version_goes_on_with_the_commit_of_the_crate(self):
        self.assertEqual("aaa", self.check("bbb", "bbb", built_from="aaa"))

    def test_crate_from_elsewhere_stops(self):
        with self.assertRaises(release.Stop):
            self.check("bbb", "bbb", built_from="aaa", on_master=False)
        with self.assertRaises(release.Stop):
            self.check("bbb", "bbb", built_from="")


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
