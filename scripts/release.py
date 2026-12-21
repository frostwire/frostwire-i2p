#!/usr/bin/env python3
# Created by Angel Leon (@gubatron)
"""Release frostwire-i2p on every channel, verifying each one.

    make release VERSION=0.1.7          # the plan: which steps are done, which are left
    make release VERSION=0.1.7 GO=1     # do the steps that are left

Steps, in order: check, ci, gates, crate, tag, github, docs, website, announce. Each step checks the
live channel first and does nothing when it is already done, so a failed release is finished by
running the same command again. The first step that changes anything outside this checkout asks
the maintainer to type the tag. Nothing is posted to social media or a blog: `announce` writes
drafts for the maintainer.

Before running: date the changelog section (`X.Y.Z YYYY-MM-DD`), bump Cargo.toml and the install
snippet in src/lib.rs, write releases/X.Y.Z.md (first line `# FrostWire I2P X.Y.Z — headline`,
then the GitHub release notes) and push that commit to master.
"""

import argparse
import datetime
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CRATE = "frostwire-i2p"
REPO = "frostwire/frostwire-i2p"
DOCS = "https://docs.frostwire.com/i2p"
DOWNLOADS = "https://www.frostwire.com/downloads"
CONFIG = "com/frostwire/www/includes/config.php"
WEBSITE_HOST = os.getenv("WEBSITE_HOST", "ubuntu@virginia1")
WEBSITE_DIR = "/mnt/ebs/frostwire-files/frostwire-cloud"
USER_AGENT = "frostwire-i2p-release (https://github.com/frostwire/frostwire-i2p)"
STEPS = ("check", "ci", "gates", "crate", "tag", "github", "docs", "website", "announce")


class Stop(Exception):
    """A step cannot go on; the message says what to fix."""


def require(condition, message):
    if not condition:
        raise Stop(message)


def run(*args, cwd=ROOT, check=True):
    result = subprocess.run(args, cwd=cwd, text=True, capture_output=True)
    if check and result.returncode:
        raise Stop(f"{' '.join(args)} failed:\n{result.stdout}{result.stderr}".strip())
    return result.stdout.strip()


def http(url, method="GET"):
    """Status and body of url; 404 is an answer, other failures stop the release."""
    request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return 404, b""
        raise Stop(f"{url} answered HTTP {error.code}") from error


def ca_bundle():
    """The python.org build of Python ships without CA certificates; use the system's."""
    if "SSL_CERT_FILE" not in os.environ and Path("/etc/ssl/cert.pem").exists():
        os.environ["SSL_CERT_FILE"] = "/etc/ssl/cert.pem"


# Pure helpers, covered by scripts/test_release.py.

def changelog_header(changelog):
    """(version, date) of the first section of changelog.txt."""
    first = changelog.splitlines()[0].strip() if changelog.strip() else ""
    match = re.fullmatch(r"(\d+\.\d+\.\d+) (\d{4}-\d{2}-\d{2})", first)
    require(match, f"Date the changelog: its first line must read `X.Y.Z YYYY-MM-DD`, not {first!r}")
    datetime.date.fromisoformat(match.group(2))
    return match.group(1), match.group(2)


def release_notes(text, version):
    """(title, body) of releases/X.Y.Z.md."""
    lines = text.splitlines()
    require(lines and lines[0].startswith("# "), "releases notes must start with `# FrostWire I2P X.Y.Z — headline`")
    title = lines[0][2:].strip()
    require(version in title, f"The release title must name {version}: {title!r}")
    body = "\n".join(lines[1:]).strip()
    require(body, "The release notes are empty")
    return title, body + "\n"


def version_tuple(version):
    return tuple(int(part) for part in version.split("."))


def update_config(source, version):
    """config.php with the frostwire-i2p entry of $RUST_LIBRARIES offering version."""
    block = re.search(r"(?ms)^  'frostwire-i2p' => \[\n.*?^  \],$", source)
    require(block, "Expected one 'frostwire-i2p' entry in $RUST_LIBRARIES")
    entry = block.group(0)
    current = re.findall(r"'version' => '(\d+\.\d+\.\d+)'", entry)
    require(len(current) == 1, "Expected one version in the frostwire-i2p entry")
    require(version_tuple(current[0]) <= version_tuple(version), f"Refusing to downgrade the website from {current[0]}")
    docs = re.findall(r"'docs' => '[^']*'", entry)
    require(len(docs) == 1, "Expected one docs link in the frostwire-i2p entry")
    updated = entry.replace(f"'version' => '{current[0]}'", f"'version' => '{version}'")
    updated = updated.replace(docs[0], f"'docs' => '{DOCS}/{version}/i2p/'")
    return source[:block.start()] + updated + source[block.end():]


def vcs_commit(crate_bytes):
    """The git commit cargo recorded in a published .crate, or None."""
    with tarfile.open(fileobj=io.BytesIO(crate_bytes), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.name.endswith("/.cargo_vcs_info.json"):
                return json.load(archive.extractfile(member)).get("git", {}).get("sha1")
    return None


def downloads_page_offers(page, version):
    """The links the downloads page must show for this version."""
    wanted = (f"crates.io/crates/{CRATE}/{version}\"", f"/{REPO}/releases/tag/v{version}\"",
              f"{DOCS}/{version}/i2p/\"")
    return [link for link in wanted if link not in page]


# The release.

class Release:
    def __init__(self, version, go):
        self.version, self.go, self.tag = version, go, "v" + version
        self.sha = run("git", "rev-parse", "HEAD")
        self.confirmed = False
        self.cloud = Path(os.getenv("FROSTWIRE_CLOUD_DIR", ROOT.parent / "frostwire-cloud"))
        self.work = ROOT / "target" / "release" / version

    def confirm(self, action):
        if self.confirmed:
            return
        answer = input(f"{action}, then publish the rest. Type {self.tag} to confirm: ").strip()
        require(answer == self.tag, "Stopped by the maintainer")
        self.confirmed = True

    # Each step returns None when done, or a line saying what it would do.

    def check(self):
        cargo = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
        require(cargo == self.version, f"Cargo.toml says {cargo}, not {self.version}")
        version, date = changelog_header((ROOT / "changelog.txt").read_text())
        require(version == self.version, f"The changelog's first section is {version}, not {self.version}")
        require(f'{CRATE} = "{self.version}"' in (ROOT / "src/lib.rs").read_text(),
                "Bump the install snippet in src/lib.rs")
        notes = ROOT / "releases" / f"{self.version}.md"
        require(notes.exists(), f"Write {notes.relative_to(ROOT)}")
        self.title, self.body = release_notes(notes.read_text(), self.version)
        require(run("git", "branch", "--show-current") == "master", "Release from master")
        require(not run("git", "status", "--porcelain", "--untracked-files=no"), "Commit or stash tracked changes")
        run("git", "fetch", "-q", "origin", "master")
        published = self.crate_published()
        if published:
            # The rest of the release belongs to the commit the crate was built from, even if master went on.
            self.sha = self.crate_commit()
            require(self.sha, f"crates.io's {self.version} does not say which commit it was built from")
            require(run("git", "merge-base", "origin/master", self.sha) == self.sha,
                    f"crates.io's {self.version} was built from {self.sha[:9]}, which is not on origin/master")
        else:
            require(self.sha == run("git", "rev-parse", "origin/master"),
                    "Push master, or pull it: HEAD must equal origin/master")
        if date != datetime.date.today().isoformat() and not published:
            print(f"note: the changelog is dated {date}, not today", file=sys.stderr)
        return None

    def ci(self):
        runs = json.loads(run("gh", "run", "list", "-R", REPO, "--workflow", "ci.yml", "--commit", self.sha,
                              "--json", "databaseId,status,conclusion", "-L", "1"))
        require(runs, f"No CI run for {self.sha[:9]}: push it first")
        if runs[0]["status"] != "completed":
            if not self.go:
                return f"wait for CI run {runs[0]['databaseId']}"
            run("gh", "run", "watch", str(runs[0]["databaseId"]), "-R", REPO, "--exit-status", check=False)
            return self.ci()
        require(runs[0]["conclusion"] == "success", f"CI run {runs[0]['databaseId']} is red: fix it first")
        return None

    def gates(self):
        if self.crate_published():
            return None
        if not self.go:
            return "make gates package-check, cargo publish --dry-run"
        for target in ("gates", "package-check"):
            run("make", target)
        run("cargo", "publish", "--dry-run", "--locked")
        return None

    def crate_published(self):
        status, _ = http(f"https://crates.io/api/v1/crates/{CRATE}/{self.version}")
        return status == 200

    def crate_commit(self):
        status, data = http(f"https://static.crates.io/crates/{CRATE}/{CRATE}-{self.version}.crate")
        require(status == 200, "crates.io lists the version but serves no .crate yet: retry in a minute")
        return vcs_commit(data)

    def crate(self):
        if self.crate_published():
            require(self.crate_commit() == self.sha, f"crates.io's {self.version} was not built from {self.sha[:9]}")
            return None
        if not self.go:
            return f"cargo publish {CRATE} {self.version}"
        self.confirm(f"Publish {CRATE} {self.version} to crates.io (permanent)")
        run("cargo", "publish", "--locked")
        for _ in range(60):
            if self.crate_published():
                return self.crate()
            time.sleep(10)
        raise Stop("crates.io does not list the new version after ten minutes")

    def tag_step(self):
        ref = f"refs/tags/{self.tag}"
        remote = run("git", "ls-remote", "origin", ref)
        if remote:
            pointed = run("git", "ls-remote", "origin", ref + "^{}").split("\t")[0] or remote.split("\t")[0]
            require(pointed == self.sha, f"origin's {self.tag} points to {pointed[:9]}, not {self.sha[:9]}")
            return None
        if not self.go:
            return f"tag {self.tag} at {self.sha[:9]} and push it"
        self.confirm(f"Tag {self.tag}")
        if not run("git", "tag", "--list", self.tag):
            run("git", "tag", "-a", self.tag, "-m", f"{CRATE} {self.version}", self.sha)
        require(run("git", "rev-parse", self.tag + "^{commit}") == self.sha, f"The local {self.tag} is elsewhere")
        run("git", "push", "origin", ref)
        return None

    def github(self):
        found = run("gh", "release", "view", self.tag, "-R", REPO, "--json", "isDraft,name", check=False)
        if found:
            release = json.loads(found)
            if not release["isDraft"]:
                return None
            if not self.go:
                return f"publish the draft GitHub release {self.tag}"
            self.confirm(f"Publish the GitHub release {self.tag}")
            run("gh", "release", "edit", self.tag, "-R", REPO, "--draft=false", "--latest")
            return None
        if not self.go:
            return f"create the GitHub release {self.title!r}"
        self.confirm(f"Create the GitHub release {self.tag}")
        self.work.mkdir(parents=True, exist_ok=True)
        notes = self.work / "github-notes.md"
        notes.write_text(self.body)
        run("gh", "release", "create", self.tag, "-R", REPO, "--verify-tag", "--latest",
            "--title", self.title, "--notes-file", str(notes))
        return None

    def docs_live(self):
        return http(f"{DOCS}/{self.version}/i2p/")[0] == 200

    def docs(self):
        if self.docs_live():
            return None
        if not self.go:
            return f"build {DOCS}/{self.version}/i2p/ (docs.yml project=i2p)"
        run("gh", "workflow", "run", "docs.yml", "-R", "frostwire/frostwire-cloud", "-f", "project=i2p")
        time.sleep(15)
        runs = json.loads(run("gh", "run", "list", "-R", "frostwire/frostwire-cloud", "--workflow", "docs.yml",
                              "-L", "1", "--json", "databaseId"))
        if runs:
            run("gh", "run", "watch", str(runs[0]["databaseId"]), "-R", "frostwire/frostwire-cloud", check=False)
        for _ in range(30):
            if self.docs_live():
                return None
            time.sleep(10)
        raise Stop(f"{DOCS}/{self.version}/i2p/ is not live: check the docs.yml run in frostwire-cloud")

    def website(self):
        missing = downloads_page_offers(http(DOWNLOADS)[1].decode("utf-8", "replace"), self.version)
        if not missing:
            return None
        if not self.go:
            return f"offer {self.version} on {DOWNLOADS} (config.php, deploy to virginia1)"
        self.confirm("Update the downloads page")
        cloud = lambda *args: run("git", *args, cwd=self.cloud)
        require(cloud("branch", "--show-current") == "master", "Put frostwire-cloud on master")
        require(not cloud("status", "--porcelain", "--untracked-files=no"), "Clean frostwire-cloud's tracked changes")
        cloud("pull", "-q", "--ff-only", "origin", "master")
        config = self.cloud / CONFIG
        old = config.read_text()
        new = update_config(old, self.version)
        if new != old:
            config.write_text(new)
            try:
                run("php", "-l", CONFIG, cwd=self.cloud)
                run("bash", "tests/www/run_tests.sh", "unit", cwd=self.cloud)
            except Stop:
                config.write_text(old)
                raise
            cloud("commit", "-q", "-m", f"[www] Downloads: {CRATE} {self.version}", "--", CONFIG)
            cloud("push", "-q", "origin", "master")
        run("ssh", "-o", "BatchMode=yes", WEBSITE_HOST, f"cd {WEBSITE_DIR} && git pull -q --ff-only")
        for _ in range(12):
            missing = downloads_page_offers(http(DOWNLOADS)[1].decode("utf-8", "replace"), self.version)
            if not missing:
                return None
            time.sleep(5)
        raise Stop(f"The downloads page still lacks {missing}")

    def announce(self):
        drafts = self.work / "announce.md"
        if drafts.exists():
            return None
        if not self.go:
            return f"write tweet and blog drafts to {drafts.relative_to(ROOT)}"
        self.work.mkdir(parents=True, exist_ok=True)
        headline = self.title.split("—", 1)[-1].strip()
        drafts.write_text(
            f"# Drafts for {CRATE} {self.version} (not posted)\n\n## Tweet\n\n"
            f"{CRATE} {self.version} is on crates.io: {headline}. Experimental, MIT. "
            f"cargo add {CRATE}  Notes: https://github.com/{REPO}/releases/tag/{self.tag}\n\n"
            f"## Blog post\n\nTitle: {CRATE} {self.version}: {headline}\n\n{self.body}\n"
            f"Docs: {DOCS}/{self.version}/i2p/\n")
        return None

    def steps(self):
        return {"check": self.check, "ci": self.ci, "gates": self.gates, "crate": self.crate, "tag": self.tag_step,
                "github": self.github, "docs": self.docs, "website": self.website, "announce": self.announce}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", required=True)
    parser.add_argument("--go", action="store_true", help="do the steps that are left")
    args = parser.parse_args(argv)
    require(re.fullmatch(r"\d+\.\d+\.\d+", args.version), "VERSION must look like 0.1.7")
    ca_bundle()
    release = Release(args.version, args.go)
    left = []
    for name, step in release.steps().items():
        todo = step()
        print(f"{'todo' if todo else 'done'}  {name:9} {todo or ''}".rstrip(), flush=True)
        if todo:
            left.append(name)
    if left:
        print(f"\n{len(left)} step(s) left. Run again with GO=1 to do them.")
        return 0
    print(f"\n{CRATE} {release.version} is released on every channel. Post the drafts in "
          f"{release.work.relative_to(ROOT)}/announce.md only when the maintainer says so.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Stop as stop:
        print(f"release stopped: {stop}", file=sys.stderr)
        sys.exit(1)
