#!/usr/bin/env python3
# Created by Angel Leon (@gubatron)
"""Release frostwire-i2p on every channel: `make release VERSION=0.1.9` shows the plan, GO=1 does it.

The steps are those of frostwire-rlibtorrent's tools/release.py, which also says what to prepare. It must be
checked out next to this repository, or where RLIBTORRENT points. That repository tests the script.
"""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(os.getenv("RLIBTORRENT", ROOT.parent / "frostwire-rlibtorrent")) / "tools"))
from release import Project, command_line  # noqa: E402

command_line(Project(
    root=ROOT, crates=("frostwire-i2p",), card="I2P", docs="i2p", module="i2p", key="frostwire-i2p",
    gates=("gates", "deny", "package-check")))
