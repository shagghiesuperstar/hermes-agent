#!/usr/bin/env python3
"""SHA-5795 F9 reproduction: why does the PR-head splice fail its own
post-splice acceptance rows against a COPY of the live file?

Root-cause probe only. Runs entirely in scratch. Never binds a live port.
"""
from __future__ import annotations

import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
#: Resolve the PR-head package directory by walking up to the
#: `host-patches/sha5790-jev-gate-human-keyword` folder, so these probes run
#: from wherever they are copied inside the repository.
#: The PR head under review. The package these probes measure lives only on
#: that branch, not on ``main``, so when it is not present in the working tree
#: it is extracted from git into scratch.
REVIEWED_HEAD = "a6e377aad9c4ffcc4f6c6baebb100e902afb1cb5"
_PKG_RELPATH = "host-patches/sha5790-jev-gate-human-keyword"


def _find_pkg(start: str) -> str:
    cur = os.path.abspath(start)
    for _ in range(8):
        cand = os.path.join(cur, _PKG_RELPATH)
        # Require the measured module itself, not just the directory: on the
        # evidence branch the directory exists but holds only verification/.
        if os.path.isfile(os.path.join(cand, "jev_gate_sha5790_relax.py")):
            return cand
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    # Fall back to the reviewed head, extracted from git into scratch.
    import subprocess
    import tempfile

    repo = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                          capture_output=True, text=True, cwd=start).stdout.strip()
    if not repo:
        raise SystemExit("cannot locate host-patches/sha5790-jev-gate-human-keyword")
    out = tempfile.mkdtemp(prefix="sha5790-pkg-")
    blob = subprocess.run(
        ["git", "archive", REVIEWED_HEAD, _PKG_RELPATH],
        capture_output=True, cwd=repo)
    if blob.returncode != 0:
        raise SystemExit(f"cannot extract {_PKG_RELPATH} @ {REVIEWED_HEAD}")
    tar = os.path.join(out, "pkg.tar")
    with open(tar, "wb") as fh:
        fh.write(blob.stdout)
    subprocess.run(["tar", "-xf", tar, "-C", out], check=True)
    return os.path.join(out, _PKG_RELPATH)


PKG = _find_pkg(HERE)
LIVE_FILE = os.environ.get(
    "JEV_GATE_LIVE_FILE",
    os.path.expanduser("~/HermesWorkspace/jev-gate/jev_gate.py"),
)
SPLICER = os.path.join(PKG, "patch", "apply_sha5790.py")

print("=" * 78)
print("F9 probe A: the splicer's own post-splice acceptance rows")
print("=" * 78)

src = open(SPLICER).read()
i = src.find("POST_SPLICE")
print(src[i:i + 1400])
print()

print("=" * 78)
print("F9 probe B: does the installed keyword file load?")
print("=" * 78)

work = tempfile.mkdtemp(prefix="sha5795-f9-")
copy = os.path.join(work, "jev_gate.py")
shutil.copy2(LIVE_FILE, copy)
shutil.copy2(os.path.join(PKG, "jev_gate_sha5790_relax.py"),
             os.path.join(work, "jev_gate_sha5790_relax.py"))
shutil.copy2(os.path.join(PKG, "live_keywords.json"),
             os.path.join(work, "jev_gate_sha5790_keywords.json"))

sys.path.insert(0, work)
relax = importlib.import_module("jev_gate_sha5790_relax")

print("relax module __file__ :", relax.__file__)
print("KEYWORDS_FILENAME     :", relax.KEYWORDS_FILENAME)
expected = os.path.join(os.path.dirname(os.path.abspath(relax.__file__)),
                         relax.KEYWORDS_FILENAME)
print("load_keywords() path  :", expected)
print("path exists           :", os.path.exists(expected))
try:
    kws = relax.load_keywords()
    print("load_keywords() -> %d keywords: %r" % (len(kws), kws[:8]))
except Exception as exc:  # noqa: BLE001
    print("load_keywords() RAISED:", type(exc).__name__, exc)

# The file the splicer installs next to the gate module:
installed = os.path.join(work, "jev_gate_sha5790_keywords.json")
print()
print("installed file        :", installed, "exists:", os.path.exists(installed))
with open(installed) as fh:
    data = json.load(fh)
print("installed json keys   :", list(data)[:8])
print("installed 'keywords' type:", type(data.get("keywords")).__name__,
      "len:", len(data.get("keywords") or []))
print("installed 'keywords' sample:", (data.get("keywords") or [])[:8])
