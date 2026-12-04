#!/usr/bin/env python3
"""SHA-5795 F9: reproduce the spliced module's _human_hit on a COPY of the live
file and locate the exact cause of the POST_SPLICE acceptance failure.

Runs entirely in scratch. Never binds or touches any live port. The live file
is READ and COPIED only.
"""
from __future__ import annotations

import importlib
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

work = tempfile.mkdtemp(prefix="sha5795-f9b-")
copy = os.path.join(work, "jev_gate.py")
shutil.copy2(LIVE_FILE, copy)

# Apply the PR-head splice to the COPY (splicer restores backup on failure).
proc = subprocess.run(
    [sys.executable, SPLICER, "--file", copy, "--apply",
     "--backup-dir", os.path.join(work, "bak"), "--skip-fingerprint"],
    capture_output=True, text=True, timeout=180, cwd=PKG,
)
print("splicer exit:", proc.returncode)
tail = proc.stdout[-1600:]
print(tail)
print()

sys.path.insert(0, work)
mod = importlib.import_module("jev_gate")

print("=" * 78)
print("spliced module identity")
print("=" * 78)
print("module file :", mod.__file__)
print("has _human_hit_pre_sha5790 :", hasattr(mod, "_human_hit_pre_sha5790"))
print("_sha5790_refine is None    :", getattr(mod, "_sha5790_refine", "ABSENT") is None)
print("_sha5790_keywords()        :", mod._sha5790_keywords())

print()
print("=" * 78)
print("per-row _human_hit on the spliced copy")
print("=" * 78)

ROWS = [
    ("Build/Test/Publish", False),
    ("Publish/Deploy now.", True),
    ("capacity we pay for", False),
    ("Make sure we publish.", True),
    ("no publish, pay the invoice.", True),
    ("Tell ops we pay for the invoice.", True),
]
for text, expect in ROWS:
    try:
        hit = mod._human_hit(text)
    except Exception as exc:  # noqa: BLE001
        print(f"{text!r:40} EXC {type(exc).__name__}: {exc}")
        continue
    got = bool(hit)
    print(f"{text!r:40} hit={got!s:5} expected={expect!s:5} "
          f"{'OK' if got == expect else 'MISMATCH'}  match={hit}")

print()
print("=" * 78)
print("relax.refine called directly with the spliced module's oracle")
print("=" * 78)
relax = importlib.import_module("jev_gate_sha5790_relax")
kws = mod._sha5790_keywords()
print("keywords:", kws)
for text in ("Build/Test/Publish", "capacity we pay for",
             "Tell ops we pay for the invoice."):
    r = relax.refine(text, mod._human_hit_pre_sha5790, kws)
    print(f"refine({text!r}) -> {r!r}")
    print("   explain:", relax.explain(text, "publish", kws) if "publish" in text.lower()
          else relax.explain(text, "pay", kws))
