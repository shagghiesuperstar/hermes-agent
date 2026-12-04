#!/usr/bin/env python3
"""SHA-5795 — CONFIRM the _match_text contract mismatch, and check which
findings it explains (F8) versus which have another cause (F10).

Scratch only; imports a scratch COPY of the live file. No live port bound.
"""
from __future__ import annotations

import importlib
import os
import shutil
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

sys.path.insert(0, PKG)
relax = importlib.import_module("jev_gate_sha5790_relax")
live_reference = importlib.import_module("live_reference")
KWS = set(live_reference.live_keywords())

work = tempfile.mkdtemp(prefix="sha5795-contract-")
copy = os.path.join(work, "live_jev_gate.py")
shutil.copy2(LIVE_FILE, copy)
sys.path.insert(0, work)
live_mod = importlib.import_module("live_jev_gate")

print("=" * 78)
print("THE CONTRACT MISMATCH")
print("=" * 78)
print("live _human_hit returns  :", type(live_mod._human_hit("You publish the release.")).__name__,
      "->", repr(live_mod._human_hit("You publish the release.")))
print("live_reference.live_human_hit returns:",
      type(live_reference.live_human_hit("You publish the release.", KWS)).__name__,
      "->", repr(live_reference.live_human_hit("You publish the release.", KWS)))
print()
print("relax._match_text(live string) ->",
      repr(relax._match_text(live_mod._human_hit("You publish the release."))))
print("relax._match_text(live_reference dict) ->",
      repr(relax._match_text(live_reference.live_human_hit("You publish the release.", KWS))))
print()
print("=> The PR-head refine() is written against a DICT oracle.")
print("=> The LIVE gate's _human_hit returns a BARE STRING, so")
print("=>   refine() line 310-312 'if not term: return base' short-circuits and")
print("=>   EVERY relaxation (comma-item, slash-chain, relative-clause) is a NO-OP")
print("=>   against the real live gate.")
print()

print("=" * 78)
print("Same input, both oracles")
print("=" * 78)
ROWS = [
    "You publish the release.",
    "Tell ops we pay for the invoice.",
    "capacity we pay for",
    "Build/Test/Publish",
    "no deploy, publish the changelog",
    "no publish, pay the invoice.",
    "Publish/Deploy right now.",
    "publish/Deploy right now.",
]
print(f"{'TEXT':40} {'refine(live str)':17} {'refine(dict oracle)':20}")
for t in ROWS:
    a = relax.refine(t, live_mod._human_hit, KWS)
    b = relax.refine(t, lambda s: live_reference.live_human_hit(s, KWS), KWS)
    ad = "DENY" if a else "ALLOW"
    bd = "DENY" if b else "ALLOW"
    mark = "  <-- differs" if ad != bd else ""
    print(f"{t[:38]:40} {ad:17} {bd:20}{mark}")

print()
print("=" * 78)
print("F10 root cause: which rule DENYs 'no deploy, publish the changelog'")
print("=" * 78)
t = "no deploy, publish the changelog"
print("live _human_hit          :", repr(live_mod._human_hit(t)))
print("candidate refine (live)  :", repr(relax.refine(t, live_mod._human_hit, KWS)))
print("candidate refine (dict)  :", repr(relax.refine(t, lambda s: live_reference.live_human_hit(s, KWS), KWS)))
print()
print("--- _comma_item_hit on the live-string oracle ---")
print("  (the comma rule RE-ASSERTS a hit in a later comma item)")
print("  _comma_item_hit(t, live_oracle, KWS, live_prohibitive) ->",
      repr(relax._comma_item_hit(t, live_mod._human_hit, KWS, live_mod.PROHIBITIVE_LINE.match)))
print()
print("  live_prohibitive('no deploy') ->", bool(live_mod.PROHIBITIVE_LINE.match("no deploy")))
print("  => the 'no deploy' item is prohibitive, so the rule RE-ASSERTS the")
print("     'publish' hit found in the SECOND comma item ' publish the changelog'.")
print()
print("  explain(t, 'publish', KWS):")
for row in relax.explain(t, "publish", KWS):
    print("   ", row)
print()
print(">>> With the DICT oracle (what the PR's own tests use), the comma rule")
print(">>> re-asserts 'publish' -> DENY. With the LIVE string oracle, the")
print(">>> _match_text short-circuit means refine() returns base (None) -> ALLOW.")
print(">>> So F10's direction ('candidate DENY, live ALLOW') is REVERSED:")
print(">>> against the REAL live gate the candidate would ALLOW this text.")
print(">>> Confirm the live service agrees: ", end="")
import json as _json
import urllib.request as _u
payload = _json.dumps({"text": t, "title": "t", "actor": "gsd", "shag_yes": True}).encode()
req = _u.Request("http://127.0.0.1:8755/v1/classify", data=payload,
                 headers={"Content-Type": "application/json"}, method="POST")
with _u.urlopen(req, timeout=10) as r:
    print(r.read().decode().replace("\n", " "))
