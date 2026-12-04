#!/usr/bin/env python3
"""SHA-5795 F7 / F8 / F10 — the decisive measurement.

The candidate's HUMAN branch is measured by driving the PR-head relax layer
over the LIVE gate's OWN _human_hit (taken from a scratch copy of the live
file, imported as a module — never modified, never reloaded, never restarted).
The live service is measured over HTTP.

Both sides are the HUMAN predicate, so the live service's focus lock (which
fires on any text without a fulfillment keyword) cannot mask the comparison.
Focus-lock decisions are recorded separately.
"""
from __future__ import annotations

import importlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import urllib.request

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
LIVE_URL = "http://127.0.0.1:8755/v1/classify"

# ---------- load the PR-head relax layer and the measured keyword list ----
sys.path.insert(0, PKG)
relax = importlib.import_module("jev_gate_sha5790_relax")
live_reference = importlib.import_module("live_reference")
KWS = set(live_reference.live_keywords())

# ---------- load the LIVE gate's own _human_hit from a scratch COPY ------
work = tempfile.mkdtemp(prefix="sha5795-oracle-")
copy = os.path.join(work, "live_jev_gate.py")
shutil.copy2(LIVE_FILE, copy)
sys.path.insert(0, work)
live_mod = importlib.import_module("live_jev_gate")
print("live oracle module :", live_mod.__file__)
print("live _human_hit    :", live_mod._human_hit)
print()


def live_human_hit(text: str):
    """The LIVE gate's own HUMAN predicate, from a scratch copy of the live file."""
    return live_mod._human_hit(text)


def post(url: str, text: str) -> dict:
    payload = json.dumps(
        {"text": text, "title": "t", "actor": "gsd", "shag_yes": True}).encode()
    req = urllib.request.Request(url, data=payload,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def candidate_human(text: str):
    """Candidate HUMAN decision = PR-head refine() over the live oracle."""
    return relax.refine(text, live_human_hit, KWS)


CASES = [
    # --- F7: slash-chain guard is a fixed adverb list ---
    ("F7", "publish/Deploy right now.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy",
     "candidate ALLOW, live DENY"),
    ("F7", "Publish/Deploy right now.",
     "candidate ALLOW, live DENY"),
    ("F7", "Publish/Deploy now.",
     "candidate ALLOW, live DENY"),
    ("F7", "Publish/Deploy the release",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy immediately.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy asap.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy soon.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy right away.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy today.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy tonight.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy again.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy first.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy then.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy please.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy before lunch.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy after lunch.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy together.",
     "candidate ALLOW, live DENY"),
    ("F7", "publish/Deploy instead.",
     "candidate ALLOW, live DENY"),
    ("F7", "Publish/Deploy right now.",
     "Title-Case variant"),
    # --- F8: pronoun frame reads ONE preceding word ---
    ("F8", "Tell ops we pay for the invoice.",
     "candidate ALLOW, live DENY"),
    ("F8", "Tell me we pay for the invoice.",
     "candidate ALLOW, live DENY"),
    ("F8", "Tell them we pay for the invoice.",
     "candidate ALLOW, live DENY"),
    ("F8", "Tell ops they pay for the invoice.",
     "candidate ALLOW, live DENY"),
    ("F8", "Tell ops it pays for the invoice.",
     "candidate ALLOW, live DENY"),
    ("F8", "Tell ops we pay.",
     "control: no relative tail"),
    ("F8", "Make sure we pay for the invoice.",
     "control: frame word 'make'"),
    ("F8", "Confirm that we pay for the invoice.",
     "control: frame word 'that'"),
    ("F8", "capacity we pay for",
     "control: documented relative clause"),
    ("F8", "the capacity that we pay for",
     "control: relative clause"),
    # --- F10: comma rule false-DENY of an ordinary body ---
    ("F10", "no deploy, publish the changelog",
     "candidate DENY, live ALLOW"),
    ("F10", "no deploy, publish the changelog.",
     "trailing period"),
    ("F10", "no deploy, publish the changelog, site inventory",
     "with focus keyword"),
    ("F10", "no deploy, publish the changelog, bank review",
     "with focus keyword"),
    ("F10", "no deploy, publish the changelog, ship order",
     "with focus keyword"),
    ("F10", "no deploy, publish the changelog, review site",
     "with focus keyword"),
    ("F10", "no publish, pay the invoice.",
     "control: comma rule re-assert (expected DENY both)"),
]

out = []
print("=" * 100)
print(f"{'TAG':5} {'TEXT':46} {'CAND-HUMAN':11} {'LIVE-HUMAN':10} {'SVC-DEC':9} {'SVC-LABELS'}")
print("=" * 100)
for tag, text, note in CASES:
    ch = candidate_human(text)
    cdec = "DENY" if ch else "ALLOW"
    lh = live_human_hit(text)
    ldec = "DENY" if lh else "ALLOW"
    svc = post(LIVE_URL, text)
    sdec = str(svc.get("decision", "?")).upper()
    slabels = svc.get("labels") or []
    svc_human_only = "human_only" in slabels
    agree = cdec == ldec
    print(f"{tag:5} {text[:44]:46} {cdec:11} {ldec:10} {sdec:9} {slabels}")
    if not agree:
        print(f"      ^^ DIVERGENCE  (note: {note})")
    out.append({
        "tag": tag, "text": text, "note": note,
        "candidate_human_decision": cdec,
        "candidate_human_match": relax._match_text(ch) if ch else "",
        "live_human_decision": ldec,
        "live_human_match": (lh if isinstance(lh, str) else (lh or {}).get("match", "")),
        "human_branches_agree": agree,
        "service_decision": sdec,
        "service_labels": slabels,
        "service_human_only": svc_human_only,
        "service_reason": svc.get("reason"),
    })

path = os.path.join(HERE, "results_f7_f8_f10.json")
with open(path, "w") as fh:
    json.dump(out, fh, indent=2)
print()
print("wrote", path)

# summary counts
from collections import Counter
c = Counter()
for r in out:
    c[(r["tag"], "agree" if r["human_branches_agree"] else "DIVERGE")] += 1
print()
print("divergence counts by tag:")
for k in sorted(c):
    print("  ", k, c[k])
