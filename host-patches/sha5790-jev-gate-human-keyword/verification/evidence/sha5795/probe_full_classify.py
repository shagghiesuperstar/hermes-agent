#!/usr/bin/env python3
"""SHA-5795 — END-TO-END candidate classify vs LIVE service, measured on the
FULL classify path (not just the HUMAN branch).

The candidate module is the live file's OWN source with the PR-head splice
applied (splice applied to a scratch COPY). It is driven IN-PROCESS via
_classify() so no socket and no port are involved; the live side is measured
over HTTP on 127.0.0.1:8755.

Scratch only. Live file READ+COPY only. 8755 never bound by this process.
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

spec = importlib.util.spec_from_file_location(
    "apply_sha5790", os.path.join(PKG, "patch", "apply_sha5790.py"))
sp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sp)

work = tempfile.mkdtemp(prefix="sha5795-full-")
copy = os.path.join(work, "jev_gate.py")
shutil.copy2(LIVE_FILE, copy)
shutil.copy2(os.path.join(PKG, "jev_gate_sha5790_relax.py"),
             os.path.join(work, "jev_gate_sha5790_relax.py"))
shutil.copy2(os.path.join(PKG, "live_keywords.json"),
             os.path.join(work, "jev_gate_sha5790_keywords.json"))
with open(copy) as fh:
    original_text = fh.read()
with open(copy, "w") as fh:
    fh.write(sp.plan(original_text)["new_text"])

sys.path.insert(0, work)
cand = importlib.import_module("jev_gate")
print("candidate module:", cand.__file__)
print("candidate _human_hit is the WRAPPLED one:",
      cand._human_hit.__doc__ is not None and "SHA-5790" in (cand._human_hit.__doc__ or ""))
print()


def cand_classify(text: str) -> dict:
    r = cand._classify({"text": text, "title": "t", "actor": "gsd", "shag_yes": True})
    r["ok"] = True
    return r


def live_post(text: str) -> dict:
    payload = json.dumps({"text": text, "title": "t", "actor": "gsd",
                          "shag_yes": True}).encode()
    req = urllib.request.Request(LIVE_URL, data=payload,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


CASES = [
    ("F7", "publish/Deploy right now."),
    ("F7", "publish/Deploy"),
    ("F7", "Publish/Deploy now."),
    ("F7", "Publish/Deploy the release"),
    ("F8", "Tell ops we pay for the invoice."),
    ("F8", "capacity we pay for"),
    ("F8", "Build/Test/Publish"),
    ("F10", "no deploy, publish the changelog, site inventory"),
    ("F10", "no deploy, publish the changelog, bank review"),
    ("F10", "no deploy, publish the changelog"),
    ("F10", "no publish, pay the invoice."),
    ("CTRL", "You publish the release."),
    ("CTRL", "publish lock stands"),
    ("CTRL", "no publish"),
]

out = []
print("=" * 104)
print(f"{'TAG':5} {'TEXT':44} {'CAND':6} {'CAND-LABELS':26} {'LIVE':6} {'LIVE-LABELS':22} {'SAME?'}")
print("=" * 104)
for tag, text in CASES:
    c = cand_classify(text)
    l = live_post(text)
    cd = str(c.get("decision", "?")).upper()
    ld = str(l.get("decision", "?")).upper()
    cl = c.get("labels") or []
    ll = l.get("labels") or []
    same = cd == ld
    print(f"{tag:5} {text[:42]:44} {cd:6} {str(cl):26} {ld:6} {str(ll):22} {same}")
    if not same:
        print(f"      CAND reason: {c.get('reason')}")
        print(f"      LIVE reason: {l.get('reason')}")
    out.append({
        "tag": tag, "text": text,
        "candidate_decision": cd, "candidate_labels": cl,
        "candidate_reason": c.get("reason"),
        "live_decision": ld, "live_labels": ll, "live_reason": l.get("reason"),
        "same_decision": same,
    })

path = os.path.join(HERE, "results_full_classify.json")
with open(path, "w") as fh:
    json.dump(out, fh, indent=2)
print()
print("wrote", path)
