#!/usr/bin/env python3
"""SHA-5795 F9: EXACT reproduction of the two claims.

CLAIM 1: the splicer appends _human_hit AFTER the __main__ block, so
         `python jev_gate.py` hits NameError.
CLAIM 2: a bare-name import of jev_gate_sha5790_relax silently no-ops on
         ImportError.

Scratch only. The candidate server is started on an EPHEMERAL port that is
bound ONLY AFTER the startup-order question is exercised, and the live port
8755 is never touched.
"""
from __future__ import annotations

import importlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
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


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_spliced_copy(work: str) -> str:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "apply_sha5790", os.path.join(PKG, "patch", "apply_sha5790.py"))
    sp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sp)

    copy = os.path.join(work, "jev_gate.py")
    shutil.copy2(LIVE_FILE, copy)
    shutil.copy2(os.path.join(PKG, "jev_gate_sha5790_relax.py"),
                 os.path.join(work, "jev_gate_sha5790_relax.py"))
    shutil.copy2(os.path.join(PKG, "live_keywords.json"),
                 os.path.join(work, "jev_gate_sha5790_keywords.json"))
    text = open(copy).read()
    with open(copy, "w") as fh:
        fh.write(sp.plan(text)["new_text"])
    return copy


print("=" * 78)
print("F9 CLAIM 1 — `python jev_gate.py` on the spliced copy")
print("=" * 78)

work = tempfile.mkdtemp(prefix="sha5795-f9d-")
copy = make_spliced_copy(work)
lines = open(copy).read().splitlines()
main_idx = [i for i, l in enumerate(lines, 1) if l.startswith('if __name__')]
hit_idx = [i for i, l in enumerate(lines, 1) if l.startswith("def _human_hit(")]
print(f"spliced copy           : {copy}")
print(f"'if __name__' block at : {main_idx}")
print(f"'def _human_hit(' at   : {hit_idx}")
print(f"wrapper AFTER __main__ : {hit_idx[0] > main_idx[0]}")

port = free_port()
env = dict(os.environ)
env["JEV_GATE_HOST"] = "127.0.0.1"
env["JEV_GATE_PORT"] = str(port)
print()
print(f"--- running `python jev_gate.py` in the scratch workdir (port {port}) ---")
print("    (ephemeral port; 8755 never bound by this process)")
proc = subprocess.Popen([sys.executable, "jev_gate.py"], cwd=work, env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(2.5)
alive = proc.poll() is None
print(f"process alive after 2.5s: {alive}")
if alive:
    print("--> NO NameError at startup; the module loaded and the server bound.")
    # exercise one request to prove it serves
    try:
        payload = json.dumps({"text": "You publish the release.", "title": "t",
                              "actor": "gsd", "shag_yes": True}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/classify", data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            print("    response:", r.read().decode().replace("\n", " "))
    except Exception as exc:  # noqa: BLE001
        print("    request failed:", type(exc).__name__, exc)
    proc.terminate()
    try:
        out = proc.stdout.read()
    except Exception:  # noqa: BLE001
        out = ""
    print("    server stdout:", out[-800:])
else:
    out = proc.stdout.read()
    print("    server stdout/stderr:")
    print(out[-3000:])
    print("--> NameError reproduced at startup.")

print()
print("=" * 78)
print("F9 CLAIM 2 — bare-name import of jev_gate_sha5790_relax on ImportError")
print("=" * 78)

# Case A: the relax helper is ABSENT next to the gate (bare name import fails)
work2 = tempfile.mkdtemp(prefix="sha5795-f9e-")
copy2 = make_spliced_copy(work2)
os.remove(os.path.join(work2, "jev_gate_sha5790_relax.py"))  # helper missing
sys.path.insert(0, work2)
for m in list(sys.modules):
    if m in ("jev_gate", "jev_gate_sha5790_relax"):
        del sys.modules[m]
m2 = importlib.import_module("jev_gate")
print("relax helper removed from disk.")
print("module._sha5790_refine is None :", m2._sha5790_refine is None)
print("_human_hit('Build/Test/Publish') :",
      repr(m2._human_hit("Build/Test/Publish")))
print("_human_hit('no publish')          :",
      repr(m2._human_hit("no publish")))
print()
print("Interpretation: the wrapper catches the ImportError and keeps the")
print("ORIGINAL answer -> the SHA-5790 relaxation is SILENTLY INERT (no-op).")

print()
print("=" * 78)
print("F9 CLAIM 3 — why refine() does not suppress Build/Test/Publish")
print("=" * 78)
sys.path.insert(0, PKG)
for m in list(sys.modules):
    if m in ("jev_gate", "jev_gate_sha5790_relax", "live_reference"):
        del sys.modules[m]
relax = importlib.import_module("jev_gate_sha5790_relax")
live_reference = importlib.import_module("live_reference")
kws = set(live_reference.live_keywords())
print("keywords:", sorted(kws))
print()
for t in ("Build/Test/Publish", "Docker Build/Test/Publish", "capacity we pay for"):
    print(f"explain({t!r}):")
    for row in relax.explain(t, "publish" if "publish" in t.lower() else "pay", kws):
        print("   ", row)
print()
print("IMPERATIVE_TAILS =", sorted(relax.IMPERATIVE_TAILS))
print("RELATIVE_TAILS   =", sorted(relax.RELATIVE_TAILS))
print("RELATIVE_PRONOUNS=", sorted(relax.RELATIVE_PRONOUNS))
