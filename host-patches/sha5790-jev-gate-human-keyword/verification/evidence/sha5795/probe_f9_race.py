#!/usr/bin/env python3
"""SHA-5795 F9: is the NameError deterministic on the spliced copy?

Runs `python jev_gate.py` N times on a scratch copy of the live file with the
PR-head splice applied, on an EPHEMERAL port each time (never 8755), and sends
one classify request to each. Reports the outcome per run.

Scratch only. The live file is READ+COPY only.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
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
N = 8

spec = importlib.util.spec_from_file_location(
    "apply_sha5790", os.path.join(PKG, "patch", "apply_sha5790.py"))
sp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sp)


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


results = []
for i in range(N):
    work = tempfile.mkdtemp(prefix=f"sha5795-f9f-{i}-")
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

    port = free_port()
    env = dict(os.environ)
    env["JEV_GATE_HOST"] = "127.0.0.1"
    env["JEV_GATE_PORT"] = str(port)
    proc = subprocess.Popen([sys.executable, "jev_gate.py"], cwd=work, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(1.2)
    outcome = "UNKNOWN"
    detail = ""
    try:
        payload = json.dumps({"text": "You publish the release.", "title": "t",
                              "actor": "gsd", "shag_yes": True}).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/classify", data=payload,
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            outcome = "OK"
            detail = r.read().decode().replace("\n", " ")[:90]
    except urllib.error.HTTPError as e:
        outcome = f"HTTP {e.code}"
        detail = e.read().decode()[:120]
    except Exception as exc:  # noqa: BLE001
        outcome = type(exc).__name__
        detail = str(exc)[:120]

    # wait a moment for the server traceback to be written
    time.sleep(0.4)
    proc.terminate()
    try:
        out = proc.stdout.read()
    except Exception:  # noqa: BLE001
        out = ""
    name_err = "NameError" in out
    results.append((i, port, outcome, name_err, detail))
    print(f"run {i}: port={port} outcome={outcome:22} NameError_in_log={name_err}  {detail}")
    if i == 0 and name_err:
        idx = out.find("NameError")
        print("      log excerpt:", out[max(0, idx - 320):idx + 80].replace("\n", " | "))

name_errors = sum(1 for r in results if r[3])
ok = sum(1 for r in results if r[2] == "OK")
print()
print(f"SUMMARY: runs={N}  NameError-in-log={name_errors}/{N}  clean-responses={ok}/{N}")
print("verdict: NameError on first request is "
      + ("DETERMINISTIC" if name_errors == N else "INTERMITTENT"
         if name_errors else "NOT REPRODUCED"))
json.dump([{"run": r[0], "port": r[1], "outcome": r[2], "name_error": r[3],
            "detail": r[4]} for r in results],
          open(os.path.join(HERE, "results_f9_nameerror.json"), "w"), indent=2)
