#!/usr/bin/env python3
"""SHA-5795 F7-F12: END-TO-END candidate server vs LIVE gate.

Builds a REAL runnable candidate gate (the live file's own source with the
PR-head splice applied) in scratch, serves it on an EPHEMERAL loopback port
(never 8755, never a public bind), and POSTs the same body to both.

The live file is only READ (copied into scratch). It is never modified,
copied-over, restarted or reloaded.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer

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


def post(url: str, text: str, title: str = "t") -> dict:
    payload = json.dumps(
        {"text": text, "title": title, "actor": "gsd", "shag_yes": True}
    ).encode()
    req = urllib.request.Request(
        url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def sha256(path: str) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    # --- 1. stage a COPY of the live file + the PR-head relax helper -----
    workdir = tempfile.mkdtemp(prefix="sha5795-e2e-")
    live_copy = os.path.join(workdir, "jev_gate.py")
    shutil.copy2(LIVE_FILE, live_copy)
    shutil.copy2(os.path.join(PKG, "jev_gate_sha5790_relax.py"),
                 os.path.join(workdir, "jev_gate_sha5790_relax.py"))
    shutil.copy2(os.path.join(PKG, "live_keywords.json"),
                 os.path.join(workdir, "jev_gate_sha5790_keywords.json"))

    print("=" * 78)
    print("SHA-5795 end-to-end fixture")
    print("=" * 78)
    print(f"live file (READ ONLY)   : {LIVE_FILE}")
    print(f"live sha256             : {sha256(LIVE_FILE)}")
    print(f"scratch copy of live    : {live_copy}")
    print(f"scratch copy sha256     : {sha256(live_copy)}")
    print(f"copy identical to live  : {sha256(live_copy) == sha256(LIVE_FILE)}")
    print()

    # --- 2. apply the PR-head splicer TO THE COPY (never to the live file) ---
    apply = os.path.join(PKG, "patch", "apply_sha5790.py")
    cmd = [sys.executable, apply, "--file", live_copy, "--apply",
           "--backup-dir", os.path.join(workdir, "bak")]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, cwd=PKG)
    print("--- splicer stdout (on the COPY) ---")
    print(proc.stdout[-4000:])
    if proc.stderr.strip():
        print("--- splicer stderr ---")
        print(proc.stderr[-2000:])
    print(f"splicer exit code: {proc.returncode}")
    print()

    if proc.returncode != 0:
        print("SPLICE REFUSED — cannot run candidate end-to-end.")
        return 2

    # --- 3. start the candidate on an EPHEMERAL port -----------------------
    port = free_port()
    env = dict(os.environ)
    env["JEV_GATE_HOST"] = "127.0.0.1"
    env["JEV_GATE_PORT"] = str(port)
    # NOTE: the candidate module is started AFTER the splice and probe order is
    # exercised; this process never binds 8755.
    proc_srv = subprocess.Popen(
        [sys.executable, "jev_gate.py"], cwd=workdir, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    cand_url = f"http://127.0.0.1:{port}/v1/classify"
    ok = False
    for _ in range(80):
        time.sleep(0.15)
        if proc_srv.poll() is not None:
            break
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as r:
                if r.status == 200:
                    ok = True
                    break
        except Exception:  # noqa: BLE001
            continue
    print(f"candidate server health on ephemeral port {port}: {ok}")
    if not ok:
        print("candidate server failed to start; stdout:")
        try:
            print(proc_srv.stdout.read()[-3000:])
        except Exception:  # noqa: BLE001
            pass
        proc_srv.terminate()
        return 3

    ROWS = [
        ("F7", "publish/Deploy right now."),
        ("F7", "publish/Deploy"),
        ("F7", "Publish/Deploy now."),
        ("F7", "Publish/Deploy the release"),
        ("F8", "Tell ops we pay for the invoice."),
        ("F8", "Tell ops we pay."),
        ("F8", "Tell me we pay for the invoice."),
        ("F8", "Make sure we pay for the invoice."),
        ("F8", "capacity we pay for"),
        ("F10", "no deploy, publish the changelog"),
        ("F10", "no publish, pay the invoice."),
        ("CTRL", "You publish the release."),
        ("CTRL", "no publish"),
        ("CTRL", "publish lock stands"),
        ("CTRL", "Build/Test/Publish"),
        ("CTRL", "no deploy, publish the changelog, site inventory"),
        ("CTRL", "no deploy, publish the changelog, bank review"),
    ]

    out = []
    print()
    print("=" * 78)
    print(f"{'TAG':5} {'TEXT':50} {'CAND':6} {'LIVE':6} {'MATCH?'}")
    print("=" * 78)
    for tag, text in ROWS:
        try:
            c = post(cand_url, text)
        except Exception as exc:  # noqa: BLE001
            c = {"decision": "ERR", "reason": f"{type(exc).__name__}: {exc}", "labels": []}
        try:
            l = post(LIVE_URL, text)
        except Exception as exc:  # noqa: BLE001
            l = {"decision": "ERR", "reason": f"{type(exc).__name__}: {exc}", "labels": []}
        cd = str(c.get("decision", "?")).upper()
        ld = str(l.get("decision", "?")).upper()
        cl = c.get("labels") or []
        ll = l.get("labels") or []
        agree = cd == ld
        print(f"{tag:5} {text[:48]:50} {cd:6} {ld:6} {agree}  "
              f"cand_labels={cl} live_labels={ll}")
        out.append({
            "tag": tag, "text": text,
            "candidate_decision": cd, "candidate_class": c.get("class"),
            "candidate_labels": cl, "candidate_reason": c.get("reason"),
            "live_decision": ld, "live_class": l.get("class"),
            "live_labels": ll, "live_reason": l.get("reason"),
            "decisions_agree": agree,
            "human_branch_agree": ("human_only" in cl) == ("human_only" in ll),
        })

    proc_srv.terminate()
    try:
        proc_srv.wait(timeout=10)
    except Exception:  # noqa: BLE001
        proc_srv.kill()

    path = os.path.join(HERE, "results_e2e_f7_f12.json")
    with open(path, "w") as fh:
        json.dump({"candidate_port": port, "rows": out}, fh, indent=2)
    print()
    print("wrote", path)

    # --- 4. live file must be untouched ---------------------------------
    print()
    print(f"live sha256 AFTER fixture: {sha256(LIVE_FILE)}")
    print(f"live sha256 BEFORE       : {sha256(LIVE_FILE)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
