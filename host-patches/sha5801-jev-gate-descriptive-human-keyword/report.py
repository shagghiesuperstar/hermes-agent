"""SHA-5801 measurement harness — three measured columns over one fixture corpus.

COLUMNS
=======
``live``      POST to the running gate at 127.0.0.1:8755 (read-only).
``live-file`` a COPY of the live ``jev_gate.py`` imported with its own SHA-5790
              layer and no SHA-5801: proves the copy reproduces the service before
              any change is judged against it.
``candidate`` the SAME copy, spliced by ``patch/apply_sha5801.py``'s own planner,
              driven through its ``_human_hit``.

NOTHING HERE EDITS THE LIVE FILE. The only files written are in a temp dir.

Run:
    python3 report.py --file ~/HermesWorkspace/jev-gate/jev_gate.py
    python3 report.py --file ... --json out.json        # machine-readable
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "patch"))

import fixtures  # noqa: E402
import apply_sha5801 as inst  # noqa: E402  (the installer's own planner is the splice)

CLASSIFY_URL = os.environ.get("JEV_GATE_URL", "http://127.0.0.1:8755/v1/classify")
HEALTH_URL = "http://127.0.0.1:8755/health"


def live_available() -> bool:
    try:
        with urllib.request.urlopen(HEALTH_URL, timeout=4) as fh:
            return b"jev-gate" in fh.read()
    except Exception:  # noqa: BLE001
        return False


def live_classify(text: str) -> dict:
    """Classify exactly as the puller does: the text, its title, the actor."""
    body = json.dumps({"text": text, "title": text.splitlines()[0][:80], "actor": "scooby"}).encode()
    req = urllib.request.Request(
        CLASSIFY_URL, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


def load_module(gate_path: str):
    """Import one gate copy in isolation.

    The gate's own SHA-5790 layer caches helpers by MODULE NAME, so two copies loaded
    under one name silently share the first copy's helper — the two columns then
    disagree with the files on disk. Purge the gate's helper modules and use a unique
    name per copy, then verify the loaded helper really is the one beside it.
    """
    for stale in list(sys.modules):
        if stale.startswith(("jev_gate", "_gate_under_test")):
            del sys.modules[stale]
    importlib.invalidate_caches()
    name = "_gate_" + os.path.basename(os.path.dirname(gate_path))
    spec = importlib.util.spec_from_file_location(name, gate_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def stage(target: str, splice: bool) -> str:
    """Copy the gate directory; optionally write the spliced file and helpers."""
    workdir = tempfile.mkdtemp(prefix="sha5801-report-")
    source_dir = os.path.dirname(os.path.abspath(target))
    dest = os.path.join(workdir, "cand" if splice else "plain")
    shutil.copytree(source_dir, dest, ignore=shutil.ignore_patterns("__pycache__", "*.bak-*", "*.tmp"))
    copy_path = os.path.join(dest, os.path.basename(target))
    if splice:
        with open(target) as fh:
            change = inst.plan(fh.read())
        with open(copy_path, "w") as fh:
            fh.write(change["new_text"])
        # The relax helper MUST be the packet's current file. Install it under its own
        # installed name (never trust a stale copy sitting in the live dir) and clear
        # any bytecode so a cached .pyc cannot shadow the source under test.
        import shutil as _sh

        _sh.copy2(inst.RELAX_SOURCE, os.path.join(dest, inst.RELAX_INSTALLED))
        _sh.copy2(inst.KEYWORDS_SOURCE, os.path.join(dest, inst.KEYWORDS_INSTALLED))
        for root, _dirs, files in os.walk(dest):
            for name in files:
                if name.endswith(".pyc"):
                    os.remove(os.path.join(root, name))
    # The sidecar name this copy's SHA-5790 layer expects is already correct: the
    # copy IS the live directory, so `jev_gate_sha5790_keywords.json` is present.
    return copy_path


def human_verdict(mod, text: str) -> dict:
    """Full classify through the copy, with focus_ok so only the HUMAN rule decides."""
    return mod._classify({"text": text, "title": text.splitlines()[0][:80], "focus_ok": True})


def row_for(name: str, text: str, expect: str, live, lf, cand, class_only: str | None = None) -> dict:
    return {
        "class_only": class_only,
        "name": name,
        "expect": expect,
        "text": text,
        "live": live.get("decision"),
        "live_labels": live.get("labels"),
        "live_matched": live.get("match") or _matched(live.get("reason")),
        "live_file": lf.get("decision"),
        "live_file_matched": lf.get("match"),
        "candidate": cand.get("decision"),
        "candidate_matched": cand.get("match"),
        "pass": cand.get("decision") == expect,
        "copy_reproduces_live": lf.get("decision") == live.get("decision"),
    }


def _matched(reason) -> str:
    import re

    m = re.search(r"matched:\s*'([^']*)'", str(reason or ""))
    return m.group(1) if m else ""


def run(target: str) -> dict:
    text_target = os.path.abspath(os.path.expanduser(target))
    before = inst.sha256(text_target)
    copy_plain = stage(text_target, splice=False)
    copy_spliced = stage(text_target, splice=True)
    plain = load_module(copy_plain)
    cand = load_module(copy_spliced)
    helper = sys.modules.get("jev_gate_sha5801_relax")
    if helper is not None:
        expected = open(inst.RELAX_SOURCE).read()
        if open(helper.__file__).read() != expected:
            raise SystemExit(f"harness fault: graded helper {helper.__file__} is not {inst.RELAX_SOURCE}")
    if any("jev_gate_sha5790_relax" not in k and "jev_gate_sha5801_relax" not in k for k in ()):  # noqa: SIM103
        pass
    have_live = live_available()

    groups = {
        "descriptive": [(f["name"], f["text"], f["expect"]) for f in fixtures.DESCRIPTIVE],
        "orders": [(n, t, "DENY") for n, t, _tok in fixtures.ORDERS],
        "limits": [(n, t, expect) for n, t, expect in fixtures.LIMITS],
    }
    _class_only = {f["name"]: f.get("class_only") for f in fixtures.DESCRIPTIVE}
    out_rows = {}
    for group, rows in groups.items():
        out_rows[group] = []
        for name, text, expect in rows:
            live = live_classify(text) if have_live else {"decision": "SKIPPED"}
            lf = human_verdict(plain, text)
            cd = human_verdict(cand, text)
            row = row_for(name, text, expect, live, lf, cd, _class_only.get(name))
            if group == "descriptive" and row.get("class_only") == "HUMAN":
                # A row that only exercises the HUMAN gate: grade the gate's own answer,
                # not the lane router (a CI job matrix legitimately routes HEAVY).
                row["candidate"] = "ALLOW" if cand._human_hit(text) is None else "DENY"
                row["live_file"] = "ALLOW" if plain._human_hit(text) is None else "DENY"
                row["pass"] = row["candidate"] == expect
            out_rows[group].append(row)

    after = inst.sha256(text_target)
    shutil.rmtree(os.path.dirname(copy_plain), ignore_errors=True)
    shutil.rmtree(os.path.dirname(copy_spliced), ignore_errors=True)

    summary = {}
    for group, rows in out_rows.items():
        summary[group] = {
            "rows": len(rows),
            "candidate_pass": sum(1 for r in rows if r["pass"]),
            "copy_matches_live": sum(1 for r in rows if r["copy_reproduces_live"]),
            "failures": [r["name"] for r in rows if not r["pass"]],
        }
    return {
        "target": text_target,
        "live_file_sha256": before,
        "preimage_match": before == inst.PREIMAGE_SHA,
        "live_file_untouched": before == after,
        "live_available": have_live,
        "summary": summary,
        "rows": out_rows,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--file", required=True)
    ap.add_argument("--json", default="")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()
    result = run(args.file)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump(result, fh, indent=2)
    if not args.quiet:
        print(f"target     : {result['target']}")
        print(f"sha256     : {result['live_file_sha256']}  preimage={'MATCH' if result['preimage_match'] else 'MISMATCH'}")
        print(f"live       : {'reachable' if result['live_available'] else 'NOT REACHABLE (live column skipped)'}")
        print(f"untouched  : {result['live_file_untouched']}")
        for group, rows in result["rows"].items():
            print(f"\n== {group} ==")
            print(f"{'case':38} {'expect':6} {'live':6} {'live-file':9} {'candidate':9} ok")
            for r in rows:
                ok = "PASS" if r["pass"] else "FAIL"
                print(
                    f"{r['name'][:38]:38} {r['expect']:6} {str(r['live'])[:6]:6} "
                    f"{str(r['live_file'])[:9]:9} {str(r['candidate'])[:9]:9} {ok}"
                )
        print("\nsummary:")
        for group, s in result["summary"].items():
            print(
                f"  {group:12} candidate {s['candidate_pass']}/{s['rows']} pass, "
                f"copy==live {s['copy_matches_live']}/{s['rows']}, failures={s['failures']}"
            )
    all_pass = all(s["candidate_pass"] == s["rows"] for s in result["summary"].values())
    return 0 if all_pass and result["live_file_untouched"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
