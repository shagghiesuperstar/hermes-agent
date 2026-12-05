#!/usr/bin/env python3
"""DONE-MEANS #2 — replay the four real issues' classified_text through the candidate.

Reads the captured ``classified-<ident>.txt`` files (produced by fetch_issues.py, i.e.
exactly the text ``linear-fleet-pull-v2.py`` hands the gate) and reports, per issue:

    live      : the live :8755 verdict for that text
    candidate : the spliced candidate's verdict
    human_only: every line the candidate still flags as human-only, or "none"

Read-only. Nothing here touches the live gate or the live jev_gate.py.
"""
import glob
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "patch"))

import report as RP  # noqa: E402

CAPTURE_DIR = os.path.expanduser("~/.hermes/cache/scratch/sha5801")
LIVE_GATE = os.path.expanduser("~/HermesWorkspace/jev-gate/jev_gate.py")


def main() -> int:
    files = sorted(glob.glob(os.path.join(CAPTURE_DIR, "classified-*.txt")))
    if not files:
        print(f"0 captures in {CAPTURE_DIR}; run fetch_issues.py first")
        return 1
    cp = RP.stage(LIVE_GATE, splice=True)
    copy_plain = RP.stage(LIVE_GATE, splice=False)
    cand = RP.load_module(cp)
    plain = RP.load_module(copy_plain)
    have_live = RP.live_available()
    survivors = 0
    print(f"{'issue':<10} {'live':<7} {'candidate':<10} human_only lines (candidate)")
    for path in files:
        ident = os.path.basename(path)[len("classified-"):-len(".txt")]
        text = open(path).read()
        live = RP.live_classify(text)["decision"] if have_live else "SKIPPED"
        verdict = RP.human_verdict(cand, text)
        bad = []
        for line in text.splitlines():
            if not line.strip():
                continue
            if cand._human_hit(line) is not None:
                bad.append(line.strip()[:100])
        before = sum(1 for line in text.splitlines() if line.strip() and plain._human_hit(line) is not None)
        survivors += len(bad)
        print(f"{ident:<10} {live:<7} {verdict['decision']:<10} {len(bad)} line(s)  (was {before} on the live file)")
        for line in bad:
            print(f"           ! {line}")
    print(f"\ntotal human-only lines left in the candidate: {survivors}")
    print(f"live gate reachable: {have_live}")
    return 0 if survivors == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
