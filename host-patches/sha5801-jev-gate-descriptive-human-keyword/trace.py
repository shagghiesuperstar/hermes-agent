#!/usr/bin/env python3
"""Why does a fixture land where it lands? Prints the oracle, then every rule verdict."""
import os
import sys
import shutil
import tempfile
import importlib.util

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "patch"))

import fixtures  # noqa: E402
import jev_gate_sha5801_relax as R  # noqa: E402
import apply_sha5801 as inst  # noqa: E402

LIVE_DIR = os.path.expanduser("~/HermesWorkspace/jev-gate")


def live_chain():
    tmp = tempfile.mkdtemp(prefix="trace-")
    d = os.path.join(tmp, "g")
    os.makedirs(d)
    for f in ("jev_gate.py", "jev_gate_sha5790_relax.py", "jev_gate_sha5790_keywords.json"):
        shutil.copy2(os.path.join(LIVE_DIR, f), d)
    spec = importlib.util.spec_from_file_location("gtrace", os.path.join(d, "jev_gate.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    kw = m._sha5790_keywords()
    oracle = lambda t: m._sha5790_refine(t, m._human_hit_pre_sha5790, kw)  # noqa: E731
    pre = m._human_hit_pre_sha5790
    return oracle, pre, kw


def trace(name, text, oracle, pre, kw):
    print(f"\n=== {name}\n    {text!r}")
    print(f"    pre-5790 : {pre(text)!r}")
    print(f"    live     : {oracle(text)!r}")
    pat = R._keyword_pattern(kw)
    for m in pat.finditer(text):
        cs, ce = R._clause_bounds(text, m.start())
        sup = R._suppressed_at(text, m, m.group(0))
        aff = R.affirmative(text, m.start(), m.group(0))
        print(f"    occ {m.group(0)!r}@{m.start()} suppressed={sup!r} affirmative={aff} clause={text[cs:ce].strip()[:90]!r}")
    print(f"    refine   : {R.refine(text, oracle, kw)!r}")


def main():
    oracle, pre, kw = live_chain()
    wanted = sys.argv[1:]
    groups = [("D", fixtures.DESCRIPTIVE), ("O", fixtures.ORDERS), ("L", fixtures.LIMITS)]
    for _tag, rows in groups:
        for row in rows:
            if _tag == "D":
                name, text = row["name"], row["text"]
            else:
                name, text = row[0], row[1]
            if wanted and not any(w in name for w in wanted):
                continue
            trace(name, text, oracle, pre, kw)


if __name__ == "__main__":
    main()
