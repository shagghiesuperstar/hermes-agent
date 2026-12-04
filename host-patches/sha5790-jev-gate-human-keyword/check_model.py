"""Offline proof that ``live_reference`` reproduces the recorded live gate.

``live_probe_corpus.json`` holds 257 strings actually sent to ``POST /v1/classify``
during this card, each with the verdict the live HUMAN branch returned
(``focus_ok: true``, so the focus lock cannot mask it). This script re-runs the model
over the same corpus and fails if a single verdict differs.

Run: python3 check_model.py
"""

from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from jev_gate_human_predicate import live_keywords, live_reference_hit  # noqa: E402

CORPUS = os.path.join(HERE, "live_probe_corpus.json")


def main() -> int:
    with open(CORPUS) as fh:
        corpus = json.load(fh)
    keywords = live_keywords()
    rows = corpus["rows"]
    bad = []
    for row in rows:
        model = bool(live_reference_hit(row["text"], keywords))
        if model != row["live_human_branch"]:
            bad.append((row["text"], row["live_human_branch"], model, row.get("live_match")))
    deny = sum(1 for row in rows if row["live_human_branch"])
    print(f"recorded live probes: {len(rows)} ({deny} DENY, {len(rows) - deny} ALLOW)")
    print(f"model mismatches: {len(bad)}")
    for text, live, model, match in bad:
        print(f"  live={live} model={model} match={match!r} text={text!r}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
