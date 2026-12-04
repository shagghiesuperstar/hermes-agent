"""Informational: how wide is the comma-boundary tightening on ordinary card bodies?

DO #1 mandates the comma boundary (``no publish, pay the invoice.`` must fire). AR finding
F10 measured the other side of that rule on realistic Todo bodies — live ALLOWs them, the
candidate DENYs them — and the AR-VERIFY ruling was FALSE_POSITIVE (the behaviour is the
card's, and the state is the one the ticket was filed for). This script prints both
columns so the breadth is on the record instead of being discovered later.

It asserts nothing and exits 0: it is a receipt, not a gate.

    python3 probe_comma_breadth.py [--no-live]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from differential import classify_live  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords  # noqa: E402

BODIES = [
    "no deploy, publish the changelog",
    "no stock changes, publish the release notes",
    "no code changes, publish the catalog entry",
    "no deploy, purchase the domain",
    "no emails, customer email the vendor",
    "no spend, pay the invoice",
    "not required, purchase the license",
    "no deploy, dns the domain",
    "no deploy, publish the release.",
    "no order changes, pay the supplier",
    "no stock writes, publish the price update",
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-live", action="store_true")
    ap.add_argument("--json", default=os.path.join(HERE, "probe_comma_breadth.json"))
    args = ap.parse_args()

    keywords = live_keywords()
    rows = []
    tighter = 0
    for text in BODIES:
        candidate = "DENY" if human_keyword_hit(text, keywords) else "ALLOW"
        live = "skipped" if args.no_live else classify_live(text)["decision"]
        if live != "skipped" and candidate != live:
            tighter += 1
        rows.append({"text": text, "candidate": candidate, "live": live})
        print(f'candidate={candidate:<5} live={live:<8} {text!r}')

    total = len(BODIES)
    print()
    print(f"{total} ordinary card bodies probed; candidate stricter than live on {tighter}")
    print("these are the comma-boundary tightenings DO #1 mandates (AR finding F10 ruling: FALSE_POSITIVE)")
    with open(args.json, "w") as fh:
        json.dump({"rows": rows, "stricter_than_live": tighter, "probed": total}, fh, indent=1)
    print(f"wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
