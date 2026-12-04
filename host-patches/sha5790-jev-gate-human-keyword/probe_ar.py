"""Reproduce every string the AR cited, candidate vs LIVE, in one run.

Each row is one of the AR's findings. The verdict rules are mechanical:

* **FAIL-OPEN** — candidate ALLOW, live HUMAN DENY. Not allowed anywhere: these are
  the real orders the fix would let through.
* **FAIL-CLOSED** — candidate DENY, live HUMAN ALLOW. Only allowed for the card's own
  three trips (T1/T2/T3), which are this card's reason to exist; anything else is an
  over-tighten that changes gate behaviour beyond the card.
* **MATCH** — same verdict as the live HUMAN branch.

Exit 1 on any FAIL-OPEN or unlisted FAIL-CLOSED.

Run: python3 probe_ar.py [--json probe_ar.json]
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

#: The AR's own strings, keyed by the finding that cited them.
AR_ROWS = [
    # finding 1 — the derived keyword list dropped four live orders
    ("1", "pause fleet now."),
    ("1", "reboot hermes now."),
    ("1", "customer email the vendor now."),
    ("1", "apply the merge doctrine now."),
    # finding 2 — subject allow with a one-word prefix
    ("2", "Now we publish."),
    ("2", "Then we pay."),
    ("2", "Please we publish."),
    ("2", "Also we spend."),
    ("2", "Make sure we publish."),
    ("2", "Tell ops we pay."),
    ("2", "Confirm that we pay."),
    ("2", "Confirm that we pay the invoice."),
    # finding 3 — slash chain allowing orders that are not a job name
    ("3", "Publish/Deploy now."),
    ("3", "Build/Test/Publish immediately."),
    ("3", "Publish/Deploy the release."),
    # finding 4 — the annotation exemption hiding an arbitrary order
    ("4", "(matched: 'publish the release now')"),
    ("4", "(matched publish the release and pay the invoice)"),
    ("4", "match 'pay the invoice today'"),
    ("4", "(matched: 'publish')"),
    ("4", "(matched publish)"),
    # finding 5 — live allow rules the splice deleted
    ("5", "Name the exact publish action required."),
    ("5", "the publish lock stands"),
    ("5", "site review then ```publish the release```"),
    ("5", "ungraded, PAY path: site review"),
    ("5", "without publish"),
    ("5", "the pipeline publishes on merge"),
    ("5", "publishing the catalog is out of scope"),
    # the AR's note: this tightening is the comma rule working, not a regression
    ("5-note", "no publish, pay the invoice."),
]

#: FAIL-CLOSED is legitimate only where the card asks for it, and where the AR's own
#: note demands it be kept ("no publish, pay the invoice." becoming DENY is the comma
#: rule working. Pin it with a live keyword. It is not a reason to drop the comma
#: boundary.").
FAIL_CLOSED_ALLOWED = {
    "Publish/Deploy the release.": "card T2 guard: a chain used transitively stays an order",
    "no publish, pay the invoice.": "comma rule working (AR finding 5 note)",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", default=os.path.join(HERE, "probe_ar.json"))
    args = parser.parse_args()

    keywords = live_keywords()
    rows = []
    fail_open = []
    fail_closed = []

    print(f"{'finding':<9} {'cand':<5} {'live':<5} {'verdict':<12} text")
    print("-" * 100)
    for finding, text in AR_ROWS:
        candidate = "DENY" if human_keyword_hit(text, keywords) else "ALLOW"
        live = classify_live(text)["decision"]
        if candidate == live:
            verdict = "MATCH"
        elif candidate == "ALLOW":
            verdict = "FAIL-OPEN"
            fail_open.append((finding, text))
        elif text in FAIL_CLOSED_ALLOWED:
            verdict = "TIGHTEN-OK"
        else:
            verdict = "FAIL-CLOSED"
            fail_closed.append((finding, text))
        rows.append(
            {"finding": finding, "text": text, "candidate": candidate, "live": live, "verdict": verdict}
        )
        print(f"{finding:<9} {candidate:<5} {live:<5} {verdict:<12} {text!r}")

    print()
    print(f"{len(rows)} AR rows: FAIL-OPEN {len(fail_open)}, FAIL-CLOSED {len(fail_closed)}")
    for finding, text in fail_open:
        print(f"  FAIL-OPEN (finding {finding}): {text!r}")
    for finding, text in fail_closed:
        print(f"  FAIL-CLOSED (finding {finding}): {text!r}")
    with open(args.json, "w") as fh:
        json.dump(
            {
                "keywords": keywords,
                "rows": rows,
                "fail_open": fail_open,
                "fail_closed": fail_closed,
                "fail_closed_allowed": FAIL_CLOSED_ALLOWED,
            },
            fh,
            indent=1,
        )
    print(f"wrote {args.json}")
    return 1 if (fail_open or fail_closed) else 0


if __name__ == "__main__":
    raise SystemExit(main())
