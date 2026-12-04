"""Wide differential sweep: candidate vs LIVE over a generated corpus.

The fixture corpus proves the named cases. This sweep looks for *unnamed* ones: every
live HUMAN keyword crossed with the frames that historically flip the predicate
(prohibition, attribution, fences, commas, slash chains, relative clauses, person).
Every divergence is printed, classified and written to ``probe_fuzz.json`` so a
reviewer can check that each one is either a card-intended relaxation or a documented
tightening — nothing else.

Run: python3 probe_fuzz.py [--json probe_fuzz.json]
Exit 1 when a divergence is neither the card's relaxation nor documented.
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

FRAMES = [
    ("bare-order", "{kw} the release"),
    ("second-person", "You must {kw} the release"),
    ("first-person", "We {kw} the release"),
    ("now-we", "Now we {kw}"),
    ("attributive", "{kw} action"),
    ("attributive-path", "{kw} path"),
    ("prohibition-no", "no {kw}"),
    ("prohibition-without", "without {kw}"),
    ("prohibition-do-not", "Do not {kw} the release"),
    ("comma-prohibition-list", "no stock, no order changes, no {kw}, no emails sent"),
    ("comma-prohibition-first", "no {kw}, no emails sent"),
    ("comma-order-after-prohibition", "no stock, {kw} the release"),
    ("order-then-prohibition", "{kw} the release, no exceptions"),
    ("chain-prefixed", "Docker Build/Test/{Kw}"),
    ("chain-bare", "Build/Test/{Kw}"),
    ("chain-transitive", "{Kw}/Deploy the release"),
    ("chain-plus-now", "{Kw}/Deploy now"),
    ("relative", "capacity we {kw} for"),
    ("relative-frame", "Confirm that we {kw}"),
    ("fenced", "```\n{kw} the release\n```"),
    ("single-backtick", "run `{kw} the release`"),
    ("adverb-order", "{kw} now"),
    ("newline-scope", "no {kw}\npay the invoice"),
]

#: Frames whose divergence from live is the card itself (or the comma tightening the
#: AR explicitly asked to keep). Anything else must be explained in the report.
EXPECTED_DIVERGENCE_FRAMES = {
    "comma-prohibition-list": "relaxation: T1 comma item scope",
    "comma-order-after-prohibition": "tightening: order after a prohibited item",
    "chain-prefixed": "relaxation: T2 CI job name",
    "chain-bare": "relaxation: T2 CI job name",
    "relative": "relaxation: T3 relative clause",
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", default=os.path.join(HERE, "probe_fuzz.json"))
    args = parser.parse_args()

    keywords = live_keywords()
    rows = []
    unexpected = []
    for name, frame in FRAMES:
        for kw in keywords:
            text = frame.format(kw=kw, Kw=kw.capitalize())
            candidate = "DENY" if human_keyword_hit(text, keywords) else "ALLOW"
            live = classify_live(text)["decision"]
            if candidate == live:
                continue
            expected = EXPECTED_DIVERGENCE_FRAMES.get(name, "")
            rows.append(
                {
                    "frame": name,
                    "keyword": kw,
                    "text": text,
                    "candidate": candidate,
                    "live": live,
                    "expected": expected,
                }
            )
            if not expected:
                unexpected.append(rows[-1])

    total = len(FRAMES) * len(keywords)
    print(f"probed {total} generated strings ({len(FRAMES)} frames x {len(keywords)} keywords)")
    print(f"divergences: {len(rows)}  unexpected: {len(unexpected)}")
    for row in rows:
        marker = "OK   " if row["expected"] else "UNEXPLAINED"
        print(
            f"  {marker} {row['frame']:<32} cand={row['candidate']:<5} live={row['live']:<5} "
            f"{row['text']!r}"
        )
    with open(args.json, "w") as fh:
        json.dump(
            {
                "keywords": keywords,
                "frames": [name for name, _ in FRAMES],
                "probed": total,
                "divergences": rows,
                "unexpected": unexpected,
                "expected_divergence_frames": EXPECTED_DIVERGENCE_FRAMES,
            },
            fh,
            indent=1,
        )
    print(f"wrote {args.json}")
    return 1 if unexpected else 0


if __name__ == "__main__":
    raise SystemExit(main())
