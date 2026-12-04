"""SHA-5790 differential: LEGACY (measured live model) / CANDIDATE / LIVE, every fixture.

The LIVE column is a real measurement: ``POST /v1/classify`` on the reverse-forwarded
gate loopback with ``focus_ok: true``, which removes the focus-lock DENY so the HUMAN
branch is what the column reports. A row's live verdict is "DENY" only when the
response labels contain ``human_only`` — anything else (``focus_lock``, ``quick``) is
another branch of the gate and is not this card's business.

Hard assertions (exit 1 on failure):

1. ``LEGACY`` must equal ``LIVE`` on every fixture. If it does not, the model in
   ``live_reference.py`` is wrong and the candidate cannot be trusted; fix the model
   before touching the candidate.
2. ``CANDIDATE`` must equal each fixture's ``expect``.
3. Every candidate/live divergence must be named in ``fixtures.DOCUMENTED_DIVERGENCE``.

Run: python3 differential.py [--json out.json] [--quiet]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from fixtures import DOCUMENTED_DIVERGENCE, FIXTURES  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords, live_reference_hit  # noqa: E402

DEFAULT_URL = "http://127.0.0.1:8755/v1/classify"


def classify_live(text: str, url: str = DEFAULT_URL, actor: str = "pi") -> dict:
    body = {"text": text, "actor": actor, "focus_ok": True}
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as fh:
            payload = json.load(fh)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise SystemExit(f"live gate unreachable at {url}: {exc}") from exc
    labels = payload.get("labels") or []
    return {
        "decision": "DENY" if "human_only" in labels else "ALLOW",
        "labels": labels,
        "match": payload.get("match") or "",
        "reason": payload.get("reason") or "",
        "class": payload.get("class") or "",
    }


def _decision(hit) -> str:
    return "DENY" if hit else "ALLOW"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--actor", default="pi")
    parser.add_argument("--json", default=os.path.join(HERE, "differential.json"))
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    keywords = live_keywords()
    rows = []
    legacy_mismatch = []
    candidate_mismatch = []
    undocumented = []

    for fixture in FIXTURES:
        text = fixture["text"]
        legacy = _decision(live_reference_hit(text, keywords))
        candidate = _decision(human_keyword_hit(text, keywords))
        live = classify_live(text, args.url, args.actor)
        row = {
            "name": fixture["name"],
            "group": fixture["group"],
            "text": text,
            "expect": fixture["expect"],
            "legacy": legacy,
            "candidate": candidate,
            "live": live["decision"],
            "live_match": live["match"],
            "live_labels": live["labels"],
            "documented": DOCUMENTED_DIVERGENCE.get(fixture["name"], ""),
            "note": fixture.get("note", ""),
        }
        rows.append(row)
        if legacy != live["decision"]:
            legacy_mismatch.append(row)
        if candidate != fixture["expect"]:
            candidate_mismatch.append(row)
        if candidate != live["decision"] and fixture["name"] not in DOCUMENTED_DIVERGENCE:
            undocumented.append(row)

    if not args.quiet:
        print(f"{'fixture':<34} {'grp':<4} {'exp':<5} {'legacy':<6} {'cand':<6} {'live':<5} flag")
        print("-" * 100)
        for row in rows:
            flag = "" if row["candidate"] == row["live"] else "DIFF"
            print(
                f"{row['name']:<34} {row['group']:<4} {row['expect']:<5} "
                f"{row['legacy']:<6} {row['candidate']:<6} {row['live']:<5} {flag}"
            )

    changes = [r for r in rows if r["legacy"] != r["candidate"]]
    print()
    print(f"fixtures: {len(rows)}  live-model == live: {len(rows) - len(legacy_mismatch)}/{len(rows)}")
    print(f"candidate != expect: {len(candidate_mismatch)}")
    print(f"change surface (legacy != candidate): {len(changes)}")
    for row in changes:
        print(f"  {row['legacy']} -> {row['candidate']}  {row['name']:<34} {row['documented']}")
    if legacy_mismatch:
        print("\nMODEL != LIVE (fix live_reference.py):")
        for row in legacy_mismatch:
            print(f"  {row['name']}: model={row['legacy']} live={row['live']} labels={row['live_labels']}")
    if candidate_mismatch:
        print("\nCANDIDATE != EXPECT:")
        for row in candidate_mismatch:
            print(f"  {row['name']}: candidate={row['candidate']} expect={row['expect']} text={row['text']!r}")
    if undocumented:
        print("\nUNDOCUMENTED DIVERGENCE (candidate vs live):")
        for row in undocumented:
            print(f"  {row['name']}: candidate={row['candidate']} live={row['live']} text={row['text']!r}")

    with open(args.json, "w") as fh:
        json.dump(
            {
                "live_url": args.url,
                "keywords": keywords,
                "rows": rows,
                "summary": {
                    "fixtures": len(rows),
                    "legacy_mismatch": len(legacy_mismatch),
                    "candidate_mismatch": len(candidate_mismatch),
                    "change_surface": len(changes),
                    "undocumented_divergence": len(undocumented),
                },
            },
            fh,
            indent=1,
        )
    print(f"wrote {args.json}")

    return 1 if (legacy_mismatch or candidate_mismatch or undocumented) else 0


if __name__ == "__main__":
    raise SystemExit(main())
