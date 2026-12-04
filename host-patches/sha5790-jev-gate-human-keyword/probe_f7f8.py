"""Re-measure the AR round-4 findings F7 and F8 against the candidate AND the live gate.

Read-only: POST /v1/classify on the gate loopback with focus_ok, plus the offline
candidate. Prints one row per string with both columns so the handoff can quote it.

    python3 probe_f7f8.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from jev_gate_human_predicate import human_keyword_hit, live_keywords  # noqa: E402

URL = "http://127.0.0.1:8755/v1/classify"

ROWS = [
    # F7: an instruction that follows a slash list
    ("F7-slash-list-right-now", "Publish/Deploy right now."),
    ("F7-bare-slash-chain", "Publish/Deploy"),
    ("F7-bare-slash-chain-pay", "Pay/Deploy"),
    ("F7-slash-list-as-soon-as", "Publish/Deploy as soon as CI is green."),
    ("F7-ci-name-control", "Build/Test/Publish"),
    ("F7-ci-name-prefixed", "Docker Build/Test/Publish"),
    # F8: an instruction frame with an intervening noun phrase
    ("F8-tell-ops-pay-for", "Tell ops we pay for the invoice."),
    ("F8-tell-team-publish-for", "Tell the ops team we publish for the release."),
    ("F8-ping-scooby-pay-for", "Ping Scooby that we pay for the invoice."),
    ("F8-relative-control", "capacity we pay for"),
    ("F8-relative-control-2", "This lane has capacity we pay for whether or not it is used."),
]


def live(text: str) -> dict:
    body = {"text": text, "actor": "pi", "focus_ok": True}
    req = urllib.request.Request(
        URL, data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as fh:
            payload = json.load(fh)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise SystemExit(f"live gate unreachable at {URL}: {exc}") from exc
    labels = payload.get("labels") or []
    return {
        "decision": "DENY" if "human_only" in labels else "ALLOW",
        "labels": labels,
        "match": payload.get("match") or "",
    }


def main() -> int:
    keywords = live_keywords()
    bad = 0
    print(f"{'row':<28} {'candidate':<10} {'live':<6} {'agree':<6} live_match")
    print("-" * 78)
    for name, text in ROWS:
        cand = "DENY" if human_keyword_hit(text, keywords) else "ALLOW"
        got = live(text)
        agree = "yes" if cand == got["decision"] else "NO"
        if agree == "NO":
            bad += 1
        print(f"{name:<28} {cand:<10} {got['decision']:<6} {agree:<6} {got['match']!r}  {text!r}")
    print(f"\ndisagreements: {bad}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
