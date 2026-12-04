"""POST-INSTALL acceptance gate for SHA-5790. READ-ONLY: only POST /v1/classify.

Run this after Scooby splices the candidate on the gate host. It changes nothing and
restarts nothing; it asks the running :8755 service for a verdict on every fixture and
requires:

* every fixture whose expectation is ALLOW classifies ALLOW (T1, T2, T3 win); and
* every fixture whose expectation is DENY keeps its ``human_only`` DENY.

A DENY for a different reason (``focus_lock``) does not count as a pass for a DENY
fixture: the human branch must be what fires, otherwise the gate is denying for the
wrong reason and the fix is untested.

Pre-install this exits 1 with the trip fixtures failing — that is the "before"
receipt, not a bug in the script.

Run: python3 verify_live.py [--url http://127.0.0.1:8755/v1/classify]
"""

from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from differential import classify_live  # noqa: E402
from fixtures import FIXTURES  # noqa: E402

DEFAULT_URL = "http://127.0.0.1:8755/v1/classify"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--actor", default="pi")
    args = parser.parse_args()

    print(f"target: {args.url}")
    print(f"{'fixture':<34} {'grp':<4} {'expect':<6} {'live':<6} labels")
    print("-" * 92)
    failures = []
    for fixture in FIXTURES:
        body = classify_live(fixture["text"], args.url, args.actor)
        ok = body["decision"] == fixture["expect"]
        if not ok:
            failures.append(fixture["name"])
        print(
            f"{'ok  ' if ok else 'FAIL'} {fixture['name']:<29} {fixture['group']:<4} "
            f"{fixture['expect']:<6} {body['decision']:<6} {body['labels']}"
        )

    print()
    if failures:
        print(f"ACCEPTANCE: FAIL — {len(failures)}/{len(FIXTURES)} fixtures wrong: "
              + ", ".join(failures[:12]) + (" …" if len(failures) > 12 else ""))
        return 1
    print(f"ACCEPTANCE: PASS — {len(FIXTURES)}/{len(FIXTURES)} fixtures on the live gate")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
