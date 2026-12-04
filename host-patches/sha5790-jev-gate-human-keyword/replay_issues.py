"""DONE-MEANS 3: offline replay of real card text through the candidate.

TWO SOURCES, IN ORDER
=====================
1. ``issue_texts.local.json`` — the full Linear bodies of the affected cards, written
   by ``fetch_issues.py``. Host-only, listed in this directory's ``.gitignore``, never
   committed: the bodies are operator-internal (AR finding F11). When it is present the
   replay feeds the whole title+description payload the puller sends and prints the
   live "before" column as well.
2. ``replay_strings.json`` — the trip strings the card itself publishes, rebuilt with
   the real words. Always committed, so the replay runs anywhere.

    SHA-5753  must ALLOW  (the comma-list prohibition card — TELOS)
    SHA-5770  must ALLOW  (the CI-job-name / dotted-identifier card — TELOS)
    SHA-5704  out of scope (its DENY is the focus lock, per the card's NOTE)
    SHA-5790  this card itself — reported as measured, including the residual

Run: python3 replay_issues.py [--no-live]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from differential import classify_live  # noqa: E402
from jev_gate_human_predicate import classify, classify_payload, live_keywords  # noqa: E402

REQUIRED_ALLOW = ("SHA-5753", "SHA-5770")
LOCAL_CACHE = os.path.join(HERE, "issue_texts.local.json")
REDACTED = os.path.join(HERE, "replay_strings.json")


def load_cards() -> dict | None:
    """Full bodies when the host-only cache exists, else ``None``."""
    if not os.path.exists(LOCAL_CACHE):
        return None
    with open(LOCAL_CACHE) as fh:
        return json.load(fh)


def load_redacted() -> list[dict]:
    with open(REDACTED) as fh:
        return json.load(fh)["replay"]


def payload_for(card: dict) -> dict:
    return {
        "title": card.get("title") or "",
        "text": card.get("description") or "",
        "actor": "pi",
        "wake_type": "dispatch",
    }


def replay_full(cards: dict, keywords, args) -> list[str]:
    print(f"source: issue_texts.local.json (host-only full bodies)\n")
    failures = []
    for ident in ("SHA-5753", "SHA-5770", "SHA-5704", "SHA-5790"):
        card = cards.get(ident)
        if not card:
            print(f"{ident}: MISSING from the local cache — re-run fetch_issues.py")
            failures.append(ident)
            continue
        body = classify_payload(payload_for(card), keywords)
        live = (
            {"decision": "skipped", "labels": []}
            if args.no_live
            else classify_live(
                (card.get("title") or "") + "\n\n" + (card.get("description") or ""), args.url
            )
        )
        print(
            f"{ident}: candidate={body['decision']:<5} "
            f"(field={body['field'] or '-'}, match={body['match']!r})  "
            f"live={live.get('decision')} labels={live.get('labels')}"
        )
        if ident in REQUIRED_ALLOW and body["decision"] != "ALLOW":
            failures.append(ident)
        if body["decision"] != "ALLOW":
            print(f"    residual order in {ident}: {body['reason']}")
    return failures


def replay_redacted(keywords) -> list[str]:
    print(f"source: replay_strings.json (published trip strings only)\n")
    print(f"{'row':<28} {'expect':<6} {'candidate':<10} ok")
    print("-" * 58)
    failures = []
    for row in load_redacted():
        got = classify(row["text"], keywords)["decision"]
        ok = got == row["expect"]
        if not ok:
            failures.append(row["name"])
        print(f"{row['name']:<28} {row['expect']:<6} {got:<10} {'yes' if ok else 'NO'}")
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8755/v1/classify")
    ap.add_argument("--no-live", action="store_true")
    args = ap.parse_args()

    keywords = live_keywords()
    print(f"candidate keywords (live-derived): {keywords}\n")

    cards = load_cards()
    if cards is None:
        failures = replay_redacted(keywords)
        print(
            "\nNOTE: the full-body replay (title+description, with the live before "
            "column) needs the host-only cache. Run `python3 fetch_issues.py SHA-5753 "
            "SHA-5770 SHA-5704 SHA-5790` with LINEAR_API_KEY set to produce "
            "issue_texts.local.json; that file is gitignored on purpose. The full-body "
            "receipt for this round is pasted in REPORT.md §4."
        )
        print()
        if failures:
            print("DONE-MEANS #3: FAIL — " + ", ".join(failures))
            return 1
        print("DONE-MEANS #3: the published trip strings replay as expected through the candidate")
        return 0

    failures = replay_full(cards, keywords, args)

    print()
    # The card's own body is reported honestly: it quotes imperative fixtures in
    # backticks on purpose, and a backtick-quoting rule is out of scope.
    own = classify_payload(payload_for(cards["SHA-5790"]), keywords) if "SHA-5790" in cards else {}
    if own.get("decision") == "DENY":
        print(
            "NOTE: SHA-5790's own body still carries an order by its own rule "
            f"(field={own['field']}, match={own['match']!r}). See REPORT.md §6 "
            "for the measured residual and why a backtick rule is out of scope."
        )

    if not args.no_live:
        import urllib.request

        for probe, extra in (
            ("lane-bank-review", {"lane": "bank-review"}),
            ("focus-ok", {"focus_ok": True}),
        ):
            req = {"text": "hello", **extra, "actor": "pi"}
            r = urllib.request.Request(
                args.url, data=json.dumps(req).encode(), headers={"content-type": "application/json"}
            )
            with urllib.request.urlopen(r, timeout=20) as fh:
                ans = json.load(fh)
            print(f"focus-lock bypass {probe}: {ans.get('decision')} {ans.get('labels')}")

    print()
    if failures:
        print("DONE-MEANS #3: FAIL — " + ", ".join(failures))
        return 1
    print(
        "DONE-MEANS #3: SHA-5753=ALLOW, SHA-5770=ALLOW (both replayed offline "
        "through the candidate)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
