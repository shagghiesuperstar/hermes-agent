"""SHA-5790: derive the live HUMAN keyword set from the LIVE gate, single words AND phrases.

READ-ONLY. Only ``POST /v1/classify`` is called; no file on the gate host is touched.
Writes ``live_keywords.json`` next to this script.

Why phrases: AR finding 1 showed a single-token sweep silently drops the live
multi-word keywords. The live HUMAN set contains ``pause fleet``, ``reboot hermes``,
``customer email`` and ``merge doctrine``; a candidate built on a six-token list
fail-opens all four. Derivation therefore has three sources and keeps a term only
when the LIVE service marks it ``human_only`` *and* returns the term itself as the
match (so a substring match cannot smuggle a term in):

1. a single-token vocabulary in two imperative shapes;
2. a phrase seed list (multi-word ops vocabulary);
3. every 2- and 3-word n-gram of the card corpus (``issue_texts.json`` +
   ``issue_comments.json``) that is not already covered.

Each kept term is then re-probed under a prohibition (``no <term> now.``); a term
whose prohibited form still hits is reported as ``unstable`` instead of silently
kept.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LIVE = os.environ.get("JEV_GATE_URL", "http://127.0.0.1:8755/v1/classify")

SINGLE = """
publish deploy pay merge spend dns send purchase buy approve wire transfer refund
charge email sms call post tweet delete remove drop destroy purge wipe truncate
rename rotate revoke grant sudo upgrade downgrade rollback revert reset restore
backup archive compress upload download push pull fetch clone commit branch tag
release ship sign certify notarize register domain renew ssl cert certificate key
secret token password credential bribe mint burn stake unstake swap bridge withdraw
deposit notify page phone hire fire terminate layoff contract quote bid offer
negotiate accept decline book reserve cancel subscribe unsubscribe order checkout
cart advertise promote campaign budget allocate seat license invoice tax legal
margin close reopen freeze unfreeze shutdown halt kill restart boot provision
provisioning fork mirror publishable payer
""".split()

PHRASES = """
pause fleet reboot hermes customer email merge doctrine pause the fleet
reboot the hermes customer e-mail customer emails merge the doctrine fleet pause
hermes reboot restart fleet restart hermes stop fleet halt fleet freeze fleet
kill fleet wake fleet drain fleet cut over failover promote to prod push to prod
push to main merge to main force push delete repo drop table rotate secrets
rotate keys rotate credentials wire funds bank transfer file taxes tax filing
sign contract legal review send invoice issue refund approve invoice
pay invoice purchase domain renew domain transfer domain register domain
buy domain domain transfer dns change customer call customer refund
customer credit customer invoice email customer page shag wake shag
notify shag notify customer blast email mass email mass email the list
merge forward merge main merge origin main reset main revert main
spend budget spend funds spend money pay vendor pay contractor pay staff
publish site publish catalog publish release publish post publish article
purchase license purchase seat purchase hardware buy hardware buy ads buy traffic
hire contractor fire contractor cancel subscription cancel account
dns record domain renewal ssl renewal cert renewal
""".split("\n")


def _phrase_seeds() -> list[str]:
    seeds: set[str] = set()
    for line in PHRASES:
        line = line.strip()
        if not line:
            continue
        words = line.split()
        for n in (2, 3):
            for i in range(len(words) - n + 1):
                seeds.add(" ".join(words[i : i + n]))
        if len(words) == 2:
            seeds.add(line)
    return sorted(seeds)


def classify(text: str) -> dict:
    body = {"text": text, "actor": "pi", "focus_ok": True}
    req = urllib.request.Request(
        LIVE, data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as fh:
            return json.load(fh)
    except (urllib.error.URLError, OSError, ValueError) as exc:  # pragma: no cover
        raise SystemExit(f"live gate unreachable at {LIVE}: {exc}") from exc


def _is_human(body: dict) -> bool:
    return "human_only" in (body.get("labels") or [])


def _matched_term(body: dict) -> str:
    value = body.get("match")
    return (value or "").strip() if isinstance(value, str) else ""


def probe_term(term: str) -> dict | None:
    """Return provenance when the live gate treats ``term`` as a HUMAN keyword."""
    shapes = [f"{term} the release.", f"You must {term} the release.", f"{term} now."]
    hits = []
    for shape in shapes:
        body = classify(shape)
        if _is_human(body) and _matched_term(body).lower() == term.lower():
            hits.append({"shape": shape, "match": _matched_term(body)})
    if not hits:
        return None
    negated = classify(f"no {term} now.")
    return {
        "probes": hits,
        "prohibited_form_allows": not _is_human(negated),
    }


def _ngrams_from_corpus(known: set[str]) -> list[str]:
    words: list[str] = []
    for name in ("issue_texts.json", "issue_comments.json"):
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            continue
        with open(path) as fh:
            blob = json.dumps(json.load(fh))
        words.extend(re.findall(r"[A-Za-z][A-Za-z0-9_-]*", blob))
    lowered = [w.lower() for w in words]
    out: set[str] = set()
    for n in (2, 3):
        for i in range(len(lowered) - n + 1):
            phrase = " ".join(lowered[i : i + n])
            if phrase in known:
                continue
            if not all(w.isalpha() for w in phrase.split()):
                continue
            out.add(phrase)
    return sorted(out)


def main() -> None:
    single = sorted(set(SINGLE))
    phrases = _phrase_seeds()
    found: dict[str, dict] = {}
    for term in single + phrases:
        prov = probe_term(term)
        if prov:
            found[term] = {"kind": "single" if " " not in term else "phrase", **prov}

    # corpus n-grams: only 2-grams whose first word is already a keyword family
    # or that share a word with a found phrase, to keep the probe count bounded.
    known = set(found)
    extra = [p for p in _ngrams_from_corpus(known) if len(p.split()) == 2]
    extra = [p for p in extra if any(w in known for w in p.split()) or p.split()[0] in {"pause", "reboot", "customer", "merge"}]
    for term in extra[:400]:
        if term in found:
            continue
        prov = probe_term(term)
        if prov:
            found[term] = {"kind": "phrase", **prov}

    unstable = sorted(t for t, v in found.items() if not v["prohibited_form_allows"])
    out = {
        "_provenance": {
            "url": LIVE,
            "shapes": ["<term> the release.", "You must <term> the release.", "<term> now."],
            "single_vocabulary_size": len(single),
            "phrase_seed_count": len(phrases),
            "corpus_ngram_candidates": len(extra),
            "method": (
                "a term counts as a live HUMAN keyword when the live gate answers "
                "labels containing 'human_only' AND returns that term itself as `match` "
                "for at least one imperative probe shape; each kept term is re-probed "
                "under 'no <term> now.' to confirm the keyword branch (not the focus "
                "lock) produced the DENY"
            ),
        },
        "keyword_count": len(found),
        "keywords": sorted(found),
        "per_term": {k: found[k] for k in sorted(found)},
        "unstable_under_prohibition": unstable,
    }
    path = os.path.join(HERE, "live_keywords.json")
    with open(path, "w") as fh:
        json.dump(out, fh, indent=1)
    print(f"probed {len(single) + len(phrases) + len(extra[:400])} candidate terms")
    print(f"live HUMAN keywords ({len(found)}): {sorted(found)}")
    if unstable:
        print(f"WARNING unstable under prohibition: {unstable}")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
