"""SHA-5790 candidate v3: HUMAN-keyword predicate = measured live gate + relaxations.

WHAT THIS IS
============
One question, one answer: *does this text use a HUMAN-ONLY keyword as an ORDER?*

The candidate is deliberately built as **two layers**, because the pre-fix behaviour
grows back if a rewrite guesses at it:

* ``live_reference.py`` — a model of the live gate's HUMAN branch, measured against
  the live service (``POST /v1/classify``) rather than copied from a source file
  this host cannot reach. NOUN_AFTER, FENCED, the prohibition vocabulary, the
  keyword list and the no-inflection rule all live there, and ``differential.py``
  fails if the model and the live service disagree on any fixture.
* ``jev_gate_sha5790_relax.py`` — the three SHA-5790 relaxations, applied **on top
  of** that base predicate. On the gate host the same module wraps the gate's own
  ``_human_hit``, so live allow-rules are never deleted (AR finding 5).

DEFECTS FIXED
=============
1. **Comma-separated prohibition lists.** The prohibition scope was the whole line,
   so ``…, no publish, no deploy, no emails sent.`` never reached an opener. The
   scope is now the comma item (T1). The same change tightens the other direction:
   ``no publish, pay the invoice.`` is now an ORDER (live lets it through) because
   the prohibition no longer leaks past the comma.
2. **Title-Case slash-joined CI names.** ``Build/Test/Publish`` and
   ``Docker Build/Test/Publish`` are names (T2). The chain must be two or more
   Title-Case parts, at least one of which is not itself a HUMAN keyword, and it
   must not be used transitively: ``Publish/Deploy the release``,
   ``Publish/Deploy now.`` and ``Build/Test/Publish immediately.`` stay orders
   (AR finding 3).
3. **Reduced relative clause.** ``capacity we pay for`` is descriptive (T3), not an
   order: non-clause-initial third-person pronoun, no instruction frame in front of
   it, and a prepositional tail showing the object is relativised. ``Now we
   publish.``, ``Then we pay.``, ``Please we publish.``, ``Also we spend.``,
   ``Make sure we publish.``, ``Tell ops we pay.``, ``Confirm that we pay.`` all
   stay DENY (AR finding 2).

EXPLICITLY OUT OF SCOPE
=======================
* **The gate's own annotation shape** (``(matched: 'publish')``, ``DENY match
  'publish'``). Measured: the live gate treats every quoted form as a HIT, and an
  exemption for quoted spans is an unbounded fail-open — it only takes
  ``(matched: 'publish the release now')`` to slip a real order through, which is
  exactly what AR findings 4 and the previous round found twice. The gate's
  annotation is *output*, never card input. Fixtures pin both directions; the
  reasoning is in ``REPORT.md`` §Annotation.
* **Backticks / code spans.** Single backticks are not fences on live and are not
  treated as fences here either (``run `publish the release`` DENYs).
* **Subject-based ALLOW.** A clause-initial pronoun is still an order:
  ``You publish the release.``, ``We publish the release.`` both DENY.
* **``cannot`` / ``won't`` / ``doesn't`` / ``zero`` / ``none`` / ``nor``** are not
  prohibition openers on the live gate and are not added here.

The keyword list is never hand-written: ``derive_keywords.py`` derives single-token
*and* multi-word keywords (``pause fleet``, ``reboot hermes``, ``customer email``,
``merge doctrine``) from the live service into ``live_keywords.json``, and
``live_keywords()`` raises when that file is absent.
"""

from __future__ import annotations

import os

from jev_gate_sha5790_relax import explain as _explain
from jev_gate_sha5790_relax import refine
from live_reference import (
    LIVE_KEYWORDS_FILE,
    is_prohibitive,
    keyword_pattern,
    live_human_hit,
    live_human_hit_detail,
    live_keywords,
    line_of,
)

__all__ = [
    "LIVE_KEYWORDS_FILE",
    "classify",
    "classify_payload",
    "explain",
    "human_keyword_hit",
    "live_keywords",
    "live_reference_hit",
]


def live_reference_hit(text: str, keywords) -> dict | None:
    """The measured pre-SHA-5790 decision as a reporting dict, for the LEGACY column."""
    return live_human_hit_detail(text, keywords)


def human_keyword_hit(text: str, keywords) -> str | None:
    """The matched term when ``text`` uses a HUMAN-ONLY keyword as an order (T1-T3).

    Returns the same contract the live gate's ``_human_hit`` returns — ``str | None``
    — because the install artifact wraps that function directly (AR round-5 finding 1).
    """
    if not text:
        return None
    oracle = lambda value: live_human_hit(value, keywords)  # noqa: E731
    return refine(text, oracle, keywords, prohibitive=is_prohibitive)


def explain(text: str, keywords) -> list[dict]:
    """Diagnostic view: every keyword occurrence and why it did/did not count."""
    pattern = keyword_pattern(keywords)
    out = []
    for match in pattern.finditer(text):
        hits = _explain(text, match.group(0), keywords, prohibitive=is_prohibitive)
        for row in hits:
            if row["offset"] == match.start():
                row["segment"] = line_of(text, match.start()).strip()
                row["keyword"] = match.group(0)
                out.append(row)
                break
    return out


def classify(text: str, keywords) -> dict:
    """Response-shaped wrapper: the same fields the :8755 service returns."""
    match = human_keyword_hit(text, keywords)
    hit_bool = bool(match)
    return {
        "decision": "DENY" if hit_bool else "ALLOW",
        "class": "POLICY" if hit_bool else "NONE",
        "reason": (
            f"human-only action \u2014 six-part ask to Shag via COS (matched: {match!r})"
            if hit_bool
            else "no HUMAN-only keyword used as an order"
        ),
        "labels": ["human_only"] if hit_bool else [],
        "match": match or "",
        "ok": True,
        "candidate": True,
    }


def classify_payload(payload: dict, keywords) -> dict:
    """Classify a whole gate request body the way the service does.

    Every text field is scanned identically by the live gate; the first field that
    carries an order decides the verdict. ``field`` says which part of a card
    tripped it, so a replay can attribute the DENY.
    """
    for field in ("title", "text", "task", "summary"):
        value = payload.get(field)
        if not isinstance(value, str) or not value.strip():
            continue
        body = classify(value, keywords)
        if body["decision"] != "ALLOW":
            return {**body, "field": field}
    return {
        "decision": "ALLOW",
        "class": "NONE",
        "reason": "no HUMAN-only keyword used as an order in any scanned field",
        "labels": [],
        "match": "",
        "ok": True,
        "candidate": True,
        "field": "",
    }


if __name__ == "__main__":  # tiny manual probe, not the test suite
    import sys

    print(classify(" ".join(sys.argv[1:]), live_keywords()))
