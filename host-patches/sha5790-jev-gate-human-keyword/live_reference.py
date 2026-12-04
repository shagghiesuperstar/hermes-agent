"""Measured model of the LIVE jev-gate HUMAN branch (`_human_hit`), pre-SHA-5790.

WHY THIS FILE EXISTS
====================
The live gate module (``jev_gate.py``) is not on this host and is not in any
reachable repository; the only reachable surface is the reverse-forwarded loopback
``POST /v1/classify`` (``{"ok": true, "service": "jev-gate", "host": "scooby"}``).
So the live predicate is *measured*, not copied: every rule below was discovered by
probing the live service and is pinned by a fixture in ``fixtures.py`` plus a
candidate-vs-live column check in ``differential.py``. ``differential.py`` fails if
this model disagrees with the live service on any fixture.

MEASURED RULES (probe transcripts in ``REPORT.md``, rows in ``probe_ar.json``)
==============================================================================
1. A HUMAN keyword is matched **case-insensitively as an exact token or phrase**::
   boundaries are ``(?<![\\w-])`` / ``(?![\\w-])``, so ``publish-action``,
   ``publish_action`` and ``publisher`` never hit while ``PAY:`` does.
2. There is **no inflection allowance**: ``publishes``, ``publishing``,
   ``published``, ``payment`` and ``payer`` do not hit. (The first candidate
   allowed suffixes; that was a fail-*closed* divergence the AR flagged, and it is
   gone.)
3. **Fenced code** (a ```` ``` ```` span, DOTALL) is ignored: the keyword inside it
   is not an order. Single backticks are NOT fences (``run `publish the release```
   DENYs).
4. **Prohibition scope is the line that contains the match.** If the line, after
   leading whitespace, starts with ``do not``/``no``/``not``/``never``/``without``/
   ``dont``/``don't`` at a word boundary, every keyword in that line is suppressed.
   The scope does **not** stop at ``.``/``;``/``:``/``,``: ``no publish. pay the
   invoice`` is ALLOW on live. It does stop at a newline.
5. **NOUN_AFTER (attribution).** A keyword immediately followed by whitespace and
   one of ``action check flow gate guard list lock path pipeline plan policy rate
   step window`` is a noun ("publish lock"), not a verb, and is suppressed. This
   check reads the raw text, so ``publish\\naction`` is suppressed as well.
6. Everything else is a HIT: ``You publish the release.``, ``Now we publish.``,
   ``capacity we pay for``, ``Build/Test/Publish`` and ``(matched: 'publish')`` all
   DENY on live. Those three false positives are what SHA-5790 fixes.

This module models the HUMAN branch only. HEAVY, the focus lock, the six-part ask
and the HTTP service are out of scope by design.
"""

from __future__ import annotations

import json
import os
import re

_HERE = os.path.dirname(os.path.abspath(__file__))
LIVE_KEYWORDS_FILE = os.path.join(_HERE, "live_keywords.json")

#: Measured NOUN_AFTER set (live, 2026-12-04). A keyword followed by one of these
#: nouns is attributive, not an order.
NOUN_AFTER = frozenset(
    {
        "action",
        "check",
        "flow",
        "gate",
        "guard",
        "list",
        "lock",
        "path",
        "pipeline",
        "plan",
        "policy",
        "rate",
        "step",
        "window",
    }
)

#: Measured prohibition opener. Anchored at the start of the line (after leading
#: whitespace); ``cannot``, ``can not``, ``won't``, ``doesn't``, ``zero``, ``none``,
#: ``nor`` and ``nothing`` are NOT honoured by the live gate and stay hits.
PROHIBITIVE = re.compile(r"(?:do not|no|not|never|without|don'?t|dont)\b", re.IGNORECASE)

#: Live FENCED rule: triple backticks only, DOTALL.
FENCED = re.compile(r"```.*?```", re.DOTALL)

#: Attribution never spans punctuation: only whitespace may sit between the
#: keyword and the noun.
_NOUN_AFTER_RE = re.compile(r"\s+([A-Za-z][A-Za-z0-9_-]*)")

_WORD = re.compile(r"[\w'-]+", re.UNICODE)


def keyword_pattern(keywords) -> re.Pattern[str]:
    """Build the measured live matcher: exact token/phrase, no inflections."""
    terms = sorted({k.strip().lower() for k in keywords if k and k.strip()}, key=len, reverse=True)
    if not terms:
        raise ValueError("empty keyword list: derive it from the live gate (derive_keywords.py)")
    alternation = "|".join(re.escape(t) for t in terms)
    return re.compile(rf"(?<![\w-])(?:{alternation})(?![\w-])", re.IGNORECASE)


def mask_fenced(text: str) -> str:
    """Blank out fenced code spans, preserving length so offsets stay valid."""
    return FENCED.sub(lambda m: " " * len(m.group(0)), text)


def line_start(text: str, pos: int) -> int:
    """Offset of the first character of the line containing ``pos``."""
    start = text.rfind("\n", 0, pos) + 1
    return start


def line_end(text: str, pos: int) -> int:
    """Offset just past the end of the line containing ``pos``."""
    end = text.find("\n", pos)
    return len(text) if end < 0 else end


def line_of(text: str, pos: int) -> str:
    return text[line_start(text, pos) : line_end(text, pos)]


def is_prohibitive(line: str) -> bool:
    """True when the string opens with a measured prohibition opener."""
    return bool(PROHIBITIVE.match(line.lstrip()))


#: The card's own description of the pre-fix split: "splits the prefix segment on
#: [.;:•*] only". Measured: a prohibition that opens such a prefix segment also
#: scopes over the keyword, even when the line itself does not open with one
#: (``… burn guard. No publish, no merge …`` is ALLOW on live).
_PREFIX_SPLIT = re.compile(r"[.;:\u2022*]")


def prohibition_covers(text: str, pos: int) -> bool:
    """True when a measured prohibition opener scopes over the keyword at ``pos``.

    Two windows, both measured on the live gate:

    * the line that contains the match opens with a prohibition;
    * the prefix of that line, split on ``[.;:•*]``, has a last segment that opens
      with one.
    """
    start = line_start(text, pos)
    if is_prohibitive(text[start : line_end(text, pos)]):
        return True
    prefix = text[start:pos]
    last = _PREFIX_SPLIT.split(prefix)[-1]
    return is_prohibitive(last)


def has_noun_after(text: str, pos: int) -> bool:
    """True when the keyword at ``pos`` is attributive (followed by a noun)."""
    m = _NOUN_AFTER_RE.match(text, pos)
    if not m:
        return False
    return m.group(1).lower() in NOUN_AFTER


def _first_live_match(text: str, keywords) -> str | None:
    """The matched term of the first unsuppressed keyword, or None."""
    if not text:
        return None
    pattern = keyword_pattern(keywords)
    masked = mask_fenced(text)
    for match in pattern.finditer(masked):
        if prohibition_covers(masked, match.start()):
            continue
        if has_noun_after(masked, match.end()):
            continue
        return match.group(0)
    return None


def live_human_hit(text: str, keywords) -> str | None:
    """The measured live CONTRACT: the matched term (``str``), or None.

    The live module declares ``def _human_hit(t: str) -> str | None`` and returns
    ``m.group(0)`` (jev_gate.py lines 63/78 on the gate host, sha256 prefix
    ``e5eb32c2bc6c28e5``). This function is that contract, not a dict: an adapter
    that reads a dict is a no-op on the real gate (AR round-5 finding 1). Use
    :func:`live_human_hit_detail` only for reporting.
    """
    return _first_live_match(text, keywords)


def live_human_hit_detail(text: str, keywords) -> dict | None:
    """The measured live decision as a reporting dict, or None.

    Diagnostics only — never the oracle for the install artifact, so a dict-shaped
    stand-in cannot hide a contract mismatch.
    """
    term = _first_live_match(text, keywords)
    if term is None:
        return None
    return {
        "hit": True,
        "match": term,
        "suppressed_by": "",
        "reason": "human-only action \u2014 six-part ask to Shag via COS "
        f"(matched: {term!r})",
    }


def live_keywords(path: str = LIVE_KEYWORDS_FILE) -> list[str]:
    """Load the keyword list derived from the live gate (no hand-written default)."""
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"{path} is missing \u2014 run `python3 derive_keywords.py` against the live gate "
            "first; this module intentionally carries no built-in keyword list."
        )
    with open(path) as fh:
        data = json.load(fh)
    terms = data.get("keywords") if isinstance(data, dict) else data
    if not terms:
        raise ValueError(f"{path} carries no keywords")
    return [str(t) for t in terms]
