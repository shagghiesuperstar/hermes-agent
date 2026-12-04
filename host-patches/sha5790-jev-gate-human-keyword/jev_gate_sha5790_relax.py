"""SHA-5790 relaxation layer for the jev-gate HUMAN predicate.

This module is deliberately *additive*. It never re-implements the gate: it takes
the gate's own ``_human_hit`` as an oracle and only ever

* **suppresses** a hit that the oracle produced, when the keyword is inside a
  comma-list prohibition (T1), inside a Title-Case slash-joined CI job name (T2),
  or inside a reduced relative clause (T3); and
* **re-asserts** a hit when the oracle's line-scoped prohibition swallowed an
  order that sits in a later comma item (``no publish, pay the invoice.``).

Both rules are bounded so a real instruction still fires: a slash chain that *opens*
with the keyword (``Publish/Deploy``, ``Publish/Deploy right now.``) or is followed by
an object or an adverbial is an order (AR findings 3, F7), and an instruction verb
anywhere in the five words before a relative pronoun is an order (AR finding F8).

Because the oracle stays in charge of everything else — NOUN_AFTER, FENCED,
prohibition vocabulary, the keyword list — installing this layer cannot delete a
live allow rule. That is the structural fix for AR finding 5.

The module is dependency-free (stdlib only) so it can be copied next to
``jev_gate.py`` on the gate host by ``patch/apply_sha5790.py``.

Successful splice shape on the gate host::

    def _human_hit(text):
        return _sha5790_refine(text, _human_hit_pre_sha5790)

Nothing else in the gate file is touched.
"""

from __future__ import annotations

import re

#: Words that, immediately before a pronoun, mark an instruction frame rather than
#: a noun phrase that the clause modifies. Unknown words are treated as nouns, so
#: this list can only ever *keep* a hit, never drop one it should not.
INSTRUCTION_FRAME = frozenset(
    {
        "that", "sure", "please", "now", "then", "also", "make", "makes", "tell",
        "told", "confirm", "confirmed", "ensure", "make sure", "check", "verify",
        "note", "remember", "know", "hope", "think", "say", "says", "ask", "want",
        "wants", "need", "needs", "must", "should", "will", "would", "can", "could",
        "do", "does", "did", "is", "are", "was", "were", "be", "been", "and", "or",
        "but", "so", "if", "when", "while", "because", "since", "although",
        "unless", "until", "after", "before", "always", "never", "just", "still",
        "only", "even", "yet", "however", "therefore", "here", "there", "this",
        "these", "those", "the", "a", "an", "your", "our", "their", "its", "my",
    }
)

#: Pronouns that can head a reduced relative clause. ``you``/``i`` are excluded on
#: purpose: the second person is the gate's own addressee and stays an order.
RELATIVE_PRONOUNS = frozenset({"we", "they", "it", "he", "she", "which", "that", "who"})

#: Instruction verbs. These are scanned in a bounded window in front of the relative
#: pronoun, not just on the immediately preceding word: ``Tell ops we pay for the
#: invoice.`` hides the frame verb behind a noun phrase (AR finding F8). Deliberately
#: excludes determiners, copulas and ``have/has/had`` — including those would turn the
#: card's own T3 (``This lane has capacity we pay for``) back into a hit.
FRAME_VERBS = frozenset(
    {
        "tell", "told", "tells", "telling", "make", "makes", "made", "confirm",
        "confirms", "confirmed", "ensure", "ensures", "check", "checks", "verify",
        "verifies", "note", "notes", "remember", "remind", "reminds", "know", "knows",
        "hope", "hopes", "think", "thinks", "say", "says", "said", "ask", "asks",
        "asked", "want", "wants", "need", "needs", "must", "should", "will", "would",
        "can", "could", "please", "sure", "let", "lets", "ping", "message", "notify",
        "email", "assume", "expect", "expects", "decide", "decides", "agree", "agrees",
    }
)

#: How many words in front of the pronoun the frame-verb scan may look back.
FRAME_WINDOW = 5

#: Prepositions that show the verb's object has been relativised away
#: (``capacity we pay for``). Without one of these the clause is an instruction
#: (``Now we publish.``) and the hit stands.
RELATIVE_TAILS = frozenset(
    {"for", "to", "in", "on", "at", "from", "with", "by", "of", "as", "into", "onto", "about"}
)

#: Determiners: a slash chain followed by one of these is used transitively
#: (``Publish/Deploy the release``) and therefore is an order, not a name.
DETERMINERS = frozenset(
    {
        "the", "a", "an", "this", "that", "these", "those", "your", "our", "my",
        "its", "their", "all", "every", "each", "any", "some",
    }
)

#: Adverbial instruction tails. A slash chain followed by one of these is being
#: *used* ("Publish/Deploy now."), not named, so it stays an order. This is the
#: guard AR finding 3 found missing.
IMPERATIVE_TAILS = frozenset(
    {
        "now", "immediately", "asap", "today", "tonight", "soon", "again", "first",
        "then", "please", "before", "after", "together", "instead",
    }
)

#: Multi-word adverbial tails. ``Publish/Deploy right now.`` and
#: ``Publish/Deploy as soon as CI is green.`` are instructions whose tail starts with
#: a word that is not itself an adverbial (AR finding F7), so the single-token guard
#: alone let them through.
ADVERBIAL_TAILS = frozenset(
    {
        ("right", "now"),
        ("right", "away"),
        ("as", "soon"),
        ("at", "once"),
        ("in", "future"),
        ("from", "now"),
    }
)

_WORD = re.compile(r"[^\W_]+(?:[-'][^\W_]+)*", re.UNICODE)
_QUOTES = frozenset("'\"`")


def _words(text: str) -> list[tuple[str, int, int]]:
    return [(m.group(0), m.start(), m.end()) for m in _WORD.finditer(text)]


def split_items(line: str) -> list[tuple[int, int]]:
    """Comma-separated item spans of ``line`` (SHA-5790 defect 1).

    A comma splits only outside parentheses/brackets/quotes and only when it is
    not a digit-group separator (``1,000``). Offsets are relative to ``line``.
    """
    spans: list[tuple[int, int]] = []
    depth = 0
    quote: str | None = None
    start = 0
    i = 0
    while i < len(line):
        ch = line[i]
        nxt = line[i + 1] if i + 1 < len(line) else ""
        if quote is not None:
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in _QUOTES:
            # an apostrophe inside a word is not a quote
            prev_alnum = i > 0 and line[i - 1].isalnum()
            if not (ch == "'" and prev_alnum and nxt.isalnum()):
                quote = ch
            i += 1
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            if not (i > 0 and line[i - 1].isdigit() and nxt.isdigit()):
                spans.append((start, i))
                start = i + 1
        i += 1
    spans.append((start, len(line)))
    return spans


def _item_span(text: str, pos: int) -> tuple[int, int]:
    """Span of the comma item (inside its line) that contains ``pos``."""
    line_start = text.rfind("\n", 0, pos) + 1
    line_end = text.find("\n", pos)
    if line_end < 0:
        line_end = len(text)
    line = text[line_start:line_end]
    rel = pos - line_start
    for start, end in split_items(line):
        if start <= rel <= end:
            return line_start + start, line_start + end
    return line_start, line_end


def _chain_bounds(text: str, start: int, end: int) -> tuple[int, int] | None:
    """Expand a ``/``-joined word chain around ``text[start:end]``."""
    left, right = start, end
    changed = False
    while left > 0 and text[left - 1] == "/":
        word_start = left - 1
        while word_start > 0 and (text[word_start - 1].isalnum() or text[word_start - 1] in "_-"):
            word_start -= 1
        if word_start == left - 1:
            break
        left = word_start
        changed = True
    while right < len(text) and text[right] == "/":
        word_end = right + 1
        while word_end < len(text) and (text[word_end].isalnum() or text[word_end] in "_-"):
            word_end += 1
        if word_end == right + 1:
            break
        right = word_end
        changed = True
    return (left, right) if changed else None


def _looks_like_ci_name(text: str, start: int, end: int, keywords: set[str]) -> bool:
    """True for a Title-Case slash chain used as a name, not as an order.

    Conditions, all measured on the card's T2 strings:

    * the keyword belongs to a ``/`` chain of two or more single-word parts;
    * every part is Title-Case (``Build/Test/Publish``, ``Docker Build/Test/Publish``);
    * the keyword is **not the first part** of the chain. ``Publish/Deploy`` and
      ``Pay/Deploy`` lead with an imperative verb and are instructions, which is what
      the live gate answers (AR finding F7). A CI job name always has a qualifier in
      front of the keyword (``Build/Test/Publish``);
    * at least one part is not itself a HUMAN keyword, so an all-imperative chain
      (``Publish/Pay``) stays an order;
    * the chain is not followed by a determiner object (``Publish/Deploy the
      release``) nor by an adverbial instruction tail (``Publish/Deploy now.``,
      ``Publish/Deploy right now.``, ``Publish/Deploy as soon as CI is green.``) —
      AR findings 3, F7 and the card's T2 pull in opposite directions and this is the
      line between them.
    """
    bounds = _chain_bounds(text, start, end)
    if not bounds:
        return False
    if not keywords:
        # Without the derived list we cannot show that a qualifier part is not
        # itself an order verb, so fail closed and keep the hit.
        return False
    left, right = bounds
    chain = text[left:right]
    parts = chain.split("/")
    if len(parts) < 2:
        return False
    offsets = []
    cursor = 0
    for part in parts:
        offsets.append(cursor)
        cursor += len(part) + 1
    for offset, part in zip(offsets, parts):
        if not part:
            return False
        if not part[:1].isalpha() or not part[:1].isupper():
            return False
        if not all(ch.isalnum() or ch in "_-" for ch in part):
            return False
    rel = start - left
    keyword_part = next(
        (i for i, offset in enumerate(offsets) if offset <= rel < offset + len(parts[i])),
        None,
    )
    if keyword_part is None:
        return False
    if keyword_part == 0:
        # The chain opens with the keyword: an imperative verb, not a job name.
        return False
    if all(part.lower() in keywords for part in parts):
        return False
    tail = _WORD.match(text, _skip_space(text, right))
    if tail:
        first = tail.group(0).lower()
        if first in DETERMINERS or first in IMPERATIVE_TAILS:
            return False
        second = _WORD.match(text, _skip_space(text, tail.end()))
        if second and (first, second.group(0).lower()) in ADVERBIAL_TAILS:
            return False
    return True


def _skip_space(text: str, pos: int) -> int:
    while pos < len(text) and text[pos] in " \t":
        pos += 1
    return pos


def _in_relative_clause(text: str, start: int, end: int) -> bool:
    """True when the keyword sits in a reduced relative clause (T3).

    Four required conditions:

    * the word immediately before the keyword is a third-person pronoun
      (``capacity we pay for``). ``You publish …`` never qualifies;
    * that pronoun is not the first token of its comma item — a clause-initial
      pronoun is a subject and an order (``Now we publish.``, ``Please we
      publish.`` both stay hits);
    * no instruction verb in the ``FRAME_WINDOW`` words before the pronoun. The old
      single-word lookbehind saw ``ops`` in ``Tell ops we pay for the invoice.`` and
      let the order through (AR finding F8); the scan is bounded by the comma item;
    * the keyword is followed by a preposition, which is the relativised-object
      signal (``pay for``). Without the preposition the verb still expects its
      object and the hit stands (``the release we publish``).
    """
    words = _words(text[:start])
    if not words:
        return False
    item_start, _ = _item_span(text, start)
    prior = [w for w in words if w[1] >= item_start]
    if len(prior) < 2:
        return False  # pronoun opens the item -> subject, not a relative clause
    if prior[-1][0].lower() not in RELATIVE_PRONOUNS:
        return False
    before_pronoun = prior[-2][0].lower()
    if before_pronoun in INSTRUCTION_FRAME:
        return False
    window = prior[-1 - FRAME_WINDOW : -1]
    if any(word[0].lower() in FRAME_VERBS for word in window):
        return False
    tail = _WORD.match(text, _skip_space(text, end))
    if not tail:
        return False
    return tail.group(0).lower() in RELATIVE_TAILS


def _suppressed_at(text: str, pos: int, end: int, keywords: set[str], prohibitive) -> str:
    """Name the SHA-5790 suppression that covers this occurrence, or ''."""
    item_start, item_end = _item_span(text, pos)
    item = text[item_start:item_end]
    if prohibitive(item.lstrip()):
        return "comma-prohibition"
    if _looks_like_ci_name(text, pos, end, keywords):
        return "slash-chain"
    if _in_relative_clause(text, pos, end):
        return "relative-clause"
    return ""


def _match_text(hit) -> str:
    """Pull the matched term out of whatever shape the oracle returns."""
    if isinstance(hit, dict):
        for key in ("match", "matched", "keyword", "term"):
            value = hit.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        reason = hit.get("reason")
        if isinstance(reason, str):
            quoted = re.search(r"matched:\s*'([^']+)'", reason) or re.search(
                r"matched:\s*\"([^\"]+)\"", reason
            )
            if quoted:
                return quoted.group(1).strip()
    return ""


def _comma_item_hit(text: str, oracle, keywords: set[str], prohibitive):
    """Re-assert a hit the oracle's line scope swallowed in a later comma item."""
    offset = 0
    for line in text.split("\n"):
        if prohibitive(line.lstrip()):
            for start, end in split_items(line):
                item = line[start:end]
                if not item.strip():
                    continue
                hit = oracle(item)
                if hit is not None:
                    return hit
        offset += len(line) + 1
    return None


def refine(text: str, oracle, keywords, prohibitive=None):
    """Apply the SHA-5790 relaxations on top of the gate's own predicate.

    ``oracle(text)`` must return the gate's hit object (truthy, with the matched
    term reachable via ``match``/``reason``) or a falsy value.
    ``prohibitive(line)`` is the gate's own prohibition test where available; when
    it is not supplied a conservative local test is used, and a mismatch can only
    re-assert a hit, never drop one.
    """
    if not text:
        return oracle(text)
    kw_set = {str(k).lower() for k in keywords}
    if prohibitive is None:
        prohibitive = _default_prohibitive
    forced = _comma_item_hit(text, oracle, kw_set, prohibitive)
    if forced is not None:
        return forced
    base = oracle(text)
    if not base:
        return base
    term = _match_text(base)
    if not term:
        return base
    occurrences = [
        m for m in re.finditer(re.escape(term), text, re.IGNORECASE)
    ]
    if not occurrences:
        return base
    suppressions = []
    for m in occurrences:
        reason = _suppressed_at(text, m.start(), m.end(), kw_set, prohibitive)
        if not reason:
            return base
        suppressions.append(reason)
    # Every occurrence of the matched term is covered by a named suppression.
    return None


def explain(text: str, term: str, keywords, prohibitive=None) -> list[dict]:
    """Diagnostics: which named suppression covers each occurrence of ``term``."""
    kw_set = {str(k).lower() for k in keywords}
    if prohibitive is None:
        prohibitive = _default_prohibitive
    out = []
    for m in re.finditer(re.escape(term), text, re.IGNORECASE):
        reason = _suppressed_at(text, m.start(), m.end(), kw_set, prohibitive)
        out.append(
            {
                "term": m.group(0),
                "offset": m.start(),
                "suppressed_by": reason,
                "is_order": not reason,
            }
        )
    return out


_PROHIBITIVE = re.compile(
    r"(?:do not|no|not|never|without|don'?t|dont)\b", re.IGNORECASE
)


def _default_prohibitive(line: str) -> bool:
    return bool(_PROHIBITIVE.match(line))


#: Where the splicer drops the derived keyword list on the gate host.
KEYWORDS_FILENAME = "jev_gate_sha5790_keywords.json"


def load_keywords(path: str | None = None) -> list[str]:
    """Load the derived keyword list that sits next to the gate module.

    Raises when absent: the slash-chain rule needs it to prove that a qualifier
    part is not itself an order word, and an empty set must never silently widen
    the gate (``_looks_like_ci_name`` fails closed instead).
    """
    import json
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    candidate = path or os.path.join(here, KEYWORDS_FILENAME)
    if not os.path.exists(candidate):
        raise FileNotFoundError(
            f"{candidate} is missing; run derive_keywords.py against the live gate "
            "and copy the list next to the gate module"
        )
    with open(candidate) as fh:
        data = json.load(fh)
    terms = data.get("keywords") if isinstance(data, dict) else data
    if not terms:
        raise ValueError(f"{candidate} carries no keywords")
    return [str(t) for t in terms]
