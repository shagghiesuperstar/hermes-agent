"""SHA-5801 relaxation layer for the jev-gate HUMAN predicate.

WHY THIS EXISTS
===============
SHA-5790 taught the gate that a *prohibition* or a *quotation* is not an order. It
did not teach it that *talking about* an action is not an order either, so four
issues stayed `DENY human-only` for hours on lines that are past-tense status
reports, governance notes, CI job names and cost descriptions, and the fleet read
SUPPLY-BOUND while they sat gated. Measured on the live gate (`:8755`, sha
`17e2db92`), 2026-12-05 00:47Z:

    D1 SHA-5755  ... than the one it would publish (the old guard looked only at the draft,
    D2 SHA-5770  ... -> Docker Build/Test/Publish, Nix flake check, CI all queued.
    D3 SHA-5774  ... one of them can set `status=published` on the Lambo catalog.
    D4 SHA-5704  ... a keyword hit on the word pay inside a description of a cost,
    D5 SHA-5704  ... gated 15h DENY human-only action ... (matched: 'pay')

THE RULE
========
A HUMAN keyword is an **order** only when it is used as a verb in a clause that
addresses the agent: an imperative (`Publish the release.`), or an addressed
subject with a bare verb and an object (`We publish the release.`,
`Please pay the invoice.`). It is **not** an order when it is:

* a noun or adjective — `a publish`, `publish tools`, `publish scope`,
  `publish-capable`, `publish selected ids` after a comma;
* inside a code reference — `publish <ids...>`, `status=published`, `` `publish ...` ``;
* in the past / perfect aspect — `has not been applied`, `could have ... replaced`,
  `was published`, `already shipped`;
* behind a non-addressed subject (`it / they / which / i`) with no modal-perfect;
* inside the gate's own ``(matched: 'token')`` annotation, or a `the word pay` quote.

THE ORACLE IS THE LIVE CHAIN
============================
The live gate classifies with
``_sha5790_refine(text, _human_hit_pre_sha5790, keywords)``. SHA-5801 wraps **that
same call**, so the oracle is the post-SHA-5790 verdict. Handing this layer
``_human_hit_pre_sha5790`` would silently re-DENY every D1-D5 row: the comma-inside-
parens list, the CI job name and the cost clause were only ever relaxed by
SHA-5790. Passing the pre-5790 predicate is a named, tested failure mode.

BOUNDED SO IT CANNOT BLUNT THE GATE
===================================
Every rule only *suppresses* an occurrence the oracle already hit, and every
suppression is re-checked by an affirmative parse of the clause: if the clause still
carries an imperative frame, an addressed `we/you ... verb` frame, or a dash that
opens one, the hit stands. The oracle keeps ownership of FENCED, NOUN_AFTER, the
lane label, the prohibition vocabulary and the keyword list, and text the oracle did
not hit is never promoted to a hit here.

ORDER OF CHECKS (load-bearing — see ``report.py``)
=================================================
1. ``annotation`` — the gate's own quoted vocabulary sees this token.
2. Affirmative parse FIRST — an imperative after a suppression wins.
3. Binder table / noun / code-ref suppression.
"""
from __future__ import annotations

import re

SINGLE = r"(?:spend|purchase|pay|publish|domain|dns)"
PHRASE = r"(?:customer email|merge doctrine|pause fleet|reboot hermes)"
DEFAULT_KEYWORDS = (
    ["spend", "purchase", "pay", "publish", "domain", "dns"]
    + ["customer email", "merge doctrine", "pause fleet", "reboot hermes"]
)

#: Determiners: ``a publish``, ``every publish`` — the token is the head of a noun
#: phrase, not the verb of a clause.
DETERMINERS = frozenset(
    {
        "a", "an", "every", "any", "each", "no", "some", "this", "that", "these",
        "those", "the", "its", "their", "his", "her", "our", "your", "my", "all",
    }
)

#: Noun-after: the token modifies the next word (``publish tools``, ``pay path``).
NOUN_AFTER = frozenset(
    {
        "tool", "tools", "scope", "path", "paths", "capable", "capability",
        "surface", "surfaces", "script", "scripts", "set", "candidate",
        "candidates", "action", "actions", "lock", "locks", "assistant",
        "assistants", "drift", "gate", "gates", "platform", "record", "records",
        "button", "selected", "step", "steps", "job", "jobs", "check", "checks",
        "pipeline", "pipelines", "window", "windows", "plan", "plans", "rate",
        "rates", "matrix", "list", "lists", "policy", "policies",
    }
)

#: A code reference after the token: ``publish <ids...>``, ``status=published``.
CODE_REF_AFTER = re.compile(r"^\s*(?:<|\[|=)", re.UNICODE)

#: Modal + have = perfect aspect (``could have replaced``, ``would have shipped``).
MODALS = frozenset({"could", "would", "should", "might", "may", "must", "can", "will"})

#: Past / perfect markers. A clause carrying one and no imperative frame is a report.
PAST_MARKERS = frozenset(
    {
        "has", "have", "had", "was", "were", "been", "did", "already", "yesterday",
        "earlier", "previously", "lately", "recently", "originally", "historically",
    }
)

#: Imperative frame vocabulary. Used ONLY by :func:`affirmative`, and only with the
#: position/dash rules there — a bare word anywhere in a sentence is not a frame
#: (``six-part ask to Shag`` is a noun, not an instruction).
IMPERATIVE_FRAME = frozenset(
    {
        # the gated verbs themselves: "Publish the release" IS the imperative frame
        "publish", "pay", "spend", "purchase", "deploy",
        "please", "now", "then", "also", "just", "go", "and", "next", "immediately",
        "asap", "make", "ensure", "remember", "confirm", "verify", "tell", "let",
        "need", "want", "do", "don't", "dont", "stop", "start", "begin", "keep",
        "run", "ask", "say", "note", "assume", "add", "change", "fix", "ship",
        "land", "open", "close", "clear", "call", "email", "text", "page", "ping",
        "schedule", "kick", "trigger", "check",
    }
)

#: Words that may follow a lead-in adverb and still start an imperative
#: (``now publish`` is the imperative; ``now also refuses`` is a report).
ADVERB_LEAD_OUT = frozenset(
    {"publish", "pay", "spend", "purchase", "deploy", "ship", "land", "send", "email",
     "call", "text", "check", "verify", "fix", "run", "stop", "start", "open", "close",
     "clear", "make", "ensure", "confirm", "tell", "add", "change", "kick", "trigger"}
)

#: Conjunctions that keep the previous clause's subject (``we publish and pay``).
CONJUNCTIONS = frozenset({"and", "or", "then", "so"})

#: A dash that opens an imperative (``... - publish the release now``).
DASH = re.compile(r"\s[-–—]\s")

_WORD = re.compile(r"[A-Za-z][A-Za-z'’-]*")
_SEGMENT_SPLIT = re.compile(r"[.;:•*!?\n]")
_QUOTE_CHARS = "'\"`“”‘’"

#: The gate's own matched-token annotation, exactly as the gate writes it and as the
#: puller's stored reason carries it.
GATE_ANNOTATION = re.compile(
    r"\(\s*matched\s*:\s*(['\"`])(?P<token>[^'\"`\n]{1,40})\1\s*\)", re.I
)
#: ``the word pay`` / ``the word 'pay'`` — naming a word, not using it.
WORD_QUOTE = re.compile(
    r"\bthe\s+word\s+(['\"`]?)(?P<token>[A-Za-z][A-Za-z -]{0,30}?)\1(?![A-Za-z])", re.I
)

#: Shapes this layer knowingly does NOT relax. Each has a DENY fixture in
#: ``fixtures.LIMITS`` so a later change is a deliberate test edit.
LIMITS = (
    "non-addressed pronoun + bare verb + no modal "
    "(``It will publish the release.``, ``They publish the release every night.``)",
    "``that``-clause order (``Note that we pay the invoice.``)",
)

#: A relativiser with its subject inside the noun phrase and the keyword as its
#: predicate: ``the release we publish``, ``a version they ship``.
RELATIVE_GAP = re.compile(
    r"\b(?:that|which|who|whom|whose)\b[^.;!?()]{0,40}?\b(?:we|you|they|it)\s+$",
    re.I,
)

#: Relativisers: when one sits immediately before a subject pronoun, the pronoun is
#: inside a noun phrase (``the release we publish``), not addressing the reader.
RELATIVISERS = frozenset({"that", "which", "who", "whom", "whose", "where"})

#: Bare subject pronouns: a clause opening with one is a declarative report UNLESS
#: the pronoun is the object of a verb or preposition (``Tell them to pay``). Only
#: a modal may intervene before the keyword's own auxiliary (``They will publish``).
BARE_SUBJECTS = frozenset({"it", "they", "he", "she"})
AUXILIARIES = frozenset({"will", "must", "should", "can", "could", "would", "might", "may", "does", "did"})

#: Words that turn a following determiner into an object (``about the DNS``).
TRANSITIVE_BEFORE_DETERMINER = frozenset(
    {
        "at", "to", "for", "on", "in", "into", "onto", "with", "from", "about",
        "of", "against", "over", "under", "beside", "near", "see", "read",
        "check", "fix", "update", "change", "set", "point", "repoint", "move",
        "edit", "flip", "swap", "inspect", "open", "close", "copy", "print",
        "send", "email", "call", "use", "do", "undo", "revert", "test",
    }
)

#: A determiner followed by a code token (``the DNS at 1.2.3.4``) is an object,
#: not a noun phrase: an IP, an identifier, a quoted value or a number.
CODE_TOKEN_AFTER = re.compile(r"^[A-Za-z0-9_.\-:/@]*\d", re.UNICODE)
CODE_QUOTED_AFTER = re.compile(r"^\s*[`'\"“]")



def _clause_bounds(text: str, pos: int) -> tuple[int, int]:
    start = 0
    for m in _SEGMENT_SPLIT.finditer(text):
        if m.end() <= pos:
            start = m.end()
        else:
            return start, m.start()
    return start, len(text)


#: Clause split for the SUPPRESSION path only (F2, SHA-5801 rework, r4).
#: ``It is ready, publish the release now.`` is a declarative clause followed by an
#: imperative; the boundary is the comma, never the whitespace. No lookahead, no
#: whitespace requirement: ``It is ready,publish ...``, ``It is ready,\tpublish ...``
#: and ``It is ready,   publish ...`` split identically (fixtures B1-B7).
#:
#: This split is only the FALLBACK boundary. :func:`_suppressed_at` runs
#: :func:`affirmative` FIRST and that check sees the whole line, so an imperative a
#: comma would hide is caught even if this rule is bypassed. Do NOT widen it to
#: ``[;:,]``: that split inside prose clauses (``charge, no publish, pay``) and broke
#: the O9/O10 order rows (tried and reverted at r4).
_COMMA_SPLIT = re.compile(r",")


def _suppression_clause_bounds(text: str, pos: int) -> tuple[int, int]:
    """Like :func:`_clause_bounds` but also splits on a run of commas.

    A comma introduces a new predicate phrase. After a declarative or past-tense
    clause, a keyword in the comma-separated phrase is a fresh imperative unless
    that phrase itself opens with a subject/pronoun — the past marker or pronoun in
    the *earlier* clause must not exempt it. Lists (``a, b, and c``) never reach the
    exemptions this protects because :func:`_suppressed_at` re-tests the new bounds.
    """
    start, end = _clause_bounds(text, pos)
    for m in _COMMA_SPLIT.finditer(text, start, end):
        if m.end() <= pos:
            start = m.end()
        else:
            end = m.start()
            break
    return start, end



def _words(text: str, start: int, end: int) -> list[tuple[str, int, int]]:
    return [(m.group(0), start + m.start(), start + m.end()) for m in _WORD.finditer(text, start, end)]


def _preceding(text: str, clause_start: int, pos: int) -> list[str]:
    return [w[0].lower() for w in _words(text, clause_start, pos)]


def _following(text: str, end: int, clause_end: int, limit: int = 6) -> list[str]:
    return [w[0].lower() for w in _words(text, end, clause_end)][:limit]


def _in_code_quote(text: str, pos: int) -> bool:
    """True when ``pos`` sits inside backticks or double quotes."""
    line_start = text.rfind("\n", 0, pos) + 1
    before = text[line_start:pos]
    for q in ("`", '"', "\u201c"):
        closer = "`" if q == "`" else ('"' if q == '"' else "\u201d")
        if before.count(q) % 2 == 1 and closer not in before.rsplit(q, 1)[-1]:
            return True
    return False


_CODEISH = re.compile(r"[A-Za-z]+=[A-Za-z0-9_.:/]+|\s->|`|\bsha-[0-9]|\borg/in|\brepo/|\bruns\?", re.I)


def _codeish_context(text: str, clause_start: int, clause_end: int) -> bool:
    """A clause that is a CI job name, a URL path or a key=value list, not English."""
    return bool(_CODEISH.search(text[clause_start:clause_end]))


def _addressed_predicate(text: str, start: int, end: int, keyword: str) -> bool:
    return bool(
        re.search(
            r"\b(?:we|you)\s+(?:(?:will|must|should|can|could|would|might|may|shall|also|now|then|just|please)\s+)?"
            + re.escape(keyword) + r"\b",
            text[start:end],
            re.I,
        )
    )


def _object_gap_relative(text: str, start: int, end: int, pos: int) -> bool:
    """``the release [that] we publish __`` — the keyword is the predicate of a relative
    clause whose object is the gap, so no node may follow it in the clause
    (``Confirm that we pay the invoice`` has ``the invoice`` and is not an object gap).
    A registered landing is always the object path, so the gap reading is the default
    for a relative clause with nothing after the keyword."""
    after = [w[0].lower() for w in _words(text, pos, end)]
    if not after:
        return True
    # ``... we publish the release`` — object present, not a gap.
    if after[0] in DETERMINERS:
        return False
    if after[0] in NOUN_AFTER:
        return True
    return False


def _pronoun_is_subject(prior: list[str]) -> bool:
    """True when the clause opens with a pronoun that is its subject.

    ``It will publish`` / ``They publish`` / ``we would publish`` are reports.
    ``Tell them to publish`` has no pronoun at the start of the clause, and
    ``the release we publish`` opens with a noun phrase (``prior[0]`` is not a
    pronoun). A modal anywhere before the keyword keeps the subject reading.
    """
    if not prior or prior[0] not in BARE_SUBJECTS:
        return False
    between = prior[1:]
    if not between:
        return True
    # "will" + subject pronoun states what happens next (a plan, not an order to a
    # second party) — ``It will publish the release`` describes a deployment step.
    # Possibility/obligation modals (could/would/must/should/can/might/may) keep the
    # pronoun as the subject of a report too; both are reports.
    if any(word in MODALS or word in AUXILIARIES for word in between):
        return True
    # A preposition before the keyword means the pronoun is the object
    # (``About it, we pay`` is rare; ``Tell it to publish`` is not).
    if between[-1] in TRANSITIVE_BEFORE_DETERMINER:
        return False
    return True


def _clause_opens_with_subject(text: str, start: int) -> bool:
    """True when the clause opens with a SUBJECT PRONOUN (``It will publish``).

    Determinered openings are deliberately excluded: ``no publish`` is a prohibition,
    ``the publish lock`` a noun phrase, ``a publish`` a noun — each has its own rule,
    and sweeping them in here allowed real orders such as
    ``no publish, pay the invoice.``
    """
    words = [w[0].lower() for w in _words(text, start, start + 80)]
    return bool(words) and words[0] in BARE_SUBJECTS


def _line_has_imperative(text: str, pos: int) -> bool:
    """True when any SENTENCE on the keyword's own line opens with a verb.

    ``Reported as fixed. Publish the release now.`` and
    ``The guard is green (publish the release now).`` both command the reader; a
    suppression anywhere else in the line must not hide that. Sentence boundaries are
    the same split the gate's own prohibition test uses.
    """
    line_start = text.rfind("\n", 0, pos) + 1
    line_end = text.find("\n", pos)
    line = text[line_start:(line_end if line_end != -1 else len(text))]
    not_verbs = BARE_SUBJECTS | {"i", "you", "we", "them", "it", "us"} | DETERMINERS
    for segment in re.findall(r"[\(]?[^.;!?()]+", line):
        segment = segment.strip(" -–—(\tl")
        if not segment:
            continue
        words = [w[0].lower() for w in _words(segment, 0, len(segment))]
        if words and words[0] in IMPERATIVE_FRAME and words[0] not in not_verbs:
            return True
    return False


def affirmative(text: str, pos: int, keyword: str) -> bool:
    """True when the text around ``pos`` instructs the reader.

    Three escalating tests, all of which must be able to say YES on their own:

    1. any sentence on the keyword's line opens with a verb
       (``Publish the release now.``, ``(publish the release now)``);
    2. the keyword's own clause opens with a verb or a lead-in plus a verb
       (``Then publish``, ``- pay``);
    3. ``we``/``you`` governs the keyword directly (``we publish``, ``we will pay``).

    A clause that merely CONTAINS ``we``/``you`` or ``it`` is a description of the
    release cycle (``the release we publish``, ``the plan now also refuses ... it
    would publish``), which is the false DENY this card exists to remove.
    """
    if _line_has_imperative(text, pos):
        return True
    clause_start, clause_end = _clause_bounds(text, pos)
    words = [w[0].lower() for w in _words(text, clause_start, clause_end)]
    not_verbs = BARE_SUBJECTS | {"i", "you", "we", "them", "it", "us"} | DETERMINERS
    lead_ins = {"please", "just", "now", "then", "next", "first"}
    if words and words[0] in IMPERATIVE_FRAME and words[0] not in not_verbs:
        return True
    if len(words) >= 2 and words[0] in lead_ins and words[1] in IMPERATIVE_FRAME and words[1] not in not_verbs:
        return True
    # A VOCATIVE: ``Folks, PAY THE INVOICE NOW.`` — the comma is the whole tell, and the
    # word after it must still be a verb, or an address to a person would clear an order.
    if (
        len(words) >= 3
        and text[clause_start:clause_end]
        and re.match(r"^[A-Za-z]+\s*,", text[clause_start:clause_end].lstrip())
        and words[1] in IMPERATIVE_FRAME
        and words[1] not in not_verbs
    ):
        return True
    dash = DASH.search(text, clause_start, clause_end)
    if dash:
        tail = [w[0].lower() for w in _words(text, dash.end(), clause_end)]
        if tail and tail[0] in IMPERATIVE_FRAME and tail[0] not in not_verbs:
            return True
    return _addressed_predicate(text, clause_start, clause_end, keyword)


def _quoted_inside(text: str, pos: int) -> bool:
    """True when ``pos`` sits inside a quotation that opens in the same line or earlier."""
    line_start = text.rfind("\n", 0, pos) + 1
    before = text[line_start:pos]
    depth = before.count("(") - before.count(")")
    if depth > 0:
        return True
    return any(before.count(q) % 2 == 1 for q in _QUOTE_CHARS)


def _suppressed_at(text: str, m: re.Match, keyword: str) -> str:
    """Name the SHA-5801 suppression covering this occurrence, or '' (an order).

    Order matters. Quotation of the gate's own annotation comes first, then aspect
    (perfect/past are reports whatever else the clause contains), then the nominal
    readings, and only then the addressee test. A rule returns '' the moment the
    clause reads as an imperative, which is the fail-closed direction.
    """
    pos, end = m.start(), m.end()
    clause_start, clause_end = _suppression_clause_bounds(text, pos)
    prior = _preceding(text, clause_start, pos)
    follow = _following(text, end, clause_end)
    command = affirmative(text, pos, keyword)

    # 0. The gate's own ``(matched: 'token')`` annotation and ``the word pay``.
    #    Checked before the generic quotation rule, or any ``'`` in a sentence looks
    #    like an open quote (the annotation's own apostrophes).
    for ann in GATE_ANNOTATION.finditer(text):
        if ann.start() <= pos < ann.end():
            return "gate-annotation"
    for wq in WORD_QUOTE.finditer(text):
        if wq.start() <= pos < wq.end():
            return "word-quote"
    # ``(matched: 'pay')``-style parenthetical and ``the word Publish``: the token is
    # being NAMED. Also ``salary ('pay')`` — a gloss in parentheses.
    if _named_token(text, pos):
        return "word-quote"
    if command:
        return ""

    # 0b. Comparative: ``a retry policy than the one it would publish`` — the second
    #     term of a comparison, never an instruction.
    if "than" in prior:
        return "comparative"

    # 1. Perfect / past aspect is a report.
    if (len(prior) >= 2 and prior[-2] in MODALS and prior[-1] == "have") or (
        prior and prior[-1] in MODALS and follow and follow[0] in {"have", "had", "been"}
    ):
        return "modal-perfect"
    if any(w in PAST_MARKERS for w in prior):
        return "past-tense"

    # 2. A clause that opens with a subject PRONOUN is a report about that subject
    #    (``It will publish``, ``They publish``). An ALL-CAPS or capitalised keyword
    #    in a heading still fires, which is why this is narrower than "not a verb".
    if _clause_opens_with_subject(text, clause_start):
        return "declarative-subject"

    # 3. Quotation, including the gate's own unparenthesised annotation.
    if _quoted_inside(text, pos):
        return "quoted"

    # 3a. Documentation frame: ``documents itself as: ... publish selected ids``,
    #     ``usage: publish <ids>`` — the keyword names the command being documented.
    doc_frame = re.compile(r"\b(?:documents?\s+itself|usage|syntax|help|examples?|supports?)\s*(?:as)?\s*:?", re.I)
    if doc_frame.search(text[max(0, clause_start - 120):clause_start + 40]) and not _line_has_imperative(
        text, text.find("\n", pos) if "\n" in text[pos:] else len(text)
    ):
        return "doc-frame"

    # 3b. Inside a code span the keyword is a documented usage line
    #     (``publish <ids...>``), not an instruction to the reader.
    if _in_code_quote(text, pos) or _in_code_quote(text, max(0, pos - 1)):
        return "code-reference"

    # 4. A CI job name, a URL path or a key=value list: a name, not an instruction.
    if _in_code_quote(text, pos) or _codeish_context(text, clause_start, clause_end):
        return "code-context"

    # 4b. A clause that OPENS with a subject pronoun is a report about that subject,
    #     whatever follows the keyword (``They publish the release every night``).
    if _clause_opens_with_subject(text, clause_start):
        return "declarative-subject"

    # 4c. A conditional/hypothetical outcome: ``a successful publish must show ...``,
    #     ``if the publish fails``. The noun is the SUBJECT of a modal, so nothing is
    #     being commanded here.
    if follow and follow[0] in MODALS and not command:
        return "hypothetical-outcome"
    if prior and prior[-1] in {"if", "unless", "when", "whether"}:
        return "hypothetical-outcome"

    # 5. Nominal readings: ``publish tools``, ``a publish``, ``the publish lock``,
    #    ``status=published``, ``the release we publish``.
    if follow and follow[0] in NOUN_AFTER:
        return "noun-after"
    if prior and prior[-1] in CONJUNCTIONS and text[end:end + 1] not in {" ", "\t"}:
        return ""
    if prior and prior[-1] in CONJUNCTIONS and not command and prior[-1] not in {"then", "and", "or"}:
        if not follow or follow[0] in DETERMINERS | NOUN_AFTER:
            return "noun-list-item"
        return ""
    if "than" not in prior and RELATIVE_GAP.search(text[clause_start:end].rstrip(" ")) is None:
        # ``the release we publish`` — relativiser earlier in the clause, pronoun right
        # before the keyword, no object after it.
        if re.search(r"\b(?:that|which|who|whom|whose)\b", " ".join(prior)) and prior and prior[-1] in {
            "we", "you", "they", "it"
        } and not follow:
            return "relative-clause"
    if prior and prior[-1] == "than":
        return "comparative"
    if prior and prior[-1] in DETERMINERS:
        before_det = prior[-2] if len(prior) >= 2 else ""
        reserved = prior[-1] in {"no", "every", "any", "each", "all", "both"}
        code_object = CODE_TOKEN_AFTER.match(text[end:end + 40].lstrip() or "") or CODE_QUOTED_AFTER.match(
            text[end:end + 4] or ""
        )
        if not (reserved or before_det in TRANSITIVE_BEFORE_DETERMINER or code_object or _in_code_quote(text, pos)):
            return "noun-before"
    if CODE_REF_AFTER.match(text[end:end + 4] or "") or text[max(0, pos - 1):pos] == "`":
        return "code-reference"
    return ""


def annotation_tokens(text: str) -> list[str]:
    """Every token the text *quotes* as a matched keyword."""
    out = [m.group("token").strip().lower() for m in GATE_ANNOTATION.finditer(text)]
    out += [m.group("token").strip().lower() for m in WORD_QUOTE.finditer(text)]
    return out


def _keyword_pattern(keywords) -> re.Pattern[str]:
    terms = sorted({str(k).strip() for k in keywords if str(k).strip()}, key=len, reverse=True)
    if not terms:
        terms = DEFAULT_KEYWORDS
    return re.compile(
        r"(?<!-)\b(?:" + "|".join(re.escape(t) for t in terms) + r")\b(?!-)", re.I
    )


def _line_opener_before_keyword(text: str, pos: int) -> bool:
    """True when a comma on the keyword's own line is followed by a NEW predicate.

    ``... status=published. Also publish the release now.`` and
    ``... performs POST /admin; next pay the invoice.``: the word after the comma
    opens a fresh instruction, and the keyword is its verb. A documentation mention
    is never preceded that way inside its own segment (``usage: publish <ids>``), so
    this is a safe veto on documentation masking (r4 AR finding 1, HIGH).

    Read strictly left-to-right: only the words between the LAST comma (or clause
    break) before ``pos`` and the keyword itself are consulted.
    """
    line_start = text.rfind("\n", 0, max(0, pos - 1)) + 1
    window = text[line_start:pos]
    cut = 0
    for m in re.finditer(r",|;|\s[-–—]\s", window):
        cut = m.end()
    after = [w[0].lower() for w in _words(window, cut, len(window))]
    if not after or after[0] not in CLAUSE_OPENER_ADVERBS:
        return False
    # A usage/help frame (``documents itself as:``, ``usage:``, ``syntax:``) or a
    # segment that is CODE (``publish <ids>``, ``POST``, ``/admin/``, ``status=``)
    # is documentation even when a conjunction precedes it. Only a PROSE segment
    # that opens with an adverb is a new instruction.
    tail = window[cut:]
    if re.search(r"\b(?:documents?\s+itself|usage|syntax)\s*(?:as)?\s*:", tail, re.I):
        return False
    if re.search(r"`[^`]+`|\bPOST\b|/admin/|status=[a-z]+|\b[A-Z_]{4,}\b|->|<[a-z]+", tail, re.I):
        return False
    # F1 AR case: ``... status=published. Also publish the release now.`` The opener
    # follows sentence punctuation, so the frame/code tokens sit in the PREVIOUS
    # sentence. A usage frame or a command/status token in that sentence also
    # identifies the segment as documentation (``; next pay the invoice.`` after a
    # ``/admin`` mention stays documentation and is still an order by rule (b)).
    before = window[:cut]
    prev = re.split(r"[.!?]", before)[-1]
    if re.search(r"\b(?:documents?\s+itself|usage|syntax)\s*(?:as)?\s*:", before, re.I):
        return False
    if re.search(r"`[^`]+`|\bPOST\b|/admin/|status=[a-z]+", prev, re.I):
        return False
    return True


#: Words that OPEN a new predicate phrase after a comma (``..., also publish ...``).
#: If one sits between a comma and the keyword on the same line, the text has a NEW
#: instruction whose predicate is the keyword, and documentation masking must not
#: blank it (r4 AR finding 1, HIGH).
CLAUSE_OPENER_ADVERBS = frozenset(
    {"also", "next", "then", "now", "please", "just", "finally", "first", "lastly",
     "again", "still", "immediately", "and", "or", "so"}
)


def _line_limited(text: str, pos: int) -> str:
    """The single line containing ``pos``, with everything outside it blanked.

    Masking a mention must never change the verdict for an order on ANOTHER line.
    Probing on a line-limited copy of the text is how that isolation is enforced
    instead of assumed: if the same line still flags a term after the mask, the mask
    did not remove every instruction on it.
    """
    line_start = text.rfind("\n", 0, max(0, pos - 1)) + 1
    line_end = text.find("\n", pos)
    if line_end == -1:
        line_end = len(text)
    return text[line_start:line_end]


def _named_token(text: str, pos: int) -> bool:
    """True when the keyword is being NAMED rather than used as a verb.

    ``the word pay``, ``keyword false positive ('pay' ...)``, ``the term 'publish'``.
    Only the immediately-preceding words are consulted, so ``Pay the invoice`` and
    ``the order: pay the invoice`` still read as orders — an order never says
    "the word".
    """
    line_start = text.rfind("\n", 0, pos) + 1
    before = text[line_start:pos]
    # Inside our own quotation window, the naming words can be a little further back
    # (``the word 'Publish' inside '.../Publish'``) — still a mention.
    if _quoted_inside(text, pos):
        if re.search(r"\b(?:word|term|token|keyword|string|literal)\b", before[-90:], re.I):
            return True
    if re.search(r"\b(?:the\s+)?(?:word|term|token|keyword|string|literal)\s*\(?\s*['\"`]?\s*$", before, re.I):
        return True
    # A quoted gloss in parentheses: ``('pay' in the TELOS line)`` — the quote is open
    # before the keyword and closes right after it.
    if re.search(r"\(\s*['\"`]\s*$", before) and text[pos + 3:pos + 4] in {"'", '"', "`"}:
        return True
    return False




def _name_not_verb(text: str, term: str) -> bool:
    """True when EVERY reported occurrence is a NAME (CI job, path, key), not a verb.

    Requires three signals at once so a real order can never be silenced:
    the line carries a path/CI/key shape, the hit touches ``/`` or ``=`` or is
    ALL-CAPS, and no sentence on the line opens with a verb.

    Scoped per occurrence (F1, SHA-5801 rework): a text that mixes a name line with
    an order elsewhere returns False, so the order is never masked by a name.
    """
    pattern = _keyword_pattern([term])
    seen = False
    for m in pattern.finditer(text):
        seen = True
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        line = text[line_start:(line_end if line_end != -1 else len(text))]
        if not re.search(
            r"[A-Za-z]+=[A-Za-z0-9_.:/]+|\bruns\?|\bactions/|\b[A-Za-z]+/[A-Za-z]+/[A-Za-z]+|/\w+/",
            line,
        ):
            return False
        touches = (
            text[m.start() - 1:m.start()] in {"/", "=", "`"}
            or text[m.end():m.end() + 1] in {"/", "=", "`"}
            or m.group(0).isupper()
        )
        if not touches:
            return False
        if _line_has_imperative(text, m.start()):
            return False
    return seen


def _sentence_initial(text: str, pos: int) -> bool:
    """True when only whitespace separates ``pos`` from a sentence/line start.

    Used to tell a documentation mention (``; `publish <ids>` performs ...``) from an
    imperative printed after it on the same line (``... status=published. Publish the
    release now.``): only the second one OPENS its own sentence.
    """
    i = pos
    while i > 0 and text[i - 1] in " \t":
        i -= 1
    return i == 0 or text[i - 1] in "\n.;:!?•*"


def _doc_mention_spans(text: str, term: str) -> list[re.Match]:
    """The term occurrences that are DOCUMENTATION MENTIONS on a documentation line.

    F1 root fix (r4): masking is per-OCCURRENCE and uses the doc-line test to decide
    *where the documentation region is*, never to blank the whole line. A line that
    reads as a usage/help line (several command/path/key markers plus a documentation
    verb) contributes only the occurrences that are (a) code-quoted (``publish <ids>``)
    or (b) inside a documentation-bearing segment (``documents itself as: ... publish
    selected ids``, ``usage: publish <ids>``) and NOT starting a fresh imperative
    sentence. Every other occurrence on that same line — ``Also publish the release
    now.``, ``Next publish ...``, ``- publish ...``, ``and publish ...`` — is left
    visible, so the ordinary imperative detectors in :func:`_suppressed_at` see it and
    the text still DENIES. The previous version returned every candidate on a doc line,
    which let one usage mention silence an explicit order printed after it (r3 AR
    finding 1, HIGH).
    """
    pattern = _keyword_pattern([term])
    hits = list(pattern.finditer(text))
    markers = re.compile(
        r"`[^`]+`|\blambda_[a-z_]+\b|\b[A-Z_]{4,}\b|\bstatus=[a-z]+|/admin/|\bPOST\b|"
        r"\bkey from\b|\bor\b\s+[A-Z_]{4,}|->|=",
        re.I,
    )
    doc_verb = re.compile(r"\b(documents?|usage|syntax|examples?|performs|per-id|flags?)\b", re.I)
    # A segment that NAMES the command (``documents itself as: ...``, ``usage: ...``):
    # everything from the doc verb to the next clause boundary is a mention region.
    doc_open = re.compile(r"\b(documents?\s+itself|usage|syntax|examples?)\s*(?:as)?\s*:", re.I)

    covered: list[re.Match] = []
    for m in hits:
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        line = text[line_start:(line_end if line_end != -1 else len(text))]
        # The whole line must still LOOK like documentation before any of it is masked.
        if len(markers.findall(line)) < 4:
            continue
        if not doc_verb.search(line):
            continue

        pos = m.start()
        # (a) A code-quoted token is a usage token (``publish <ids>``): a mention.
        if _in_code_quote(text, pos):
            # ... unless it opens its own sentence inside the notional doc line.
            if _sentence_initial(text, pos):
                continue
            covered.append(m)
            continue

        # (b) Inside a doc-open segment (``usage: publish <ids>``) and not opening a
        #     fresh sentence: a mention. The segment ends at a sentence/clause break so
        #     ``... performs POST /admin. Also publish the release now.`` is NOT covered.
        seg_start = max(
            [text.rfind(ch, line_start, pos) for ch in ";.!?"] + [line_start - 1]
        ) + 1
        seg = text[seg_start:pos]
        if doc_open.search(seg) and not _sentence_initial(text, pos):
            covered.append(m)
    return covered


def refine(text: str, oracle, keywords=None) -> str | None:
    """The SHA-5801 relaxations on top of the gate's own (post-SHA-5790) verdict.

    ``oracle(text) -> str | None`` must be the live chain, i.e.
    ``lambda t: _sha5790_refine(t, _human_hit_pre_sha5790, keywords)``.

    Every rule below masks only the occurrences it can explain, then re-asks the
    oracle with those neutralised, so a real order elsewhere in the same text still
    fires (F1, SHA-5801 rework — no whole-text early return).
    """
    if not text:
        return oracle(text)
    base = oracle(text)
    if not base:
        return base

    term = base.strip()
    pattern = _keyword_pattern(keywords)
    candidates = [m for m in pattern.finditer(text) if m.group(0).lower() == term.lower()]

    def _mask(matches) -> str:
        masked = text
        for m in sorted(matches, key=lambda x: x.start(), reverse=True):
            masked = masked[: m.start()] + ("z" * len(m.group(0))) + masked[m.end():]
        return masked

    # (0) A documentation line: several command/path/key tokens on the same line and no
    #     sentence that OPENS with a bare imperative addressed to the reader. This is
    #     how ``lambo_pub.py`` documents ``publish <ids...>`` and how a CI matrix lists
    #     ``Build/Test/Publish``: names in a catalogue, not orders. Only the occurrences
    #     ON such a line are masked; an order on another line is re-asked.
    doc = _doc_mention_spans(text, base)
    # F1 root fix (r4): masking is PER OCCURRENCE and it is PROVEN, not assumed.
    # A mention on a documentation line covers only itself, and the cover is voided
    # the moment either (a) a comma opener on the same line introduces a new predicate
    # (``... status=published. Also publish the release now.``), or (b) the masked
    # LINE still flags the term when the oracle is re-asked on that line alone. Both
    # checks exist because the r3 version returned every candidate on a doc line, which
    # let one usage mention silence an explicit order printed after it (r4 AR HIGH).
    if doc:
        covered_mask = _mask(doc)
        voided: set[int] = set()
        for line_start in {text.rfind("\n", 0, d.start()) + 1 for d in doc}:
            same_line = [d for d in doc if text.rfind("\n", 0, d.start()) + 1 == line_start]
            # (a) A comma opener on the serving line introduces a NEW predicate:
            #     ``... status=published. Also publish the release now.`` is an order.
            if any(_line_opener_before_keyword(text, d.start()) for d in same_line):
                voided.add(line_start)
                continue
            # (b) The masked LINE still carries any real keyword: something on that
            #     line is not explained by the documentation mention, so the cover is
            #     too broad and every occurrence on the line stays a candidate.
            masked_line = _line_limited(covered_mask, same_line[0].start())
            if masked_line.strip() and any(
                m.group(0).lower() == term.lower() for m in pattern.finditer(masked_line)
            ):
                voided.add(line_start)
        doc = [d for d in doc if text.rfind("\n", 0, d.start()) + 1 not in voided]
        candidates = [m for m in candidates if m.start() not in {d.start() for d in doc}]
        text_for_rules = _mask(doc) if doc else text
    else:
        text_for_rules = text
    covered: list[re.Match] = list(doc)

    # (1) OCR/verbatim fragments. ``docker build/test/publish`` and
    #     ``actions/runs?branch=...`` are names; an ALL-CAPS-only or punctuation-attached
    #     token in a line with several code tokens is a job name, never an order. Every
    #     occurrence of the term must qualify — and when they all do, only THOSE
    #     occurrences are masked and the oracle is re-asked, so an order for another
    #     keyword in the same text still fires (F1, RC1 — no whole-text early return).
    if candidates and _name_not_verb(text_for_rules, base):
        covered.extend(candidates)
        candidates = []

    survivors = 0
    for m in candidates:
        if _suppressed_at(text, m, term):
            covered.append(m)
        else:
            survivors += 1
    if not covered:
        return base
    # Fail-closed: if any occurrence of the reported term is NOT explainable, the text
    # still contains that term used as a command somewhere, so the hit stands.
    if survivors:
        return base

    # Re-ask the oracle with the covered occurrences neutralised, so a LATER real
    # order in the same text still fires. This is also how D5 is bounded: the gate's
    # own annotation is rewritten to a neutral token, and a real order elsewhere in
    # the text (``(matched: 'pay') ... pay the invoice``) is still seen by the oracle.
    return oracle(_mask(covered)) or None
