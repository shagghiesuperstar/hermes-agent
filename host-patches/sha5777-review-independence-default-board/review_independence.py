"""Same-family review gate. Shared by the profile plugin and safe-merge.sh.

Forbidden families (union):
  (a) served engines of every parent card's runs (engine-truth.py parsing)
  (b) family_guard.forbidden_families(body) plus a BUILDER: / "builder <token>" line
  (c) AR-VERIFY: reviewer family of the card named by "findings of t_<id>"
Family of a served (model, provider) is fleet_family.provider_family. Do not fork those.

11-10 SPEC amendment: also gate a review-column run (status=review, or a run
claimed from review_requested) using the implementer's served families, and
refuse an implementer rework whose served family recorded the last REQUEST_CHANGES.
"""
from __future__ import annotations

import fcntl
import importlib.util
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import traceback
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

from family_guard import WORD_FAMILY, engine_family  # noqa: E402
from fleet_family import (  # noqa: E402
    MODEL_FAMILY,
    PROVIDER_FAMILY,
    model_family,
    provider_family,
)
from remote_build_ledger import remote_build_families as _remote_build_families  # noqa: E402

# 8 is the SPEC same-family refusal. The others are distinct fail-closed causes
# so safe-merge.sh can print the module's own message instead of relabeling them.
EXIT_PASS = 0
EXIT_SAME_FAMILY = 8
EXIT_CANNOT_LOAD = 15
EXIT_NOT_REVIEW = 16
EXIT_UNKNOWN_BUILDER = 17
EXIT_CANNOT_PROVE = 18
EXIT_LOOKUP_FAILED = 19
EXIT_UNPARSEABLE_DECLARATION = 20
# A card that WAS reviewed and whose filed verdict moved it back to an implementer.
# Distinct from 16 ("no verdict anywhere, this is not a review card") because the
# reviewer's own post-filing measurement read 16 on exactly this state.
EXIT_REWORKING = 21

VERDICT_TOOLS = frozenset({"kanban_complete", "kanban_request_review", "kanban_request_changes"})
# F7 applies only to the implementer handing work back, not to a reviewer verdict.
IMPLEMENTER_TOOLS = frozenset({"kanban_request_review", "kanban_complete"})
# t_0e19d763: a declaration counts only at line start, and the whole list counts.
# Mid-sentence, backtick-quoted, and fenced occurrences are prose. An unclosed fence
# refuses to parse (fail closed) rather than guessing which lines are quoted.
_BUILDER_LINE_RE = re.compile(r"(?m)^[ \t]*BUILDER[ \t]*[:=|][ \t]*(.*)$")
_FENCE_OPEN_RE = re.compile(r"^[ \t]*([`~]{3,})")
_BUILDER_CARD_RE = re.compile(r"(?im)^[ \t]*BUILDER-CARD:[ \t]*(\S+)")
_VERIFY_RE = re.compile(r"findings of (t_[0-9a-f]{8})", re.I)
_SID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,200}$")
# SPEC amendment 11-10: bare "AR" / "AR:" as well as "[AR".
_REVIEW_TITLE_RE = re.compile(r"^\s*\[?(?:RE-)?AR\b", re.IGNORECASE)
# A card completed by a REVIEWER profile whose stored text carries a verdict line IS a
# review card, whatever its title says (11-12: `[PEP1675-FIX]` carried the delta verdict
# and the title-shape gate refused the merge; a builder card quoting a verdict elsewhere
# still fails because a builder profile is not in this set).
_REVIEWER_PROFILES = frozenset({"redcell", "adversary", "reviewer", "critic", "verifier",
                                    "reverser", "slophammer", "meridian-warden"})
_VERDICT_LINE_RE = re.compile(
    # [*_\s]* tolerates markdown bold/italic, e.g. "VERDICT: **APPROVE**" (PR #4058, 11-20).
    r"(?:AR[-\s]?VERDICT|VERDICT)[*_\s]*:[*_\s]*(APPROVE|PASS|REQUEST_CHANGES|NEEDS_REWORK|REJECT|FAIL)",
    re.IGNORECASE,
)

# --- house-style verdicts (t_d00f574d, 2026-11-30) ------------------------------------
# Measured: five review cards in two hours carried a complete, cited verdict this gate never
# read, so each was reported "AR NO VERDICT" and could not merge: the ruling had been filed as a
# RUN SUMMARY or a verdict*.md (t_ca039120 run 13444 ends in the trailing word APPROVE;
# t_70e2dbec run 12477 opens "AR grade delivered: REQUEST_CHANGES @ <sha>"; t_ca8348b7 run 11366
# and t_724689ed run 13449 end in AGREE / DISAGREE_EVIDENCE), never as a canonical line.
# `_VERDICT_LINE_RE` above is UNTOUCHED. A house-style verdict counts only when it is a real
# review, sits in a verdict position, is bound to a head SHA, and is not negated there.
# The negation guard and the clause cut are COPIED VERBATIM from
# ~/.hermes/scripts/card-custody-watchdog.py (`_AR_CANON_NEG_RE` :1950, `_AR_CANON_CUT_RE`
# :1951) and applied as `_ar_canonical_verdict()` applies them (:1972-1987). No second parser.
_AR_CANON_NEG_RE = re.compile(r"\b(?:pending|never|not|no|tbd|unknown|dropped|missing|would|could|should|if|withheld|unverified|aborted|incomplete|partial|failed|skipped|deferred|blocked|draft(?!\s*pr)|placeholder|unconfirmed|awaiting|revoked|doubtful|cannot|errored|stalled|in progress|without a verdict)\b", re.I)
_AR_CANON_CUT_RE = re.compile(r"\s[([]|\s[\u2014\u2013\u2012-]{1,2}\s|[.;:]\s|[.;:]$")
# The verdict vocabulary this fleet records: the canonical six plus the AR idiom's ruling
# tokens; longest-first so DISAGREE_EVIDENCE never matches as AGREE.
_HOUSE_VERDICT_ALT = ("DISAGREE_EVIDENCE|DISAGREE_CONCERN|AGREE_EVIDENCE|REQUEST_CHANGES"
                      "|NEEDS_REWORK|DISAGREE|APPROVED|APPROVE|AGREE|REJECT|BLOCK|PASS|FAIL")
# (b) verdict positions: LEADING is the first verdict token of line 1 behind <=48 chars of
# label (`VERDICT: **APPROVE**`, `PASS. PR #35 @`, `AR grade delivered: REQUEST_CHANGES @ <sha>`);
# TRAILING is the LAST non-empty token of the text.
_HOUSE_LEAD_RE = re.compile(r"^\s*(?:\*\*)?[^\n]{0,48}?\b(" + _HOUSE_VERDICT_ALT + r")\b", re.I)
_HOUSE_TAIL_RE = re.compile(r"\b(" + _HOUSE_VERDICT_ALT + r")\b[^0-9A-Za-z_]{0,8}\s*$", re.I)
# (c) a head SHA: 11-64 hex chars standing alone; a 7-char short form does not bind a verdict.
_HOUSE_SHA_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{11,64}(?![0-9A-Za-z])")
_REVIEW_TEXT_MIN_CHARS = 200        # (a) a real review; a verdict*.md replaces only this test
_HOUSE_VERDICT_FILE_RE = re.compile(r"^verdict.*\.md$", re.I)
# The board lays a card's workspace out as
# `~/.hermes/kanban/boards/<board>/workspaces/<task_id>/`; the flat root below is the LEGACY
# layout. Measured 2026-12-01 (t_3e466c61): the flat root holds 44 legacy `t_*` dirs and 5 of
# the 6 most recent bank-readiness cards have no dir under it at all, so a reader that resolves
# the flat root ALONE never fires for a board-scoped card. `_house_workspace_dirs()` reads the
# board layout first and keeps the flat root as a fallback.
_HOUSE_BOARDS_ROOT = Path.home() / ".hermes" / "kanban" / "boards"
_HOUSE_WORKSPACE_ROOT = Path.home() / ".hermes" / "kanban" / "workspaces"
_HOUSE_TASK_ID_RE = re.compile(r"t_[0-9a-f]{8}\Z")
_HOUSE_FILE_MAX_CHARS = 200_000
# Operator-mandated (t_d00f574d differential census, 2026-11-30): the protocol's DISAGREE
# outcomes are NON-approvals -- t_724689ed run 13449 ends "so it cannot APPROVE.
# DISAGREE_EVIDENCE." and the patch read it as an approval. A DISAGREE* token therefore vetoes
# the whole text, whatever APPROVE substring sits elsewhere in it.
_HOUSE_DISAGREE_RE = re.compile(r"\bDISAGREE(?:_[A-Z]+)?\b", re.I)
# The negation forms the verbatim watchdog copy does not carry (`not approved` only). They are
# tested over the word's own clause AND the clause immediately before it, because the measured
# false positive put the negation one clause earlier. The copied _AR_CANON_NEG_RE keeps its
# original single-clause scope: its bare `no`/`not` are too common to widen.
_HOUSE_EXTRA_NEG_RE = re.compile(
    r"\b(?:cannot|can(?:'|\u2019)t|do\s+not|don(?:'|\u2019)t|unable\s+to)\s+"
    r"(?:approve|approving|sign\s+off)\b|\bnot\s+signing\s+off\b",
    re.I,
)


def _house_clause_clean(text: str, start: int, end: int) -> bool:
    """(d) False when the verdict word at text[start:end] is inside a negation clause.

    watchdog's after-the-word leg (:1972-1987) plus the leg before the word, and the operator's
    extra negations (_HOUSE_EXTRA_NEG_RE: `cannot approve`, `can't approve`, `unable to
    approve`, `do not approve`, `don't approve`, `not signing off`, `cannot sign off`) over
    everything before the word -- the measured false positive put `cannot APPROVE` outside the
    word's own clause, so a clause-scoped test would not have caught it.
    """
    before_all = text[:start]
    cuts = list(_AR_CANON_CUT_RE.finditer(before_all))
    before = before_all[cuts[-1].end():] if cuts else before_all   # the word's own clause
    rest = text[end:]
    cut = _AR_CANON_CUT_RE.search(rest)
    after = rest[:cut.start()] if cut else rest
    if _AR_CANON_NEG_RE.search(before) or _AR_CANON_NEG_RE.search(after):
        return False
    # The copied list keeps the watchdog's single-clause scope: its bare `no`/`not` are too
    # common to widen. `after` is clause-scoped exactly as the watchdog has it, so it sees only
    # text between the word and the first clause break; a negation after that break is not seen
    # (recorded as residual risk, not claimed as covered).
    return not (_HOUSE_EXTRA_NEG_RE.search(before_all) or _HOUSE_EXTRA_NEG_RE.search(after))


def _house_style_verdict(text: str, from_verdict_file: bool, sha_in_comments: bool) -> bool:
    """True when this text is a house-style verdict: all four guards hold."""
    body = (text or "").strip()
    if not from_verdict_file and len(body) < _REVIEW_TEXT_MIN_CHARS:   # (a) a real review
        return False
    if _HOUSE_DISAGREE_RE.search(body):                                # DISAGREE* never approves
        return False
    if not sha_in_comments and not _HOUSE_SHA_RE.search(body):         # (c) bound to a head
        return False
    for rx in (_HOUSE_LEAD_RE, _HOUSE_TAIL_RE):                        # (b) a verdict position
        m = rx.search(body)
        if m and _house_clause_clean(body, m.start(1), m.end(1)):      # (d) not negated there
            return True
    return False


def _house_workspace_dirs(task_id: str) -> list[Path]:
    """Every dir that can hold `task_id`'s workspace files: BOARD-SCOPED first, flat fallback.

    The board lays a card's workspace out as
    `~/.hermes/kanban/boards/<board>/workspaces/<task_id>/`; the flat
    `~/.hermes/kanban/workspaces/<task_id>/` root is the LEGACY layout and is searched second so
    a card still living there keeps resolving. Measured 2026-12-01 (t_3e466c61): the flat root
    alone never fired for a board-scoped card, and a verdict*.md written in the card's OWN
    workspace was reported as absent. `task_id` is validated by _HOUSE_TASK_ID_RE before this is
    called, so the glob carries no metacharacters.
    """
    dirs: list[Path] = []
    try:
        dirs.extend(sorted(_HOUSE_BOARDS_ROOT.glob("*/workspaces/" + task_id)))
    except OSError:
        pass
    dirs.append(_HOUSE_WORKSPACE_ROOT.joinpath(task_id))
    return dirs


def _house_verdict_files(task_id: str) -> list[tuple[str, bool]]:
    """(text, True) for each `verdict*.md` in the card's own workspace dir.

    A workspace is worker-writable, so a file is evidence only with the other three guards and
    the attribution below: symlinks are skipped and a failed read adds no evidence.

    The dir is resolved by `_house_workspace_dirs()`: board-scoped first, the flat legacy root
    as a fallback (t_3e466c61 -- reading the flat root alone never fired for a board-scoped
    card). Duplicate paths across the two roots are read once.
    """
    if not _HOUSE_TASK_ID_RE.match(task_id or ""):
        return []
    found: list[Path] = []
    seen: set[str] = set()
    for ws in _house_workspace_dirs(task_id):
        try:
            entries = sorted(ws.glob("verdict*.md"))
        except OSError:
            continue
        for path in entries:
            if str(path) not in seen:
                seen.add(str(path))
                found.append(path)
    out: list[tuple[str, bool]] = []
    for path in found:
        try:
            if _HOUSE_VERDICT_FILE_RE.match(path.name) and path.is_file() and not path.is_symlink():
                out.append((path.read_text(errors="replace")[:_HOUSE_FILE_MAX_CHARS], True))
        except OSError:
            continue
    return out


def _house_style_records_verdict(con: sqlite3.Connection, task_id: str, comments: list[str]) -> bool:
    """The two house-style read sources of _card_records_verdict() (t_d00f574d).

    Attribution first, by the module's own `_is_verdict_card()` (:1718): the text is evidence
    only on a card that IS a review, so an implementer's summary that just looks like one adds
    nothing -- the gate must not read the builder's prose as its own independence evidence.
    """
    try:
        row = con.execute("SELECT title, assignee FROM tasks WHERE id=?", (task_id,)).fetchone()
        card_ok = row is not None and _is_verdict_card(
            {"title": row["title"], "assignee": row["assignee"]})
    except sqlite3.Error:
        return False
    if not card_ok:
        return False
    sha_in_comments = any(_HOUSE_SHA_RE.search(t or "") for t in comments)
    sources: list[tuple[str, bool]] = []
    try:
        sources = [(r["t"] or "", False) for r in con.execute(
            "SELECT summary AS t FROM task_runs WHERE task_id=? AND coalesce(summary,'')<>''"
            " ORDER BY id DESC LIMIT 3", (task_id,))]
    except sqlite3.Error:
        pass
    sources.extend(_house_verdict_files(task_id))
    return any(_house_style_verdict(t, is_file, sha_in_comments) for t, is_file in sources)


def _card_records_verdict(db: str, task_id: str) -> bool:
    """True when the card's own stored completion text contains a verdict line.

    The three canonical sources are byte-identical to what this gate has always read; the
    house-style sources (t_d00f574d) are read only when none of them carried a verdict line.
    """
    con = _connect(Path(db))
    try:
        texts = []
        for q in (
            "SELECT result AS t FROM tasks WHERE id=?",
            "SELECT body AS t FROM task_comments WHERE task_id=? ORDER BY rowid DESC LIMIT 5",
            "SELECT payload AS t FROM task_events WHERE task_id=? AND kind='completed' ORDER BY rowid DESC LIMIT 3",
        ):
            try:
                texts.extend((r["t"] or "") for r in con.execute(q, (task_id,)))
            except sqlite3.Error:
                continue
        if any(_VERDICT_LINE_RE.search(t) for t in texts):
            return True
        # The last five comments are the SHA leg of guard (c); same SQL, read once more.
        try:
            comments = [r["t"] or "" for r in con.execute(
                "SELECT body AS t FROM task_comments WHERE task_id=? ORDER BY rowid DESC LIMIT 5",
                (task_id,))]
        except sqlite3.Error:
            comments = []
        return _house_style_records_verdict(con, task_id, comments)
    finally:
        con.close()
_ENGINE_TRUTH = None


def _engine_truth():
    global _ENGINE_TRUTH
    if _ENGINE_TRUTH is None:
        path = _HERE / "engine-truth.py"
        spec = importlib.util.spec_from_file_location("engine_truth_mod", path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _ENGINE_TRUTH = mod
    return _ENGINE_TRUTH


def state_dir() -> Path:
    raw = os.environ.get("RI_STATE_DIR") or str(Path.home() / ".hermes" / "state" / "review-independence")
    path = Path(raw)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _current_round_records_verdict(db: str, task_id: str) -> bool:
    """True when the ROUND currently under review has recorded a verdict.

    `_card_records_verdict` is CARD-scoped: it reads `tasks.result`, the last five
    comments and the last three completed events, so a verdict line from a
    SUPERSEDED round keeps answering "yes" for a round that has not ruled yet.
    Measured (2026-11-27, t_d447e4c0): a card whose title is not AR-shaped and
    whose current round had recorded NO verdict was green-lit (rc 0) purely because
    the PREVIOUS round had left a `VERDICT: REQUEST_CHANGES` comment; without that
    stale comment the same card refused rc 16.

    The round boundary comes from the RUN TABLE, never from comment timestamps:
    `task_comments` has no run_id, and on the live card a verdict comment falls
    inside the time windows of TWO runs, so timestamps cannot attribute it.

    The rule: the runs split into rounds at the verdict-recording runs (which are
    identified by OUTCOME, so they are run-scoped). The current round is the one
    after the newest verdict-recording run, and it has ruled iff that
    verdict-recording run is the card's NEWEST run -- nothing started a newer
    round after it, so no newer round is waiting to rule.

    A card with no verdict-recording run has one open round that starts with the
    card; it has ruled iff the card's own text carries a verdict line.
    """
    runs = sorted(_runs(db, task_id), key=lambda r: r["id"])
    if not runs:
        return False
    verdict_runs = [r for r in runs if _records_review_verdict(r, db)]
    if not verdict_runs:
        # No run ever recorded a verdict. The card has one open round; it has ruled
        # only if the card's own stored text carries a verdict line.
        return _card_records_verdict(db, task_id)
    # The newest verdict-recording run must be the card's newest run: a run after it
    # means a newer round is open and has not ruled yet.
    if verdict_runs[-1]["id"] != runs[-1]["id"]:
        return False
    return True


def is_review_title(title: str) -> bool:
    low = (title or "").lower()
    return bool(_REVIEW_TITLE_RE.search(title or "")) or "ar-verify" in low or "ar-mm" in low


def _safe_sid(session_id: str) -> str:
    sid = (session_id or "").strip()
    if not _SID_RE.match(sid):
        raise ValueError(f"unsafe session id: {session_id!r}")
    return sid


def _looks_like_sid(session_id: object) -> bool:
    return bool(_SID_RE.match(str(session_id or "").strip()))


def _token_family(token: str) -> str | None:
    # Same order as family_guard.py forbidden_families: WORD_FAMILY, then engine_family.
    # engine_family alone returns None for a family word such as "xai" (F2).
    key = (token or "").strip().lower()
    # Trailing sentence punctuation is not part of a family token: a card that reads
    # "BUILDER: minimax." parsed to "minimax." -> None -> EXIT_UNKNOWN_BUILDER, and the
    # reviewer's own verdict transitions were refused on a correct card (11-12 #1676).
    # Strip only the END so interior dots survive ("gpt-6.1-sol", "claude-fable-5-2").
    key = key.rstrip(".,;:!?)]}\u00b7\"'`")
    if not key:
        return None
    direct = WORD_FAMILY.get(key) or engine_family(key)
    if direct:
        return direct
    # Versioned model names and provider paths are the normal way a worker writes a
    # BUILDER line ("grok-4.7", "claude-fable-5-2", "gpt-6.1-sol",
    # "deepseek/deepseek-v4.1-flash"). Without this, every such line parsed to None,
    # the card looked builder-less, and the gate reported "builder unknown" instead of
    # protecting the card. Walk the path and the hyphen segments down to a bare family word.
    for part in reversed(key.split("/")):
        segs = part.replace("_", "-").split("-")
        for end in range(len(segs), 0, -1):
            candidate = "-".join(segs[:end])
            fam = WORD_FAMILY.get(candidate) or engine_family(candidate)
            if fam:
                return fam
    return None


def declared_reviewer_family(body: str) -> str | None:
    """Family the card body names as its intended REVIEWER, or None.

    ``family_guard.forbidden_families`` reads both halves of a
    ``BUILDER: x / REVIEWER: y`` line and returns the union. For an AR card the
    reviewer's own family is the one that MUST be permitted, so keeping it in
    ``forbidden`` inverts the gate: the guard re-pins the card away from the
    declared reviewer (t_b18cafeb/t_bfbb2cd0 fell to MiniMax at 0% and died on
    exit 75) and a correct review by that reviewer fails the family gate.
    """
    try:
        from family_guard import _RULE, WORD_FAMILY, engine_family
    except Exception:
        return None
    match = _RULE.search(body or "")
    if not match:
        return None
    token = (match.group("r") or "").strip().lower()
    return WORD_FAMILY.get(token) or engine_family(token) or None


# Retired by t_0e19d763. A served-then-family phrase on the same line as a marker
# is prose; it must not enter the safety set in either direction.


# A declared human author has no model family. Reviewer-vs-builder collision is
# impossible, so the token is known and contributes nothing to forbidden.
_HUMAN_BUILDER = frozenset({"human", "operator", "none"})


class UnclosedFence(ValueError):
    """A fenced block was opened and never closed. Parsing would be a guess.

    ``line`` is the 1-based line number of the opening fence.
    """

    def __init__(self, line: int = 0):
        self.line = line
        super().__init__(f"unclosed fence at line {line}")


def _declaration_lines(body: str):
    """Yield non-fenced lines, or raise UnclosedFence.

    An unclosed fence fails closed: the caller contributes nothing from a body it
    cannot prove is unquoted, rather than treating a quoted example as a declaration.
    """
    fence = None
    for lineno, raw in enumerate((body or "").splitlines(), 1):
        m = _FENCE_OPEN_RE.match(raw)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
            continue
        if m:
            fence = (m.group(1)[0], len(m.group(1)), lineno)
            continue
        yield raw
    if fence:
        raise UnclosedFence(fence[2])


def declaration_fault(body: str) -> UnclosedFence | None:
    """The UnclosedFence a body's declaration scan would raise, or None."""
    try:
        for _ in _declaration_lines(body):
            pass
    except UnclosedFence as exc:
        return exc
    return None


def _strip_fenced(body: str) -> str:
    """Body with fenced regions removed. Never raises.

    A closed fence is dropped with its opener and closer; an unclosed fence is
    dropped from its opener through EOF. Lines are kept whole and re-joined with
    newlines, so nothing is joined across a removed fence.
    """
    kept: list[str] = []
    fence = None
    for raw in (body or "").splitlines():
        m = _FENCE_OPEN_RE.match(raw)
        if fence:
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
            continue
        if m:
            fence = (m.group(1)[0], len(m.group(1)))
            continue
        kept.append(raw)
    return "\n".join(kept)


def _line_tokens(rest: str):
    """Every family token on a declaration line, not only the first.

    ``BUILDER| openai, xai`` and ``BUILDER: openai, xai`` both yield both tokens.
    A slash, comma, or the word ``and`` separates list items.
    """
    rest = (rest or "").replace("|", " ")
    for piece in re.split(r"[,/]|\band\b", rest):
        m = re.match(r"\s*[`*]*([A-Za-z0-9_.:\-]+)", piece)
        if m:
            yield m.group(1)


def declared_builder_families(body: str) -> set[str]:
    """Families named by a line-initial ``BUILDER:`` declaration.

    Only ``^\\s*BUILDER:`` counts. A marker inside backticks, inside a fence, or
    mid-sentence is prose and contributes nothing. The whole comma/slash list on
    the line counts, not the first token. An unclosed fence yields nothing.
    """
    found: set[str] = set()
    try:
        lines = list(_declaration_lines(body))
    except UnclosedFence:
        return set()
    for line in lines:
        m = _BUILDER_LINE_RE.match(line)
        if not m:
            continue
        for token in _line_tokens(m.group(1)):
            fam = _token_family(token)
            if fam:
                found.add(fam)
    reviewer = declared_reviewer_family(body)
    if reviewer and (found - {reviewer}):
        found.discard(reviewer)
    return found


def declared_human_builder(body: str) -> bool:
    """True when a line-initial declaration names a human builder and no model family.

    A fenced, backtick, or mid-sentence occurrence is not a declaration. An
    unclosed fence is not one either.
    """
    try:
        lines = list(_declaration_lines(body))
    except UnclosedFence:
        return False
    saw_human = False
    saw_family = False
    for line in lines:
        m = _BUILDER_LINE_RE.match(line)
        if not m:
            continue
        for token in _line_tokens(m.group(1)):
            if token.lower().rstrip(".,;:!?)]}") in _HUMAN_BUILDER:
                saw_human = True
            elif _token_family(token):
                saw_family = True
    return saw_human and not saw_family


def builder_families(body: str) -> set[str]:
    """Own-body safety set: line-initial declarations plus an explicit forbid line.

    Prose never enters. The same-line harvest that turned a served-then-family
    phrase into a declaration is gone. An unclosed fence contributes nothing from
    the declaration scan; ``card_text_forbidden`` still reads an explicit forbid line.
    """
    found: set[str] = set()
    try:
        lines = list(_declaration_lines(body))
    except UnclosedFence:
        lines = []
    for line in lines:
        m = _BUILDER_LINE_RE.match(line)
        if not m:
            continue
        for token in _line_tokens(m.group(1)):
            fam = _token_family(token)
            if fam:
                found.add(fam)
    found |= set(card_text_forbidden(body or ""))
    return found


# --- durable builder declarations (SHA-5749) -----------------------------------------
# `tasks.body` is immutable to a worker: the kanban tool surface has no body edit, so a
# verdict gate that requires a BUILDER: token in the body grills a perfect review to a
# dead end. Comments, a run's `builder_family` field and the named BUILDER-CARD are all
# append-only / machine-written, so they are valid durable sources of the builder family.
#
# The reviewer has `kanban_comment` too. It is the ONE identity that must never name the
# builder: a comment it wrote could clear the forbidden set of the review it is
# performing. `task_comments.author` is the poster's PROFILE (kanban_tools._persisted_identity,
# never an args override), so a reviewer-profile author -- or the card's own non-orchestrator
# assignee -- is skipped. That is the difference between a durable source and a forgeable one.

_REVIEW_COMMENT_SKIP = _REVIEWER_PROFILES

# Every family the ONE canonical resolver (fleet_family) can produce. A declaration that
# does not resolve into this set is NOT builder evidence: r3 kept the raw token, so
# `builder_family: not-a-real-family` reached implementer_families intact and BOTH verdict
# paths accepted a review with no implementer measured (AR F3, probes.txt:23-25).
SUPPORTED_FAMILIES = (
    frozenset(dict(MODEL_FAMILY).values())
    | frozenset(PROVIDER_FAMILY.values())
    | frozenset({"human"})
)


def _declared_family(value: str) -> str | None:
    """Family of a machine-written builder declaration, normalized -- or None.

    A `builder_family` field is often a served model id ("deepseek/deepseek-v4.1-flash-1017",
    "grok-4.7"), not the bare family word, so `_token_family`/`provider_family` walk it down.
    A value that does not resolve into SUPPORTED_FAMILIES returns None and is NOT evidence:
    treating an opaque string as a family made a review with nothing measured look "known"
    (AR F3). It is not silently dropped either -- `declared_builder_field_provenance` returns
    the rejected raw values so admission can name them.
    """
    token = (value or "").strip()
    if not token:
        return None
    fam = _token_family(token) or provider_family(token, "")
    return fam if fam in SUPPORTED_FAMILIES else None


def comment_builder_families(card: dict, limit: int = 100) -> set[str]:
    """Families named by `BUILDER: <family>` lines in the card's COMMENTS.

    A comment is append-only and its author is the poster's profile, so it is a durable
    place to bind the builder when the body cannot be edited. Comments whose author is a
    reviewer profile, or the card's own non-orchestrator assignee, are ignored: the reviewer
    can post comments, and an author-supplied builder would otherwise clear the forbidden
    set of the review being performed.
    """
    task_id = (card or {}).get("id")
    db = (card or {}).get("db")
    if not task_id or not db:
        return set()
    owner = (card.get("assignee") or "").strip().lower()
    found: set[str] = set()
    try:
        con = _connect(Path(db))
    except (sqlite3.Error, OSError):
        return set()
    try:
        rows = con.execute(
            "SELECT author, body FROM task_comments WHERE task_id=? ORDER BY id DESC LIMIT ?",
            (task_id, int(limit)),
        ).fetchall()
    except sqlite3.Error:
        return set()
    finally:
        con.close()
    for row in rows:
        author = (row["author"] or "").strip().lower()
        if not author or author in _REVIEW_COMMENT_SKIP:
            continue
        if owner and author == owner and author not in ORCHESTRATOR_PROFILES:
            continue
        found |= builder_families(row["body"] or "")
    return found


def declared_builder_field_provenance(
    card: dict, limit: int = 20
) -> tuple[set[str], list[str], list[str]]:
    """(families, rejected raw values, provenance notes) from run `builder_family` fields.

    AUTHORIZED IMPLEMENTATION PROVENANCE ONLY (AR F3). r3 read `builder_family` from the
    newest runs of the card with no provenance filter, so a REVIEWER's own run metadata
    ("implementation proof") cleared the review it was performing -- probes.txt:23-25. A run
    contributes here only when it is not a reviewer profile, not an attestation, did not
    record the verdict under judgement, and is not an orchestrator-recorded recovery.
    """
    task_id = (card or {}).get("id")
    db = (card or {}).get("db")
    if not task_id or not db:
        return set(), [], []
    found: set[str] = set()
    rejected: list[str] = []
    notes: list[str] = []
    try:
        con = _connect(Path(db))
    except (sqlite3.Error, OSError):
        return set(), [], []
    try:
        rows = con.execute(
            "SELECT id, task_id, profile, metadata, ended_at, outcome FROM task_runs "
            "WHERE task_id=? ORDER BY id DESC LIMIT ?",
            (task_id, int(limit)),
        ).fetchall()
    except sqlite3.Error:
        return set(), [], []
    finally:
        con.close()
    for row in rows:
        profile = (row["profile"] or "").strip().lower()
        if profile in _REVIEWER_PROFILES:
            continue
        try:
            if is_attestation_run(row):
                continue
            if _records_review_verdict(row, db):
                continue
            if _orchestrator_recorded(row, db):
                continue
        except Exception:
            # Provenance that cannot be classified is not proof.
            continue
        raw = row["metadata"]
        if not raw:
            continue
        try:
            meta = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(meta, dict):
            continue
        val = meta.get("builder_family")
        for item in (val if isinstance(val, (list, tuple)) else [val]):
            if not isinstance(item, str) or not item.strip():
                continue
            fam = _declared_family(item)
            if fam:
                found.add(fam)
                notes.append(f"run {row['id']} ({profile}) declared {fam}")
            else:
                rejected.append(item.strip())
    return found, rejected, notes


def declared_builder_field(card: dict, limit: int = 20) -> set[str]:
    """Families declared in an authorized run's `builder_family` field."""
    return declared_builder_field_provenance(card, limit=limit)[0]


def machine_declared_builder_families(card: dict) -> set[str]:
    """Durable MACHINE-writable declarations on THIS card (comments + authorized run field).

    Machine records outrank body prose: the body is immutable to a worker, so it cannot be
    corrected after the fact, while these records are written by the party that actually ran.
    Reviewer-profile comments are skipped in `comment_builder_families`; reviewer-owned run
    metadata is skipped in `declared_builder_field_provenance`. Body declarations are the
    LAST fallback and are read by `authoritative_builder_families`, never here.
    """
    return comment_builder_families(card) | declared_builder_field(card)


def _declared_builder_families(card: dict) -> set[str]:
    """Declarations only: machine records, else body prose, plus named BUILDER-CARD cards."""
    machine = machine_declared_builder_families(card)
    if machine:
        found = set(machine)
    elif declared_human_builder(card.get("body") or ""):
        found = set()
    else:
        found = set(builder_families(card.get("body") or ""))
    for bid in builder_card_ids(card.get("body") or ""):
        linked = load_card(bid)
        if linked is None:
            try:
                linked, _where = load_builder_card(bid)
            except Exception:
                linked = None
        if linked is None:
            continue
        linked_machine = machine_declared_builder_families(linked)
        found |= linked_machine or builder_families(linked.get("body") or "")
    return found


def measured_builder_families(card_or_id) -> tuple[set[str], str | None]:
    """(families, gap) MEASURED from implementer lineage -- no declaration anywhere.

    This is the authoritative side of the resolver: this card's own non-reviewer runs, each
    BUILDER-CARD's measured runs, bound parents that name this artifact, and the remote build
    ledger. `measured_implementer_families(measured_only=True)` guarantees no body token,
    comment or `builder_family` field can enter it.
    """
    card = card_or_id if isinstance(card_or_id, dict) else load_card(str(card_or_id))
    if not card:
        return set(), "card not found"
    found, gap = measured_implementer_families(card["id"], measured_only=True)
    return found, gap


def authoritative_builder_families(card_or_id) -> tuple[set[str], str, str]:
    """ONE resolver for admission and the verdict: (families, source, gap).

    source == "measured": implementation lineage proved the builder. Body text, comments and
    run fields are IGNORED -- they can neither widen nor narrow a measured set, which is what
    stops a false `BUILDER: xai` body line from admitting a DeepSeek self-review (AR F2).

    source == "declared": nothing measured, so the durable machine declaration (comment /
    authorized run field) is the fallback; body prose is the last fallback. This keeps the
    r1 #2 shape (an honest builder comment lets a verified review record a verdict) without
    promoting a declaration to measured proof (AR F3).
    """
    card = card_or_id if isinstance(card_or_id, dict) else load_card(str(card_or_id))
    if not card:
        return set(), "", "card not found"
    measured, gap = measured_builder_families(card)
    if measured:
        return measured, "measured", ""
    declared = _declared_builder_families(card)
    if declared:
        return declared, "declared", gap or ""
    return set(), "", gap or ""


def admission_builder_families(card_or_id) -> tuple[set[str], str]:
    """(families, gap) ADMISSION refuses on: exactly the set the verdict refuses on (r6).

    `forbidden_families` IS the verdict refusal set: the resolver's builder families, every
    parent's implementer families, and the card's own text-forbidden families (`FORBIDDEN
    FAMILIES:` / a neither-line). r5 admitted on a narrower set, so a pin the card text
    forbids was admitted and then blocked by the plugin after the work was done. Return that
    one set; no second resolver. `gap` is still the lineage gap from
    `authoritative_builder_families`, and a forbid line never clears it.
    """
    card = card_or_id if isinstance(card_or_id, dict) else load_card(str(card_or_id))
    if not card:
        return set(), "card not found"
    _families, _source, gap = authoritative_builder_families(card)
    return set(forbidden_families(card["id"])), gap or ""


def durable_builder_families(card_or_id) -> set[str]:
    """Every durable source naming the builder, measured first (see the resolver above)."""
    return authoritative_builder_families(card_or_id)[0]


def invalid_builder_declarations(card_or_id) -> list[str]:
    """Raw `builder_family` values on this card that are not supported family identifiers."""
    card = card_or_id if isinstance(card_or_id, dict) else load_card(str(card_or_id))
    if not card:
        return []
    return declared_builder_field_provenance(card)[1]


# --- effective reviewer engine (SHA-5749, AR F4) --------------------------------------
# A review card's independence is not proven by "there is a model_override". r3 resolved the
# pin only when it parsed, and returned None (permit) for an opaque alias, a conflicting
# model/provider pair and an empty model. With no override the assignee's profile default
# decides -- and that default can BE the builder family. Both shapes must fail closed.
_PROFILE_ROOT = Path.home() / ".hermes" / "profiles"
_MAIN_CONFIG = Path.home() / ".hermes" / "config.yaml"


def _profile_config_path(assignee: str) -> Path | None:
    name = (assignee or "").strip().lower()
    root = Path(os.environ.get("RI_PROFILE_ROOT") or _PROFILE_ROOT)
    if not name or name == "default":
        return _MAIN_CONFIG if _MAIN_CONFIG.exists() else None
    path = root / name / "config.yaml"
    return path if path.exists() else None


def _profile_engine_defaults(
    assignee: str,
) -> tuple[str, str, list[tuple[str, str]], str | None]:
    """(default model, default provider, fallback pairs, problem) for an assignee profile."""
    path = _profile_config_path(assignee)
    if path is None:
        return "", "", [], f"no profile config found for {assignee!r}"
    try:
        import yaml

        cfg = yaml.safe_load(path.read_text()) or {}
    except Exception as exc:  # noqa: BLE001 - any read/parse failure is "cannot prove"
        return "", "", [], (
            f"profile config {path} is unreadable ({type(exc).__name__}: {exc})"
        )
    if not isinstance(cfg, dict):
        return "", "", [], f"profile config {path} is not a mapping"
    model_cfg = cfg.get("model") or {}
    if isinstance(model_cfg, str):
        model, provider = model_cfg.strip(), ""
    elif isinstance(model_cfg, dict):
        model = str(model_cfg.get("default") or model_cfg.get("name") or "").strip()
        provider = str(model_cfg.get("provider") or "").strip()
    else:
        model, provider = "", ""
    fallbacks: list[tuple[str, str]] = []
    for item in cfg.get("fallback_providers") or []:
        if isinstance(item, dict):
            fallbacks.append(
                (str(item.get("model") or "").strip(), str(item.get("provider") or "").strip())
            )
        else:
            # r5 (D2): a malformed entry must not silently vanish from the reachable set;
            # ("", "") fails `_engine_identity`, so admission refuses instead.
            fallbacks.append(("", ""))
    if not model and not provider:
        return "", "", fallbacks, f"profile {assignee!r} declares no default model"
    return model, provider, fallbacks, None


def _engine_identity(model: str, provider: str) -> tuple[str | None, str | None]:
    """(family, problem) for one candidate engine pair. Unproven is a problem, never a pass."""
    m = (model or "").strip()
    p = (provider or "").strip().lower()
    mf = model_family(m) if m else None
    pf = PROVIDER_FAMILY.get(p) if p else None
    if m and not mf:
        return None, f"model {m!r} does not resolve to a known family"
    if mf and pf and mf != pf:
        return None, f"model {m!r} ({mf}) contradicts provider {provider!r} ({pf})"
    fam = mf or pf
    if not fam:
        return None, "no model or direct provider resolves a family"
    if fam not in SUPPORTED_FAMILIES:
        return None, f"family {fam!r} is not supported"
    return fam, None


def effective_reviewer_families(
    assignee: str, model: str = "", provider: str = ""
) -> tuple[set[str], str | None]:
    """Every family the review card's engine can actually be served on, or a named problem.

    An explicit override is resolved strictly AND the profile's fallback chain is resolved
    too: a 402 on the pin has already landed a review on an unplanned family once, so a
    fallback that reaches the builder's family is not independent either (AR F4).
    """
    reachable: set[str] = set()
    if (model or "").strip():
        fam, problem = _engine_identity(model, provider)
        if problem:
            return set(), f"the card's model override cannot be resolved ({problem})"
        reachable.add(fam)
        # SHA-5749 r5 (D2): the parsed fallback chain is resolved even when the profile config
        # EXISTS but declares no default model (cfg_problem is then "declares no default
        # model", and r4 skipped the chain). A profile with no readable config at all yields
        # no fallbacks, so an explicit pin on it still proceeds exactly as before.
        _dm, _dp, fallbacks, _cfg_problem = _profile_engine_defaults(assignee)
        for fmodel, fprovider in fallbacks:
            ffam, fproblem = _engine_identity(fmodel, fprovider)
            if fproblem:
                return set(), (
                    f"fallback engine {fmodel!r}/{fprovider!r} cannot be resolved ({fproblem})"
                )
            reachable.add(ffam)
        return reachable, None
    default_model, default_provider, fallbacks, problem = _profile_engine_defaults(assignee)
    if problem:
        return set(), f"there is no model override and {problem}"
    fam, problem = _engine_identity(default_model, default_provider)
    if problem:
        return set(), f"the profile default engine cannot be resolved ({problem})"
    reachable.add(fam)
    for fmodel, fprovider in fallbacks:
        ffam, fproblem = _engine_identity(fmodel, fprovider)
        if fproblem:
            return set(), (
                f"fallback engine {fmodel!r}/{fprovider!r} cannot be resolved ({fproblem})"
            )
        reachable.add(ffam)
    return reachable, None


def review_claim_refusal(
    task_id: str,
    db: str | None = None,
    *,
    title: str = "",
    body: str = "",
    assignee: str = "",
    model: str = "",
    provider: str = "",
) -> str | None:
    """Claim-time (dispatch admission) refusal for a review card, or None.

    Refuses, BEFORE any review work, when:
      1. the builder cannot be named durably (the verdict gate would dead-end the card);
      2. a machine declaration is not a supported family (an opaque value is not proof);
      3. the reviewer engine cannot be resolved (opaque alias, conflicting model/provider,
         no override and an unresolvable/no default);
      4. any reachable reviewer family (pin or fallback) equals the builder family.
    """
    reviewer_owned = (assignee or "").strip().lower() in _REVIEWER_PROFILES
    if not reviewer_owned and not is_review_title(title):
        return None
    card = {
        "id": task_id,
        "db": str(db) if db else "",
        "title": title,
        "body": body,
        "assignee": assignee,
    }
    if db:
        try:
            loaded = _load_card_in(Path(db), task_id)
        except Exception:
            loaded = None
        if loaded:
            card = loaded
    prev = os.environ.get("RI_BOARD_DBS")
    if db:
        os.environ["RI_BOARD_DBS"] = str(db)
    try:
        # Lineage = who built it (resolver + every parent's implementer families). A
        # `FORBIDDEN FAMILIES:` line is not a builder, so it must not satisfy the
        # "durable builder" check below; it only widens what admission refuses on.
        lineage, _source, gap = authoritative_builder_families(card)
        lineage = set(lineage)
        if card.get("db"):
            for parent_id in _parent_ids(card["db"], card["id"]):
                lineage |= _ancestor_contribution(parent_id)
        # The verdict's own refusal set (builder lineage + text-forbidden), not rebuilt here.
        refused = set(forbidden_families(task_id))
        rejected = invalid_builder_declarations(card)
    finally:
        if prev is None:
            os.environ.pop("RI_BOARD_DBS", None)
        else:
            os.environ["RI_BOARD_DBS"] = prev
    if rejected:
        return (
            "REVIEW-INDEPENDENCE: the builder declaration on this review card is not a "
            "supported family (%s). An unrecognised value is not builder evidence, so the "
            "review's independence cannot be proven. Use a family the fleet resolver knows "
            "(deepseek / xai / openai / anthropic / minimax / moonshot / google / zai)."
            % ", ".join(sorted(set(rejected)))
        )
    if not lineage:
        detail = f" ({gap})" if gap else ""
        return (
            "REVIEW-INDEPENDENCE: no durable builder identifier on this review card. "
            "The verdict gate cannot name the builder, so a completed review would be "
            "refused after the work is done. Before re-dispatch, add `BUILDER: <family>` "
            "as a task comment, set `builder_family` in a builder run's metadata, or add "
            "`BUILDER-CARD: <task-id>` to the body." + detail
        )
    if gap:
        # r5 (D1): an unresolved lineage gap is a refusal even when a declared set exists.
        # A declaration is fallback-only; with an unbound parent whose builds are unmeasured
        # the declared set can be false, and the verdict would dead-end on the parent.
        return (
            "REVIEW-INDEPENDENCE: the builder lineage of this review card is unresolved (%s). "
            "A declared builder (%s) cannot clear it. Before re-dispatch, make the parent "
            "name this card's artifact (same PR/head), add `BUILDER-CARD: <task-id>` pointing "
            "at the measured build, or unlink the unrelated parent."
            % (gap, ", ".join(sorted(lineage)))
        )
    reachable, problem = effective_reviewer_families(assignee, model, provider)
    if problem:
        return (
            "REVIEW-INDEPENDENCE: cannot prove the reviewer engine on this review card: "
            "%s. Refusing to spawn a review whose independence cannot be proven. Pin a "
            "reviewer family explicitly (grok-4.7 / gpt-6.1-sol / minimax) or fix the "
            "profile's default/fallback engine." % problem
        )
    hit = reachable & refused
    if hit:
        return (
            "REVIEW-INDEPENDENCE: reviewer engine resolves to family %s (`%s` / `%s`), "
            "which is a builder family (or a family the card text forbids) that the verdict "
            "gate refuses for this card (%s). Refusing to spawn a "
            "same-family self-review. Pin a different family (grok-4.7 / gpt-6.1-sol / "
            "minimax) or clear the model override."
            % (
                ", ".join(sorted(hit)),
                (model or "").strip() or "<profile default>",
                (provider or "").strip() or "<profile default>",
                ", ".join(sorted(refused)),
            )
        )
    return None


_FORBID_FAMILIES_RE = re.compile(r"\bFORBIDDEN[ \t]+FAMILIES[ \t]*:[ \t]*([^\n]*)", re.I)
_FORBID_RE = re.compile(r"\bFORBID[ \t]*:[ \t]*([^\n]*)")
# "the reviewer must be neither anthropic nor deepseek" / "neither a, b nor c" on a line about review.
_NEITHER_RE = re.compile(
    r"\breview\w*[^\n]{0,80}?\bneither\s+(?P<first>[^\n]{1,120}?)\s+nor\s+(?P<last>[A-Za-z0-9_.:\-/]+)",
    re.I,
)
_LIST_SPLIT_RE = re.compile(r"[,;/&]|\band\b", re.I)


def _family_list(text: str) -> set[str]:
    """Families in a comma list whose items may carry (parenthetical notes)."""
    found: set[str] = set()
    for item in _LIST_SPLIT_RE.split(re.sub(r"\([^)]*\)", "", text or "")):
        words = item.split()
        fam = _token_family(words[0]) if words else None
        if fam:
            found.add(fam)
    return found


def card_text_forbidden(body: str) -> set[str]:
    """Families a card's own text forbids for its reviewer.

    Reads `FORBIDDEN FAMILIES: a (note), b (note)`, `FORBID: a`, and "the reviewer must be
    neither a nor b". The single shared parser: rate-limit-failover.py calls this, do not
    copy it (t_92ad096d; 11-24 the failover and the guard each missed a different phrasing).
    """
    found: set[str] = set()
    body = _strip_fenced(body or "")
    for rx in (_FORBID_FAMILIES_RE, _FORBID_RE):
        for match in rx.finditer(body):
            found |= _family_list(match.group(1))
    for match in _NEITHER_RE.finditer(body):
        found |= _family_list(f"{match.group('first')}, {match.group('last')}")
    return found


def builder_card_ids(body: str) -> list[str]:
    """Task ids named by a BUILDER-CARD line in the card body.

    tasks has no metadata column on this board, so the body is the only
    place a builder-card pointer can live. Tokens are kept verbatim,
    including ids that are not t_ + 8 hex (the phantom control is
    ``t_doesnotexist``). Fenced regions are ignored, like declarations.
    """
    seen: list[str] = []
    for tok in _BUILDER_CARD_RE.findall(_strip_fenced(body or "")):
        tok = tok.strip().rstrip(".,;:)]}")
        if tok and tok not in seen:
            seen.append(tok)
    return seen


_PR_RE = re.compile(r"(?:\bpull/|\bPR\s*#?\s*|#)(\d{1,7})\b", re.I)
_SHA_RE = re.compile(r"\b[0-9a-f]{7,40}\b", re.I)


def _artifact(card: dict) -> tuple[set[str], set[str]]:
    """(PR numbers, head shas) named by the card's own title and body."""
    text = f"{card.get('title') or ''}\n{card.get('body') or ''}"
    shas = {m.lower() for m in _SHA_RE.findall(text) if re.search(r"[a-f]", m, re.I)}
    return set(_PR_RE.findall(text)), shas


def names_same_artifact(review: dict, other: dict) -> bool:
    """True when both cards name the same PR number or the same head sha (7+ hex prefix).

    A review card that names no artifact binds nothing: that is "unprovable", not a bypass.
    """
    prs_a, shas_a = _artifact(review)
    prs_b, shas_b = _artifact(other)
    if prs_a & prs_b:
        return True
    return any(a.startswith(b) or b.startswith(a) for a in shas_a for b in shas_b)


def artifact_conflict(review: dict, other: dict) -> bool:
    """True only on a positive, explicit mismatch between the two cards' claims.

    Both cards name PR numbers (and none match), or both name head shas (and none
    prefix-match). Absence of an identifier on either side is NOT a conflict: a
    resolved card with a measurable family is sufficient trust (t_6b917563 §6).
    """
    if names_same_artifact(review, other):
        return False
    prs_a, shas_a = _artifact(review)
    prs_b, shas_b = _artifact(other)
    return bool(prs_a and prs_b) or bool(shas_a and shas_b)


def review_binds_nothing(review: dict, other: dict) -> bool:
    """True when the builder card names an artifact but the review names none.

    A review naming no PR/head cannot be tied to what the builder produced, so its
    verdict binds to nothing (t_6b917563 s8a). Both sides naming nothing is NOT this
    case: a resolved builder card with a measurable family is still trusted (s6).
    """
    prs_a, shas_a = _artifact(review)
    prs_b, shas_b = _artifact(other)
    return not (prs_a or shas_a) and bool(prs_b or shas_b)


# t_27f0c690: metadata keys under which a builder card DECLARES the artifact it
# delivered. ONLY these are read - prose keys (retry_notes, residual_risk, ...)
# name other PRs and must never bind the artifact.
_ARTIFACT_META_KEYS = frozenset({
    "published_pr", "artifact", "artifacts", "pr", "prs", "pull_request",
    "head", "heads", "head_sha", "sha", "shas", "commit", "commits",
})


def _meta_artifact_text(obj) -> str:
    """The strings under an artifact-declaring metadata key, at any depth."""
    parts: list[str] = []

    def walk(node, inside: bool) -> None:
        if isinstance(node, dict):
            for key, sub in node.items():
                walk(sub, inside or (isinstance(key, str)
                                     and key.strip().lower() in _ARTIFACT_META_KEYS))
        elif isinstance(node, (list, tuple)):
            for sub in node:
                walk(sub, inside)
        elif inside and isinstance(node, (str, int, float)) and not isinstance(node, bool):
            parts.append(str(node))

    walk(obj, False)
    return "\n".join(parts)


def _declared_artifact(card: dict) -> tuple[set[str], set[str]]:
    """(PR numbers, head shas) a builder card NAMES as its artifact.

    Its own title and body (``_artifact``), plus the artifact-declaring keys of its
    own run metadata. A builder card is created BEFORE its PR exists, so its body
    cannot carry the PR URL at creation time; the completion metadata is written by
    the same card's own kanban_complete and is on the same board when the gate runs.
    Demanding the body alone made the requirement unmeetable without a post-hoc hand
    edit (t_1676ad1e / t_d5770344, merging PR #4188).
    """
    prs, shas = _artifact(card)
    db, task_id = card.get("db"), card.get("id")
    if not db or not task_id:
        return prs, shas
    chunks: list[str] = []
    try:
        runs = _runs(db, task_id)
    except Exception:  # pragma: no cover - a missing db reads as "names nothing"
        runs = []
    for run in runs:
        try:
            raw = run["metadata"]
        except (IndexError, KeyError):
            continue
        data = _payload(raw)
        if data:
            chunks.append(_meta_artifact_text(data))
    text = "\n".join(chunks)
    if text:
        prs |= set(_PR_RE.findall(text))
        shas |= {m.lower() for m in _SHA_RE.findall(text) if re.search(r"[a-f]", m, re.I)}
    return prs, shas


def _declared_heads(card: dict) -> set[str]:
    """The heads a builder card DECLARES as its artifact - and only those.

    Two channels, and only two: (a) the artifact-declaring keys of its own run metadata,
    the channel ``_declared_artifact`` reads and the only one that works for a card
    created before its PR existed (t_27f0c690); and (b) the heads its own CITATION
    GRAMMAR credits - a head read back off the end of a same-line ``PR #n ... <sha>``
    match, or a ``GRADED:`` line (``_citation_heads``).

    Every other 40-hex token in the body is prose: a base pin, a superseded head, a
    quoted log line, an older PR's head. Reading those as "the artifact" is what let a
    review satisfy the head comparison by naming a head the builder card had explicitly
    superseded, and what let a PR number in the builder's body stand in for a head the
    builder never declared (t_e13bc52b F2/F1). The grammar is the one BOTH sides are
    read with, so a builder that writes its own head on its own PR line still declares
    it; what this closes is the asymmetry where the builder's prose counted while the
    review's did not.
    """
    heads = set(_citation_heads(card))
    db, task_id = card.get("db"), card.get("id")
    if not db or not task_id:
        return heads
    try:
        runs = _runs(db, task_id)
    except Exception:  # pragma: no cover - a missing db reads as "declares no head"
        runs = []
    for run in runs:
        try:
            raw = run["metadata"]
        except (IndexError, KeyError):
            continue
        data = _payload(raw)
        if data:
            text = _meta_artifact_text(data)
            heads |= {m.lower() for m in _SHA_RE.findall(text)
                      if re.search(r"[a-f]", m, re.I)}
    return heads


def _heads_overlap(one: set, other: set) -> bool:
    """A shared head, by 7+ hex prefix, so a 7-char citation matches its 40-char head."""
    return any(a.startswith(b) or b.startswith(a) for a in one for b in other)


def _pointer_fault_kind(review: dict, builder: dict) -> str:
    """WHICH comparison refuses this BUILDER-CARD pointer, or ``""`` when it binds.

    The comparison is the one ``declared_artifact_conflict`` always made; the head set
    it compares against is now the builder card's DECLARED heads (``_declared_heads``),
    falling back to the shas it names anywhere only when it declares no head through
    either declared channel - so a card that declares nothing is judged exactly as the
    base pin judged it, and a card that does declare is the artifact, with only its own
    head counting as the artifact's identity.

    Naming the branch is the point (t_e13bc52b F4): ``wrong`` refused through the
    identical predicate, the identical message and the identical exit code as
    ``no_sha``/``fence``/``prose``/``split``/``title_only``, so the evidence could not
    say which check fired and a later refactor could have made it fire for the wrong
    reason.
    """
    prs_a, shas_a = _artifact(review)
    prs_b, shas_b = _declared_artifact(builder)
    heads_b = _declared_heads(builder) or shas_b
    cited = _citation_heads(review)
    if heads_b and (prs_a & prs_b) and not _heads_overlap(cited, heads_b):
        return "head-mismatch" if cited else "no-head-on-the-pr-line"
    if prs_a & prs_b:
        return ""
    # t_3fc5ca10: the review-side head set for THIS bind is the heads the review
    # CREDITS, whenever the review makes an artifact claim of its own - it names a PR
    # number, or its own citation grammar credits a head. Reading every 40-hex in its
    # prose (``shas_a``) let a review that cited ``PR #4182 @ <a head this card never
    # declared>`` clear the tooth by merely quoting the declared head somewhere else in
    # its body, with the PR sets disjoint (two independent ARs measured rc 0 through the
    # real CLI). The grammar is the one BOTH sides are read with (t_e13bc52b): a head
    # the review did not credit is not a citation of the artifact. Where the review
    # claims nothing at all - no PR number and no credited head - there is no competing
    # claim for its prose to contradict and its own identifiers still bind, which is the
    # base pin's same-sha rule and is what keeps t_0ad6ce2c (a re-homed review citing a
    # bare local commit, cited=[] shas={'302141d0a1...'}) at rc 0.
    bindable = cited if (prs_a or cited) else shas_a
    if _heads_overlap(bindable, heads_b):
        return ""
    if bool(prs_a and prs_b) or bool(shas_a and shas_b):
        return "different-artifact"
    return ""


def declared_artifact_conflict(review: dict, builder: dict) -> bool:
    """``artifact_conflict`` for the BUILDER-CARD pointer, metadata included.

    The tooth is unchanged: two cards that positively name different artifacts still
    refuse, because only the builder's DECLARED identifiers were widened, never the
    comparison (t_6b917563 s6).

    The HEAD is the artifact, so a shared PR number never clears a head mismatch and
    never substitutes for one (t_9e415fbf). When the review names a PR the builder card
    declares - the PR overlap itself - and that card DECLARES a head, the review must
    credit one of the card's declared heads on the PR's own line: a head the citation
    grammar never credited (fenced, in prose, on the next line, or absent) is not a
    citation of the artifact, and a cited head that is not the card's declared head is a
    mismatch however well the PR numbers agree. Heads the card merely MENTIONS in prose
    are not its artifact either (t_e13bc52b F2). A review the PR overlap does not apply
    to - one that names no PR at all, or a different PR - is judged by the comparison
    below exactly as before, so this tooth cannot widen it (measured: t_0ad6ce2c, rc 0
    on the base pin, on the pre-image 14b1374d and here).
    """
    return bool(_pointer_fault_kind(review, builder))


def declared_review_binds_nothing(review: dict, builder: dict) -> bool:
    """``review_binds_nothing`` for the BUILDER-CARD pointer, metadata included."""
    prs_a, shas_a = _artifact(review)
    prs_b, shas_b = _declared_artifact(builder)
    return not (prs_a or shas_a) and bool(prs_b or shas_b)


def builder_pointer_fault_kind(review: dict, builder: dict) -> str:
    """Which check refuses this pointer, or ``""`` when it binds.

    ``names_same_artifact`` is deliberately NOT consulted any more (t_e13bc52b F1): it
    treats a shared PR NUMBER as the same artifact, and it reads that number out of the
    builder card's BODY, so for every builder card whose body names the PR - 27 of the
    45 resolvable pointer reviews on the board when this was written - it returned False
    on this function's first line and the head comparison was never reached. The tooth
    was unreachable for 60% of real reviews. A PR number NAMES an artifact; the head IS
    it, so the same number on both sides no longer clears a head the review never
    credited. The comparison underneath is unchanged, and still binds on a shared head
    or on a card that declares nothing.
    """
    kind = _pointer_fault_kind(review, builder)
    if kind:
        return kind
    if declared_review_binds_nothing(review, builder):
        return "review-binds-nothing"
    return ""


def builder_pointer_fault(review: dict, builder: dict) -> bool:
    """True when a resolved BUILDER-CARD does not name the review's artifact.

    A pointer whose card DECLARES the artifact the review credits binds; a pointer whose
    card positively names a different artifact, or credits no head of one the card
    declares, refuses.
    """
    return bool(builder_pointer_fault_kind(review, builder))


def _pointer_fault_reason(bid: str, kind: str, review: dict, builder: dict) -> str:
    """One pointer refusal: the pinned sentence, plus WHICH check fired (F4)."""
    head = f"builder unknown: BUILDER-CARD {bid} does not name this artifact"
    declared = sorted(_declared_heads(builder) or _declared_artifact(builder)[1])
    shown = ", ".join(h[:12] for h in declared[:3]) or "none"
    if kind == "head-mismatch":
        cited = sorted(_citation_heads(review))
        return (f"{head}: the review credits head {cited[0][:12]} on the PR's own line, "
                f"which is not a head this card declares ({shown})")
    if kind == "no-head-on-the-pr-line":
        return (f"{head}: the review names the card's PR but credits no head on the "
                f"PR's own line (card declares {shown})")
    if kind == "different-artifact":
        return (f"{head}: the two cards positively name different artifacts "
                f"(review names {sorted(_artifact(review)[0])}, "
                f"card declares {sorted(_declared_artifact(builder)[0])})")
    return f"{head}: the review names no PR and no head while the card declares {shown}"


def _bound_parents(card: dict) -> tuple[list[str], list[str]]:
    """(trusted, untrusted) parent ids of a card.

    Untrusted = phantom (does not resolve) or positively contradicting the card's
    PR/head claim. Parents that resolve and name no conflicting artifact are trusted.
    """
    bound: list[str] = []
    unbound: list[str] = []
    for pid in _parent_ids(card["db"], card["id"]):
        other = load_card(pid)
        (bound if other and not artifact_conflict(card, other) else unbound).append(pid)
    return bound, unbound


# --- F8 trust anchor: the board allowlist is a CODE CONSTANT (t_6462e418, mechanism from t_5cc8f7d3 bundle-r3) ---
# At uid 501 a worker can write an env var, a glob target, a state file, a sealed byte copy and
# the `uchg` flag alike, so none of those can anchor trust. `--merge-check` therefore opens ONLY
# the boards named here; a card that resolves anywhere else is never read. Adding a board is a
# code change plus a reseal, which is an operator action. Tests monkeypatch this attribute
# in-process; there is deliberately no environment route to it.
ORCHESTRATOR_PROFILES = frozenset({"default", "scooby", "dashboard"})
GATE_BOARD_ALLOWLIST: tuple[tuple[str, str], ...] = (
    # SHA-5777: the DEFAULT board is the home-root db, not a board directory. Hermes splits
    # the two layouts itself -- "default board at <home>/kanban.db and named boards at
    # <home>/kanban/boards/<slug>/kanban.db" (hermes_cli/kanban_db_workspace.py:121) -- and
    # the dispatcher puts almost every card on the default board. It was missing from this
    # constant, so a card that lived there resolved to no board at all and `--merge-check`
    # answered rc 15 (`not on an allowlisted board`) on EVERY call, for a bookkeeping
    # reason, never on evidence: measured on scooby 2026-12-02 twice in one hour
    # (t_9f97aa4c, t_ef2244d1) and on pi 2026-12-04 (root-db card t_0fd4ed7f). Naming the
    # default board here is the smaller of the two remedies the card allowed; re-homing the
    # card is the other and needs no code. Adding a board is STILL a code change plus a
    # reseal -- this entry is a constant, not a discovery.
    ("default", str(Path.home() / ".hermes" / "kanban.db")),
    ("bank-readiness", str(Path.home() / ".hermes" / "kanban" / "boards" / "bank-readiness" / "kanban.db")),
)
# Report-only: directories counted for the legacy "(non-allowlisted board ...)" refusal tail.
_BOARD_SCAN_ROOT = Path.home() / ".hermes" / "kanban" / "boards"
# True only while merge_check() runs. The verdict-recording plugin and the claim warning call
# load_card() for the worker's own board (HERMES_KANBAN_DB, any board) and keep that behaviour;
# the merge gate must not.
_GATE_MODE = False


def gate_allowlist() -> tuple[bool, list[dict]]:
    """(trusted, entries) from the CODE-CONSTANT allowlist. Never a file, glob or env var."""
    entries: list[dict] = []
    try:
        allowed = GATE_BOARD_ALLOWLIST
    except Exception:
        return False, []
    for item in allowed:
        try:
            slug, db = item
            db_path = Path(db)
            if not db_path.exists():
                continue
            entries.append({"slug": str(slug), "db": db_path})
        except Exception:
            continue
    return True, entries


def non_allowlisted_slugs() -> list[str]:
    """Boards present on disk but absent from the allowlist (refusal tail, report only)."""
    verified = set()
    for e in gate_allowlist()[1]:
        try:
            verified.add(os.path.realpath(e["db"]))
        except OSError:
            pass
    try:
        slugs = sorted(q.parent.name for q in _BOARD_SCAN_ROOT.glob("*/kanban.db") if q.exists())
    except OSError:
        return []
    return [s for s in slugs if os.path.realpath(_BOARD_SCAN_ROOT / s / "kanban.db") not in verified]


def gate_board_slugs() -> list[str]:
    """Slug of every allowlisted board that exists, in allowlist order (report only)."""
    return [e["slug"] for e in gate_allowlist()[1]]


def card_board_on_disk(task_id: str) -> tuple[str, Path] | None:
    """Read-only: (board label, db) of the live db that holds this card, or None.

    REPORT ONLY, and reached only AFTER `merge_check()` has already decided to refuse. It
    names the board in the rc-15 sentence; it never adds a board to what the gate opens.
    `load_card()` is untouched, so F8 is unchanged: a card that resolves nowhere else is
    still refused, and the decision is still made from GATE_BOARD_ALLOWLIST alone.
    """
    for label, db in builder_lookup_dbs():
        try:
            if _load_card_in(db, task_id) is not None:
                # The home-root db IS the default board (hermes_cli/kanban_db_workspace.py),
                # so it is named the way a human sees it on the board, not as "root".
                return ("default" if label == "root" else label), db
        except (sqlite3.Error, OSError):
            continue
    return None


def not_on_allowlisted_board(task_id: str) -> str:
    """The rc-15 sentence: the board this card lives on, and the remedy that opens it.

    One sentence a human can act on. The remedy is the documented one -- re-home the AR
    card onto an allowlisted board -- with the code-constant escape hatch named for the
    operator (adding a board is a code change plus a reseal, never an env var or a file).
    """
    allowed = gate_board_slugs()
    remedy = (
        "re-home the AR card onto the allowlisted board '%s', or add its board to "
        "GATE_BOARD_ALLOWLIST in review_independence.py (a code change plus a reseal, which "
        "is an operator action)" % (allowed[0] if allowed else "<allowlisted board>")
    )
    found = card_board_on_disk(task_id)
    if found is None:
        return (
            f"REFUSED: card {task_id} is not on an allowlisted gate board -- it resolves on no "
            f"live local board db, so nothing names it; {remedy}."
        )
    label, db = found
    return (
        f"REFUSED: card {task_id} is not on an allowlisted gate board -- it lives on board "
        f"'{label}' ({db}); {remedy}."
    )


def board_dbs() -> list[Path]:
    if _GATE_MODE:
        return [e["db"] for e in gate_allowlist()[1]]
    extra = os.environ.get("RI_BOARD_DBS")
    if extra:
        return [Path(p) for p in extra.split(":") if p]
    found = sorted(Path.home().glob(".hermes/kanban/boards/*/kanban.db"))
    env_db = os.environ.get("HERMES_KANBAN_DB")
    if env_db:
        pinned = Path(env_db)
        found = [pinned] + [p for p in found if p != pinned]
    return found


def _connect(db: Path) -> sqlite3.Connection:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _load_card_in(db: Path, task_id: str) -> dict | None:
    """One db's row for this task in load_card()'s shape, or None. Always read-only."""
    if not db.exists():
        return None
    con = _connect(db)
    try:
        cols = {row["name"] for row in con.execute("PRAGMA table_info(tasks)")}
        status_sql = "status" if "status" in cols else "'' AS status"
        row = con.execute(
            f"SELECT id, title, body, assignee, {status_sql} FROM tasks WHERE id=?",
            (task_id,),
        ).fetchone()
    finally:
        con.close()
    if not row:
        return None
    return {
        "id": row["id"],
        "title": row["title"] or "",
        "body": row["body"] or "",
        "assignee": row["assignee"] or "",
        "status": row["status"] or "",
        "db": str(db),
    }


def load_card(task_id: str) -> dict | None:
    for db in board_dbs():
        card = _load_card_in(db, task_id)
        if card is not None:
            return card
    return None


# --- cross-board BUILDER-CARD resolution (t_6a8403da) --------------------------------
# A root-DB card can never receive a verdict (the gate reads GATE_BOARD_ALLOWLIST only),
# so an AR card is RE-HOMED onto an allowlisted board while the card that BUILT the
# artifact stays archived where it was built -- `~/.hermes/kanban.db`, which is not a
# board directory at all. load_card() then read the re-homed card's `BUILDER-CARD:` line
# as "nonexistent task", so the gate refused for a bookkeeping reason rather than an
# evidence reason and an honest verdict could not be filed: the guard was defeatable by
# where a card happened to live.
#
# The fallback below is SCOPED TO BUILDER-CARD RESOLUTION. It does not widen load_card():
# the card UNDER REVIEW is still resolved through GATE_BOARD_ALLOWLIST alone, and a card
# that resolves nowhere else is still "not on an allowlisted board" (F8 unchanged). Every
# read goes through _connect()'s `mode=ro` URI, so the other board is opened read-only and
# nothing from it is imported, copied or written. Trust note: a local board file was never
# author-protected from a uid-501 worker (a forged card could already be written ONTO the
# allowlisted board), so this widens WHICH local db may name the builder, not who can
# author one; the allowlist's own guarantee -- that the gate cannot be pointed at an
# arbitrary card as the card under review -- is untouched.
_ROOT_KANBAN_DB = Path.home() / ".hermes" / "kanban.db"


def builder_lookup_dbs() -> list[tuple[str, Path]]:
    """(label, db) of the read-only set a BUILDER-CARD may be resolved in, root first.

    Root (``~/.hermes/kanban.db``) is labelled ``root`` -- the name the verdict prints --
    then every board directory under ``_BOARD_SCAN_ROOT``, labelled by its slug. This is
    deliberately NOT merged into ``board_dbs()``: it is a measurement/report path only.
    """
    out: list[tuple[str, Path]] = []
    try:
        if _ROOT_KANBAN_DB.exists():
            out.append(("root", _ROOT_KANBAN_DB))
    except OSError:
        pass
    try:
        for db in sorted(_BOARD_SCAN_ROOT.glob("*/kanban.db")):
            if db.exists():
                out.append((db.parent.name, db))
    except OSError:
        pass
    return out


def board_label(db: str) -> str:
    """Provenance name of a card's db: ``root``, else its board slug, else the raw path."""
    try:
        path = Path(db)
        if os.path.realpath(path) == os.path.realpath(_ROOT_KANBAN_DB):
            return "root"
        if path.parent.parent == _BOARD_SCAN_ROOT:
            return path.parent.name
    except (OSError, ValueError):
        pass
    return str(db)


def load_builder_card(task_id: str) -> tuple[dict | None, str]:
    """Resolve a BUILDER-CARD on the allowlist first, then read-only anywhere else.

    Returns (card, where). ``where`` is "" when nothing resolved and otherwise the
    provenance label the verdict must record (``root`` or a board slug). Fail-closed is
    unchanged: an id that resolves in NO db is still (None, "") and keeps the caller's
    existing refusal byte for byte.
    """
    card = load_card(task_id)
    if card is not None:
        return card, board_label(card["db"])
    for label, db in builder_lookup_dbs():
        card = _load_card_in(db, task_id)
        if card is not None:
            return card, label
    return None, ""


def _runs(db: str, task_id: str) -> list[sqlite3.Row]:
    con = _connect(Path(db))
    try:
        return list(con.execute(
            "SELECT id, profile, metadata, ended_at, outcome FROM task_runs WHERE task_id=?",
            (task_id,),
        ))
    finally:
        con.close()


def _parent_ids(db: str, task_id: str) -> list[str]:
    con = _connect(Path(db))
    try:
        return [r["parent_id"] for r in con.execute(
            "SELECT parent_id FROM task_links WHERE child_id=?",
            (task_id,),
        )]
    finally:
        con.close()


def _payload(raw) -> dict:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _events(db: str, task_id: str, kinds: tuple[str, ...]) -> list[sqlite3.Row]:
    if not kinds:
        return []
    placeholders = ",".join("?" for _ in kinds)
    try:
        con = _connect(Path(db))
    except sqlite3.Error:
        return []
    try:
        return list(con.execute(
            f"SELECT id, run_id, kind, payload FROM task_events "
            f"WHERE task_id=? AND kind IN ({placeholders}) ORDER BY id",
            (task_id, *kinds),
        ))
    except sqlite3.Error:
        return []
    finally:
        con.close()


def _owner_session(db: str, run_id) -> str:
    if not db or run_id is None:
        return ""
    try:
        con = _connect(Path(db))
    except sqlite3.Error:
        return ""
    try:
        row = con.execute(
            "SELECT payload FROM task_events WHERE run_id=? AND kind='owner_admitted' "
            "ORDER BY id DESC LIMIT 1",
            (run_id,),
        ).fetchone()
    except sqlite3.Error:
        return ""
    finally:
        con.close()
    if not row:
        return ""
    return str(_payload(row["payload"]).get("session_id") or "").strip()


def lookup_served_pairs(profile: str, session_id: str) -> set[tuple[str, str]]:
    """agent.log pairs for one session. Same parser as engine-truth.served."""
    if not profile or not session_id:
        return set()
    return set(_engine_truth().served(profile, session_id))


def _profiles_for(card: dict, run: sqlite3.Row) -> list[str]:
    # The session lives under the profile that RAN. Look that up first.
    # The card's present assignee stays as a fallback for a run recorded
    # under the assignee (t_2031961a: sealed exits 17 only because that
    # lookup resolves). Stopping at the first profile that returns pairs
    # is unchanged, so a reviewer assignee no longer hides a builder session.
    profiles = []
    if run["profile"]:
        profiles.append(run["profile"])
    assignee = (card.get("assignee") or "").strip()
    if assignee and assignee not in profiles:
        profiles.append(assignee)
    return profiles


def _families_of_run(card: dict, run: sqlite3.Row) -> set[str]:
    # Only the session this run owns; never engine-truth's time-window resolve_sid.
    return _families_for_session(card, run, _run_owned_session(card, run))


def _families_for_session(card: dict, run: sqlite3.Row, sid: str) -> set[str]:
    """Families served by one session, looked up under every profile this run could sit in."""
    if not sid:
        return set()
    found: set[str] = set()
    for profile in _profiles_for(card, run):
        for model, provider in lookup_served_pairs(profile, sid):
            fam = provider_family(model, provider)
            if fam:
                found.add(fam)
        if found:
            break
    return found


def _owner_admitted_sessions(card: dict, task_id: str) -> set[str]:
    """Session ids the card itself recorded as the worker that claimed it.

    An orchestrator-recorded verdict may only name one of these. A session that
    never appears in an owner_admitted payload was not this card's reviewer.
    """
    found: set[str] = set()
    con = _connect(card["db"])
    try:
        rows = con.execute(
            "SELECT payload FROM task_events WHERE task_id=? AND kind='owner_admitted'",
            (task_id,),
        ).fetchall()
    finally:
        con.close()
    for row in rows:
        try:
            payload = json.loads(row["payload"] or "{}")
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        sid = payload.get("session_id")
        if _looks_like_sid(sid):
            found.add(str(sid).strip())
    return found


def _reviewer_metadata(run: sqlite3.Row) -> dict | None:
    """Completion metadata of an Accepted recovery, or None if it is not that shape.

    Doctrine (verdict-binding-and-ancestry.md) lets the orchestrator record a
    verdict the reviewer profile could not transition itself. The three keys are
    required together; a partial declaration is not a recovery.
    """
    try:
        meta = json.loads(run["metadata"] or "{}")
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(meta, dict):
        return None
    sid = meta.get("reviewer_session_id")
    engine = meta.get("reviewer_engine")
    family = meta.get("reviewer_family")
    if not (_looks_like_sid(sid) and isinstance(engine, str) and engine.strip()
            and isinstance(family, str) and family.strip()):
        return None
    return {
        "reviewer_session_id": str(sid).strip(),
        "reviewer_engine": engine.strip(),
        "reviewer_family": family.strip(),
    }


def _orchestrator_recorded(run: sqlite3.Row, db: str) -> bool:
    """True when this run IS the orchestrator's Accepted-recovery recording, not a worker run.

    Identified by METADATA, never by run profile. ``kanban_complete`` records the run
    under the card's ASSIGNEE profile, not the caller's, so on a reviewer-owned card the
    orchestrator's recording carries profile=<reviewer profile> and a profile test cannot
    tell it apart from the reviewer's own run (measured 11-15: t_b385a6c8 run 11263 =
    profile redcell / completed, its reviewer's run 11262 = profile redcell / blocked, and
    the recovery stayed invisible -> exit 18 forever).

    The shape is: outcome=completed, the three recovery keys declared together, no
    worker_session_id, and no owner_admitted session bound to this run (a dispatched run
    always has one).
    """
    if (run["outcome"] or "") != "completed":
        return False
    if not _reviewer_metadata(run):
        return False
    meta = _payload(run["metadata"])
    if str(meta.get("worker_session_id") or meta.get("session_id") or "").strip():
        return False
    return not _owner_session(db, run["id"])


def _orchestrator_recorded_families(card: dict, task_id: str, run: sqlite3.Row) -> set[str]:
    """Family of a doctrine-sanctioned orchestrator-recorded verdict, or empty.

    Honoured only when both hold, otherwise the run contributes nothing and the gate
    keeps failing closed:
      (a) reviewer_session_id appears in this card's owner_admitted payload
      (b) engine-truth resolves that session to the declared engine and family
      (c) the declared family differs from the builder family

    (c) is enforced by the gate itself, not here: the returned family is unioned into
    ``served``, and ``refuse_reason`` refuses ``served & forbidden`` - so a same-family
    declaration is REFUSED with the precise exit 8 "same-family review" message instead of
    degrading into the misleading "cannot prove what answered". Returning the family is
    what makes the refusal informative; it can never manufacture a PASS, because a PASS
    requires served & forbidden == empty and forbidden always carries the builder family.
    """
    meta = _reviewer_metadata(run)
    if not meta:
        return set()
    sid = meta["reviewer_session_id"]
    if sid not in _owner_admitted_sessions(card, task_id):
        return set()
    admitted = _token_family(meta["reviewer_family"])
    if not admitted:
        return set()
    declared_engine = _token_family(meta["reviewer_engine"])
    if declared_engine and declared_engine != admitted:
        return set()
    resolved: set[str] = set()
    for profile in _profiles_for(card, run):
        for model, provider in lookup_served_pairs(profile, sid):
            fam = provider_family(model, provider)
            if fam:
                resolved.add(fam)
        if resolved:
            break
    if resolved != {admitted}:
        return set()
    return {admitted}


def _reviewer_run_answered(card: dict, task_id: str, run: sqlite3.Row) -> bool:
    """True when this run recorded a review verdict that can stand as the answer.

    A resolved family is not sufficient: a rate_limited reviewer run can
    resolve one and still have recorded no verdict (t_9ee91cf7 run 11881).
    A completed outcome is not sufficient either: a reviewer run that
    resolved nothing recorded no answer (t_6132347e: redcell completed, no
    session), and treating it as one collapses served to empty. An
    orchestrator-recorded recovery is an answer only when its declared
    family resolves.
    """
    if not _records_review_verdict(run, card["db"]):
        return False
    profile = (run["profile"] or "").strip().lower()
    recorded = _orchestrator_recorded(run, card["db"])
    if profile not in _REVIEWER_PROFILES and not recorded:
        return False
    if _families_of_run(card, run):
        return True
    return bool(recorded and _orchestrator_recorded_families(card, task_id, run))



# --- t_cbd3ac70: three questions, three named sources ------------------------------------------
# served_families_of() below answers a CARD-SCOPED question ("which families touched this card")
# and deliberately drops reviewer runs. On a review card the reviewer's runs ARE the card's own
# runs, so `served` collapses to empty and the gate fails closed rc 18 on a legitimate
# cross-family review (measured live: t_7179e189 -> served=[] forbidden=['minimax'] while its own
# run 12814 measures deepseek). Recording more data cannot fix a question aimed at the wrong
# object, so the three questions below are separate and are never mixed:
#   Q1 builder families  - builder_run_families() - the named BUILDER-CARD's own runs only
#   Q2 reviewer families - review_run_families()  - THIS card's own runs; the caller COMPARES it
#                                                   against Q1 and never adds it to `forbidden`
#   Q3 what answered     - answered_families_of() - its own source, feeding the `served` side
# A run that recorded no verdict is still not an answer. The ONLY addition is the AR idiom: a
# `blocked` run of this card, under a reviewer profile (or an orchestrator-recorded recovery), on
# a card whose own stored text carries a verdict line. That is measured evidence, not a widening:
# t_7179e189 records `VERDICT: REQUEST_CHANGES` in its completed event while its run 12814
# (redcell, blocked) owns the deepseek session, and :883-891 drops that run purely for being
# blocked - the reason this card can never merge. rate_limited / crashed / timed_out / failed /
# cancelled / superseded all stay excluded: those runs recorded no verdict (t_9ee91cf7 run 11881).
_BLOCKED_ANSWER_OUTCOME = "blocked"


def _blocked_answering_runs(card: dict) -> list[sqlite3.Row]:
    """THIS card's runs that carry the verdict served_families_of() drops for being `blocked`.

    Narrow on purpose:
      * the outcome must be exactly `blocked` (the AR idiom: record the verdict, then block the
        card). rate_limited / crashed / timed_out / failed / cancelled / superseded recorded no
        verdict and stay out (t_9ee91cf7 run 11881);
      * the profile must be a reviewer profile. An orchestrator-recorded run is EXCLUDED even when
        its profile is a reviewer profile: the doctrine test
        OrchestratorRecordedVerdictTests.test_blocked_recorder_run_is_not_honoured pins a blocked
        recorder run as NOT an answer, and _orchestrator_recorded is matched by metadata, which
        sits above the profile test in served_families_of for exactly this reason;
      * the CARD must record a verdict line (_card_records_verdict reads tasks.result, the last
        five comments and the completed events).
    """
    if not _card_records_verdict(card["db"], card["id"]):
        return []
    out: list[sqlite3.Row] = []
    for run in sorted(_runs(card["db"], card["id"]), key=lambda r: r["id"]):
        if (run["outcome"] or "").strip().lower() != _BLOCKED_ANSWER_OUTCOME:
            continue
        if is_attestation_run(run):
            continue
        profile = (run["profile"] or "").strip().lower()
        if profile not in _REVIEWER_PROFILES:
            continue
        if _orchestrator_recorded(run, card["db"]):
            continue
        out.append(run)
    return out


def review_run_families(card: dict) -> set[str]:
    """Q2 REVIEWER FAMILIES: the families THIS card's own verdict-carrying blocked runs served.

    Each family comes from _families_of_run(), so it is the session that run OWNS (metadata or
    owner_admitted), never engine-truth's time-window resolve_sid. The caller COMPARES this set
    against Q1 and never unions it into `forbidden`: a reviewer's family in the builder set
    refuses a legal cross-family review rc 8 (t_ff9e0a81, t_e260bf39 - a refusal that then made a
    clean deepseek APPROVE unmergeable).
    """
    found: set[str] = set()
    for run in _blocked_answering_runs(card):
        found |= _families_of_run(card, run)
    return found


def answered_families_of(task_id: str) -> set[str]:
    """Q3 WHAT ANSWERED on this card: its own named source.

    Deliberately NOT another branch inside served_families_of(): that function is card-scoped by
    contract (it drops a blocked run at :883-891) and is ALSO read by the AR-VERIFY branch of
    forbidden_families() (:1537), which asks that same card-scoped question about a DIFFERENT
    card - a reviewer branch inside it would move both consumers at once.

    The widening is BOUNDED BY THE EMPTY CASE. When the card-scoped question already proved an
    answer, that answer stands byte for byte (so no measured pass can turn into a refusal - the
    t_ff9e0a81 false-refusal shape); only where it proved NOTHING does the blocked-run source
    answer, which is the AR card. Proven against the installed 156-test suite: the unbounded
    version of this function refused 9 cards the live gate passes.
    """
    card = load_card(task_id)
    if not card:
        return set()
    answered = served_families_of(task_id)
    if answered:
        return answered
    return review_run_families(card)


def builder_run_families(card: dict) -> tuple[set[str], list[tuple[str, int]]]:
    """Q1 BUILDER FAMILIES: the families that produced the artifact this review names.

    Reads ONLY the runs of the BUILDER-CARD(s) named by builder_card_ids(card["body"]), each
    family through _families_of_run(). This card's own runs are never read here, and the walk
    never goes through _ancestor_contribution() or measured_implementer_families(): those union
    THIS card's implementer runs, which on a review card served by a non-reviewer profile are the
    reviewer's own runs - so the reviewer's family would land in `forbidden` and a legal
    cross-family review would be refused rc 8. A reviewer's family must never enter `forbidden`.

    Returns (families, unanswered). `unanswered` names (builder_card_id, run_id) for runs of a
    named BUILDER-CARD that measured no family; when NOTHING on the named card measured, the
    caller refuses rc 17 naming both the card and the run. Partial resolution is not a refusal:
    a blocked no-op run must not forbid the family the real engine produced (:1100-1104).
    """
    found: set[str] = set()
    unanswered: list[tuple[str, int]] = []
    for bid in builder_card_ids(card["body"]):
        linked = load_card(bid)
        if not linked:
            continue
        for run in sorted(_runs(linked["db"], linked["id"]), key=lambda r: r["id"]):
            if (run["profile"] or "").strip().lower() in _REVIEWER_PROFILES:
                continue
            if is_attestation_run(run):
                continue
            fams = _families_of_run(linked, run)
            if fams:
                found |= fams
            else:
                unanswered.append((bid, run["id"]))
    return found, unanswered


def served_families_of(task_id: str) -> set[str]:
    """Families that ANSWERED on this card.

    The skip keys off the RUN, never the card's present assignee. On a
    reviewer-owned card a non-reviewer run is excluded only when a reviewer
    run recorded a verdict that resolved a family. Otherwise the builder run
    is the only measurement: dropping it is the false pass (t_9ee91cf7, the
    rate_limited reviewer resolved {minimax} and the cc run's {openai, xai}
    never entered served) or the false block (t_6132347e, served collapsed
    to empty). Once the reviewer has answered, a completed builder run stays
    out too — counting it makes a cross-family review look same-family
    (t_ff9e0a81 shape, merge_check exit 8).
    """
    card = load_card(task_id)
    if not card:
        return set()
    found: set[str] = set()
    runs = list(_runs(card["db"], task_id))
    reviewer_recorded = any(
        _records_review_verdict(run, card["db"])
        and (
            (run["profile"] or "").strip().lower() in _REVIEWER_PROFILES
            or _orchestrator_recorded(run, card["db"])
        )
        for run in runs
    )
    # An answer that resolved nothing cannot replace the builder measurement
    # (t_6132347e: redcell completed, no session, served collapsed to empty).
    reviewer_resolved = any(
        _reviewer_run_answered(card, task_id, run) for run in runs
    )
    reviewer_owned = (card.get("assignee") or "").strip().lower() in _REVIEWER_PROFILES
    for run in runs:
        if _orchestrator_recorded(run, card["db"]):
            # Doctrine (verdict-binding-and-ancestry.md, "Accepted recovery") lets the
            # orchestrator RECORD the reviewer's verdict when the reviewer could not.
            # Detected by METADATA, and this test MUST sit above the reviewer-profile test
            # below: kanban_complete records the run under the card's ASSIGNEE profile, so
            # on a reviewer-owned card the recording carries profile=redcell, matched the
            # reviewer branch instead, and had no session of its own to resolve -> the
            # recovery was invisible and the card could never merge (exit 18, 11-15).
            found |= _orchestrator_recorded_families(card, task_id, run)
            continue
        # Key the skip off the run's own verdict, not the card's present assignee.
        # A reviewer-owned card drops a non-reviewer run once a reviewer run
        # answered. A builder review_requested run is the hand-off, never the
        # answer, so a recorded reviewer verdict drops it even when that verdict
        # resolved nothing (the recovery-refused cells: the builder session
        # served {minimax} and counting it made merge_check exit 8). A builder
        # run that itself answered stays when the reviewer resolved nothing
        # (t_6132347e). A rate_limited reviewer run is not a verdict
        # (t_9ee91cf7).
        profile = (run["profile"] or "").strip().lower()
        outcome = (run["outcome"] or "").strip()
        if reviewer_owned and reviewer_recorded and profile not in _REVIEWER_PROFILES:
            if reviewer_resolved or outcome == "review_requested":
                continue
        if reviewer_owned and reviewer_resolved and not _families_of_run(card, run):
            continue
        # A run whose outcome is blocked/cancelled/rate_limited recorded NO verdict, so
        # its engine cannot be the family that answered. Including it poisons the merge
        # gate for a card whose verdict came from a different family: t_e260bf39 run
        # 10341 was refused ("same-family review, served=['xai']") for being the
        # builder's family, and that refusal then made a clean deepseek APPROVE
        # unmergeable. rate_limited is the same class (t_9ee91cf7 run 11881): the run
        # resolved a family and recorded no verdict, and admitting that family makes a
        # genuine cross-family verdict rc=8 with no accept override.
        # The exclusion belongs in this tuple, not in `_reviewer_run_answered`. That
        # helper already returns False for rate_limited (it requires
        # `_records_review_verdict`, which rate_limited is not), and served_families_of
        # only consults it to decide whether a non-reviewer run is replaceable. A
        # reviewer-profile rate_limited run misses that filter and is unioned below.
        if (run["outcome"] or "") in (
            "blocked",
            "cancelled",
            "superseded",
            "crashed",
            "failed",
            "timed_out",
            "rate_limited",
        ):
            continue
        found |= _families_of_run(card, run)
    return found


def _run_owned_session(card: dict, run: sqlite3.Row) -> str:
    """The session THIS run owns: declared in its metadata, or bound by owner_admitted.

    owner_admitted is the fallback when the run's metadata carries no session.
    A builder run can own its session only that way (t_adc2ec39 runs 11553 and
    11556: changes_requested / blocked, no metadata, family only on the admission
    event). A reviewer run can too (t_9ee91cf7 run 11881: rate_limited).
    Deliberately not engine-truth's time-window resolve_sid, and never the card's pin. An
    orchestrator hand-off (CLI kanban_request_review) runs no worker and records no session,
    and a window guess hands it a neighbour's engine: that is how run 11567 (t_adc2ec39,
    11-24) was counted as an implementer.
    """
    meta = _payload(run["metadata"])
    sid = str(meta.get("worker_session_id") or meta.get("session_id") or "").strip()
    if sid:
        return sid
    return _owner_session(card["db"], run["id"])


def _records_review_verdict(run: sqlite3.Row, db: str) -> bool:
    """True when this run recorded a review VERDICT, so the implementer round starts after it.

    REQUEST_CHANGES divides the rounds whoever recorded it: on 11-24 t_adc2ec39 the
    self-review that issued it ran under the builder profile (grok-specialist). A
    ``review_requested`` run divides only from a reviewer profile — a builder's own hand-off
    carries the same outcome (run 11548) and must not reset the round. An orchestrator
    recorded verdict (doctrine "Accepted recovery") is a verdict too.
    """
    outcome = (run["outcome"] or "").strip()
    if outcome == "changes_requested":
        return True
    profile = (run["profile"] or "").strip().lower()
    if outcome == "review_requested":
        return profile in _REVIEWER_PROFILES
    if outcome == "completed":
        return profile in _REVIEWER_PROFILES or _orchestrator_recorded(run, db)
    return False


def _families_from_metadata(run: sqlite3.Row) -> set[str]:
    """Families this run DECLARED as its implementer, from its own completion metadata.

    A harness-driving profile (``cc`` runs ``claude -p``) is not itself the implementer:
    its Hermes session runs whatever model the profile is configured with, while the code
    is written by the CLI engine named in ``engine_dispatches``. Reading only the wrapper
    session mislabels the builder — 2026-11-25, t_11562a96: worker dispatched
    ``claude -p --model claude-sonnet-5-5`` and recorded ``builder_family: anthropic``,
    yet the gate called the builder ``openai`` from the wrapper session and refused an
    openai review as same-family, i.e. it blocked exactly the independent review it
    should have allowed.

    Declared evidence wins over the wrapper session: the metadata names the engine that
    actually produced the artifact. Returns empty when nothing is declared, so the caller
    falls back to the session.
    """
    raw = run["metadata"]
    if not raw:
        return set()
    try:
        meta = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return set()
    if not isinstance(meta, dict):
        return set()
    found: set[str] = set()
    declared = meta.get("builder_family")
    if isinstance(declared, str) and declared.strip():
        # SHA-5749: normalize a served model id to its family. A raw model id in
        # `forbidden` never matches a served family, so the guard failed open.
        fam = _declared_family(declared)
        if fam:
            found.add(fam)
    for dispatch in meta.get("engine_dispatches") or []:
        if not isinstance(dispatch, dict):
            continue
        provider = dispatch.get("provider") or ""
        models = dispatch.get("modelUsage_keys") or []
        if isinstance(models, str):
            models = [models]
        for model in models:
            if not isinstance(model, str) or not model.strip():
                continue
            fam = provider_family(model, provider)
            if fam:
                found.add(fam)
    return found


def provenance_run(card: dict) -> dict | None:
    """Operator provenance for this card, derived from RUN EVIDENCE.

    Why not a JSONL row (2026-11-26, t_5cc8f7d3 rework):
      The ruling asked for "an operator-artifact row for that card in
      ~/.hermes/state/gate-unlock-audit.jsonl (action card_provenance)". Measured at
      uid 501 that file is `-rw-r--r--` and writable by every worker profile, and
      no script anywhere produces `card_provenance` rows
      (`grep -rn card_provenance ~/.hermes/scripts/` -> 0 hits). A row in a
      worker-writable file is a string the merge-seeker writes, which is exactly
      the forgery the card exists to stop.

    What is used instead: an ATTESTATION run on the card's own board db. An
    attestation run must satisfy ALL of:
      1. it is recorded under an ORCHESTRATOR profile,
      2. its metadata carries an explicit attestation marker
         (`gate_provenance: {"card": <id>, "operator": <name>, "reason": <text>}`),
         so it is distinguishable from an ordinary implementation run by that
         same orchestrator profile, and
      3. its worker session RESOLVES in that orchestrator profile's engine-truth
         log, so the run demonstrably happened under that profile.

    Condition 3 is what makes this an anchor rather than a string: a worker cannot
    make a session resolve in another profile's engine log without writing that
    profile's log directory, which is a different and separately-scoped forgery
    class (reported as residual risk) — not a writable ledger.

    The marker is REQUIRED because orchestrator profiles also run ordinary
    implementation work on this board (probe_orch_runs.py: 65 cards have a
    `default`-profile run, most of them real builds). Treating any of those as a
    provenance attestation would both weaken the proof and drag the attestation's
    own served family into the forbidden set.

    Returns the attestation dict, or None.
    """
    db = card.get("db")
    card_id = card.get("id")
    if not db or not card_id:
        return None
    try:
        runs = _runs(db, card_id)
    except Exception:
        return None
    for run in runs:
        profile = (run["profile"] or "").strip().lower()
        if profile not in ORCHESTRATOR_PROFILES:
            continue
        try:
            meta = _payload(run["metadata"])
        except Exception:
            continue
        marker = meta.get("gate_provenance")
        if not isinstance(marker, dict):
            continue
        if str(marker.get("card") or "").strip() != str(card_id):
            continue
        operator = str(marker.get("operator") or "").strip()
        reason = str(marker.get("reason") or "").strip()
        if not operator or not reason:
            continue
        sid = _run_owned_session(card, run)
        if not sid:
            sid = str(meta.get("worker_session_id") or meta.get("session_id") or "").strip()
        if not sid:
            continue
        try:
            pairs = lookup_served_pairs(profile, sid)
        except Exception:
            pairs = set()
        if not pairs:
            continue
        return {
            "kind": "run",
            "profile": profile,
            "session_id": sid,
            "run_id": run["id"],
            "operator": operator,
            "reason": reason,
        }
    return None


def is_attestation_run(run: sqlite3.Row) -> bool:
    """True when this run is a provenance attestation rather than an implementation run.

    An attestation records that an operator vouched for the card; it did not BUILD
    anything, so its served family must not join the forbidden set. Without this
    distinction the attestation's own engine would forbid the reviewer.
    """
    try:
        meta = _payload(run["metadata"])
    except Exception:
        return False
    return isinstance(meta.get("gate_provenance"), dict)


def _run_outcome(run) -> str:
    """The run's outcome, lowercased. Row-safe: fixtures pass plain dicts without the column."""
    try:
        raw = run["outcome"]
    except (KeyError, IndexError):
        return ""
    return (raw or "").strip().lower()


# Outcomes that recorded NO verdict, so their engine cannot be the family that
# answered. This is the same exclusion `served_families_of` applies at its own
# failed-outcome tuple (the doctrine: "recorded NO verdict, so its engine cannot
# be the family that answered"). The implementer walker contradicted it
# (2026-11-27, t_d447e4c0): inside ONE round a completed builder run and an
# abandoned retry measured two families, and the abandoned one alone refused a
# cross-family verdict.
_FAILED_IMPLEMENTER_OUTCOMES = frozenset({
    "blocked",
    "cancelled",
    "superseded",
    "crashed",
    "failed",
    "timed_out",
    "rate_limited",
})


def _families_of_implementer_runs(
    card: dict,
    runs: list[sqlite3.Row],
) -> set[str]:
    """Union of the implementer families of these runs, skipping reviewer-profile runs.

    Declared metadata (``builder_family`` / ``engine_dispatches``) takes precedence over
    the worker session, because a harness wrapper's session is not the implementer.

    Failed-outcome runs (blocked / cancelled / failed / ...) are dropped IFF a later
    implementer-lane run of the same window superseded them (that later run did work
    under a session of its own): their engine never built the artifact under review.
    A failed run with no such successor is the state of the work being handed off, and
    its family IS the family that touched the card in this round (the t_adc2ec39
    shape, where the builder's rework ended ``blocked`` and dropping it pinned the
    review to the family that had just done the rework; the only later run is an
    orchestrator CLI hand-off with no worker session). Whether a failed run was
    superseded never depends on what else the window holds, so the measured set is
    the same before and after the verdict lands.
    """
    found: set[str] = set()
    abandoned: set[str] = set()
    failed: set[str] = set()
    declared_by_profile: dict[str, set[str]] = {}
    candidates: list[sqlite3.Row] = []
    # Runs that were claimed FROM the review column: the review itself, see below.
    # A caller may pass a card with no db (unit callers): then nothing is excluded.
    review_claims = _runs_claimed_from_review(card.get("db") or "", card.get("id") or "")
    for run in runs:
        fams = _families_from_metadata(run)
        if fams:
            declared_by_profile.setdefault((run["profile"] or "").strip().lower(), set()).update(fams)
    for run in runs:
        profile = (run["profile"] or "").strip().lower()
        if profile in _REVIEWER_PROFILES:
            continue
        # A provenance ATTESTATION vouches for a card; it built nothing, so its served
        # family must not join the forbidden set (t_5cc8f7d3).
        if is_attestation_run(run):
            continue
        # A run that was CLAIMED FROM THE REVIEW COLUMN is the review itself, whatever
        # profile it ran under: on t_3bd31b4e the judge was a `cc` run (13247), so its
        # own family (minimax) was measured as an implementer of the round it judged and
        # the gate refused it with its own family in `forbidden` -- served and forbidden
        # must be measured over DISJOINT sets (t_926b0522). Keyed on the run's own claim
        # provenance, never on the card's status and never on the profile.
        if run["id"] in review_claims:
            continue
        # A REVIEWER that recorded a verdict is the JUDGE of its round, never an
        # implementer of it, and reviewer-profile runs are already skipped above. A
        # BUILDER-profile `changes_requested` run is the builder's SELF-review: it
        # implemented the round and graded it, so its family IS the family that built
        # the artifact under review and it stays. Dropping it deletes the only
        # evidence of who built the artifact -- and, because a builder verdict run is
        # not a round delimiter, keeping it is what makes the window stable when the
        # reviewer's verdict lands.
        candidates.append(run)
    for run in candidates:
        profile = (run["profile"] or "").strip().lower()
        declared = _families_from_metadata(run)
        if declared:
            served_here = declared
        elif profile in declared_by_profile:
            # Same profile declared a harness engine elsewhere in this round: its wrapper
            # session is not the implementer (a blocked no-op run must not forbid the family
            # that the real engine did not come from).
            continue
        else:
            served_here = _families_for_session(card, run, _run_owned_session(card, run))
        if _run_outcome(run) in _FAILED_IMPLEMENTER_OUTCOMES:
            # Supersession is a fact about THIS failed run, never about the window.
            # A failed run is ABANDONED work -- its engine never built the artifact
            # under review -- IFF a later implementer-lane run of this window did work
            # after it (it owns a session of its own). Otherwise it is the state of the
            # work being handed off and its family IS the family that touched the card
            # (t_adc2ec39: the builder's rework ended `blocked` and the only later run
            # is an orchestrator CLI hand-off with no worker session).
            #
            # Deciding it once for the whole window let an EARLIER failed run's
            # successor drop a LATER failed run that nothing superseded (AR
            # t_42c421fb finding Critical @ `:1347`, Direction M: opus blocked
            # deepseek, opus review_requested xai, opus blocked anthropic, adversary
            # completed anthropic -- the anthropic run was dropped, so the anthropic
            # reviewer became admissible over a card anthropic had just touched).
            if not _superseded_by_later_work(card, runs, run):
                failed |= served_here
            continue
        found |= served_here
    return found | failed


def _superseded_by_later_work(card: dict, runs: list[sqlite3.Row], failed_run) -> bool:
    """True when a later run of the same window superseded THIS failed run.

    A run "did work" when it is an IMPLEMENTER-lane run that owns a session of its
    own (its metadata names a worker session, or an ``owner_admitted`` event names
    one). A reviewer-profile run is the judge of its round and did not build
    anything; a session-less hand-off -- an orchestrator CLI call that started no
    worker -- did no work either. Neither can have superseded the failed run
    before it.

    Only runs positioned STRICTLY AFTER ``failed_run`` are considered, because the
    question is about one run: the window-level form of it (latch the first failed
    run, then look for any later session) answers for every failed run in the window
    at once, so a later failed run that nothing followed was dropped on the strength
    of an earlier one's successor (AR t_42c421fb finding Critical @ `:1347`). A run
    that cannot be placed in the window is never called superseded: it stays in the
    measurement instead of being silently dropped.
    """
    failed_at = None
    for idx, run in enumerate(runs):
        if run["id"] == failed_run["id"]:
            failed_at = idx
            break
    if failed_at is None:
        return False
    for run in runs[failed_at + 1:]:
        if _run_outcome(run) in _FAILED_IMPLEMENTER_OUTCOMES:
            # A failed run is not work: it cannot have superseded anything.
            continue
        profile = (run["profile"] or "").strip().lower()
        if profile in _REVIEWER_PROFILES:
            continue
        try:
            if is_attestation_run(run):
                continue
        except Exception:
            pass
        if _run_has_own_session(card, run):
            return True
    return False


def _run_has_own_session(card: dict, run) -> bool:
    """True when this run names a session of its own."""
    try:
        if _run_owned_session(card, run):
            return True
    except Exception:
        pass
    meta = _payload(run["metadata"])
    return bool(meta.get("worker_session_id"))


def _own_implementer_families(card: dict) -> set[str]:
    """Served families of every non-reviewer run of the round currently being judged.

    The reviewer must not share a family with anything that touched the card in THIS round,
    not only with the run that handed it to review: on 11-24 (t_adc2ec39) the builder's
    rework run ended ``blocked`` and the hand-off was an orchestrator CLI call with no
    worker session, so the old rule (outcome == review_requested) saw neither, forbade only
    deepseek, and the guard pinned the review to grok-4.7 — the family that had just done
    the rework.

    A run contributes only what its OWN session served (metadata worker_session_id /
    owner_admitted), and a run with no session of its own contributes nothing — never the
    card's pin: a pin is intent, and an orchestrator hand-off proves no engine at all.

    TIME INVARIANCE (2026-11-27, t_d447e4c0). The answer must not change when the
    reviewer's own verdict becomes durable. It used to: the reviewer recording its
    verdict made the open-round window EMPTY, and the empty-window fallback then
    re-walked the WHOLE history, dragging in the previous round's abandoned
    implementer-lane run (deepseek) and flipping a clean cross-family APPROVE from
    rc 0 to rc 8 at the exact moment it should have turned green.

    The window is therefore derived from the ROUND, not from the newest run:

        v_i = the indices of the runs that recorded a review verdict.
        Each v_i CLOSES the round that precedes it: round_i = runs[v_{i-1}+1 : v_i].

        * no verdict-run at all -> the whole history is the round.
        * the newest verdict-run is the reviewer that JUST signed off -> the round it
          judged is runs[v_{m-1}+1 : v_m].
        * the newest verdict-run is a PREVIOUS round's reviewer and the round under
          review is still open -> the open round is runs[v_m+1 : end].

    Those two windows differ in exactly ONE run: the verdict-recording run itself
    (the reviewer's). A run that recorded a verdict is the JUDGE of its round, never
    an implementer of it, so it is excluded from the measurement and the two windows
    measure the SAME implementers. That is what makes the answer time-invariant.

    The widening below never walks FORWARD past a verdict, and each fallback is
    likewise bounded so that the pre-verdict and post-verdict states measure the same
    families (the t_f7 guard: a legitimate review must not become "builder unknown"
    just because its round has no implementer run of its own).
    """
    task_id = card["id"]
    runs = sorted(_runs(card["db"], task_id), key=lambda r: r["id"])
    # The round delimiters are the runs that RECORDED A VERDICT. Live's doctrine
    # (`_records_review_verdict`): a `changes_requested` run closes the round
    # whoever recorded it -- on 11-24 (t_adc2ec39) the self-review that issued it
    # ran under the builder profile (grok-specialist) -- and a `review_requested` /
    # `completed` run closes it only from a reviewer profile.
    verdict_idx = [idx for idx, run in enumerate(runs) if _records_review_verdict(run, card["db"])]
    if not verdict_idx:
        # No verdict has been recorded yet: the round under review started with the
        # card, so the whole history is the round.
        return _families_of_implementer_runs(card, runs)
    newest = verdict_idx[-1]
    # The OPEN round: everything after the most recent verdict. While the reviewer is
    # still in flight this IS the round being judged; the moment the reviewer records
    # its verdict the window becomes empty and the next branch takes over.
    open_round = runs[newest + 1:]
    found = _families_of_implementer_runs(card, open_round)
    if found:
        return found
    # Empty: the newest verdict is the reviewer that just signed off, so the round IT
    # judged is the span back to the previous REVIEWER verdict. A builder's own
    # `changes_requested` run is its SELF-review -- it built the round it graded, so it
    # sits inside the round the reviewer judged and is neither a boundary nor a judge
    # to be excluded. The closing verdict run is INCLUDED in the span for the same
    # reason: a reviewer-profile run is skipped by the measurement anyway.
    prev = _previous_reviewer_verdict(runs, verdict_idx, newest)
    found = _families_of_implementer_runs(card, runs[prev + 1:newest + 1])
    if not found:
        # The widen is ONE step, then STOP. A reviewed round can hold no implementer run
        # of its own (the reviewer's verdict landed after the only hand-off and nothing
        # has been reworked under a new session since) and the gate must not turn a
        # legitimate review into `builder unknown` (Direction E), so step back exactly one
        # reviewed round -- the one delimited by the previous REVIEWER verdict -- and take
        # whatever it measures, EMPTY OR NOT.
        #
        # `runs[prev + 1:newest + 1]` above is the round the newest verdict judged when it
        # has landed, and the round the newest verdict closed while the reviewer is still
        # in flight; those two spans differ only by the verdict-recording run itself, which
        # is a judge and is never measured, so the answer stays invariant when the verdict
        # lands (Directions C2, D2, G, H, I, K). This fallback is that same span one
        # reviewer-round older, which is what makes it invariant in both states as well.
        #
        # It must NEVER be a single `runs[:prev + 1]` step -- that sweeps up EVERY older
        # round at once -- and it must never be a WALK. `while`ing backward until something
        # measures takes a SECOND step whenever the visited round is empty, and returns the
        # family of a round nobody in this window judged: on the AR's 4-run emptied-window
        # fixture the walk measured `own=['deepseek']` in BOTH states on `513aaae8…` and on
        # `c197a541…`, while one step stops on the empty round and answers empty (the older
        # `runs[:prev + 1]` form gave `own=['xai']` -> `own=['deepseek','xai']` rc 0 -> 8 the
        # moment a verdict landed). Empty here means the gate fails closed with a named
        # reason (rc 17, `builder unknown`).
        older = _previous_reviewer_verdict(runs, verdict_idx, prev)
        if not open_round and older + 1 < prev + 1:
            found = _families_of_implementer_runs(card, runs[older + 1:prev + 1])
    return found


def _previous_reviewer_verdict(runs: list[sqlite3.Row], verdict_idx: list[int], newest: int) -> int:
    """Index of the last REVIEWER-profile verdict run before `newest` (-1 if none).

    Only a reviewer grades a round. A builder's `changes_requested` run grades its
    OWN work, so it does not bound the round a reviewer judged.
    """
    for idx in reversed(verdict_idx):
        if idx >= newest:
            continue
        if (runs[idx]["profile"] or "").strip().lower() in _REVIEWER_PROFILES:
            return idx
    return -1


# --- verdict-card citation resolution -------------------------------------------------
# A verdict card has no implementer run of its own, so its measured set is empty by
# construction. When (and only when) that is true, the card may name the artifact it
# graded. A declaration stands when the cited card-evidence is a non-empty subset of
# it, or when the only citation is `PR #<n> @ <sha>`. That citation names the
# artifact and supplies no family (no commit-author lookup); the same-family
# check still applies to the declaration. A contradicted citation refuses.
# GRADED citations supply no families and still refuse. A measured set from the
# card's own runs always wins and is never touched by prose.
# Three same-line shapes name a graded PR. The sha must sit on that line —
# a sha on the next line, or a bare `PR #n`, is not a citation (t_2c86cb85).
#   PR #<n> @ <sha>      whitespace around `@` is optional (`PR #n @<sha>`,
#                        `PR #n@<sha>`) — the pre-t_d97d4c71 grammar allowed
#                        zero-space `@`, and narrowing it silently refused
#                        live bodies (t_2c86cb85 F1)
#   PR #<n> head <sha>   whitespace around `head` is mandatory; `head<sha>`
#                        is not a citation
#   PR <owner/repo>#<n> head <sha>
_PR_NUM = r"[ \t]*#[ \t]*\d{1,7}"
_PR_REPO = r"[ \t]+[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[ \t]*\d{1,7}"
# F1, ONE rule for BOTH branches (t_b2ea3cb6): a head token is a sha only when
# it carries >=1 decimal digit, or is >=12 hex chars. Seven hex letters spell
# English words (defaced/effaced/accede/beaded), so at a 7-char floor a
# letter-only head is prose. The rule text lives HERE and nowhere else; the
# legacy `PR ... @|head` branch, the widened branch and the bare `#N @` form
# all build their regex from this one constant.
_PR_SHA = r"(?=[0-9a-f]{7,40}\b)(?:[0-9a-f]{12,40}|[0-9a-f]*[0-9][0-9a-f]*)"
# t_d40814e9 (11-27): the alternation below is the legacy grammar, kept verbatim
# (its inline (?i) moves to the combined compile, where Python requires a global
# flag at the start of the expression), and it matches only the literal word `PR`.
# Measured over the live rc-17 cards, the
# same-line PR-number + head-sha shape is also written with other keywords and with
# a short qualifier between the number and the head token:
#   `PEP #1717 INTEG @ 38ca5991`      keyword PEP, qualifier before `@`
#   `underdogs-n8n #62 @ 12d2ce10c7`  repo slug, no PR word at all
#   `#3494 @ b27e72e4`                bare number
#   `PR #3861 at live head 9e6147c2`  qualifier between the number and `head`
# All four name a PR number and its head sha on ONE line; only the words around
# them differed. The widened branch adds exactly those. It is still a same-line,
# same-artifact rule, and the head sha must still be introduced by whitespace or
# `@`: `_PR_QUAL` (at most three short words or commas) may sit between the number
# and `_PR_JOIN`, but `_PR_JOIN` is the legacy joiner, so `PR #984 head9e6147c2abc`
# stays uncited (test_review_independence.PrCitationGrammarTests negative control).
# `t_2c86cb85`'s next-line-is-not-a-citation rule is NOT relaxed - a sha on the
# following line still names nothing.
#
# t_fd26155c (round 3) - three measured holes in the widened branch, closed:
#   F1 a head token must look like a sha: at least one decimal digit, or at
#      least 12 hex chars. Seven hex letters spell English words
#      (defaced/effaced/decade/facade/accede/beaded), and the round-2 branch read
#      `PR #12 was defaced` as a citation of #12.
#      t_b2ea3cb6 SUPERSEDES round 3's carve-out. Round 3 left `_PR_SHA` (the
#      legacy `PR ... @|head` branch) bit-identical to live `8dc9db76`, and live
#      reads `PR #12 @ defaced` and `PR #12 head defaced` as citations of #12.
#      The class is closed in BOTH branches by the single `_PR_SHA` rule above;
#      the legacy path now refuses every letter-only head under 12 chars, so
#      `effaced` and unknown non-words like `deadbee` go with `defaced`.
#      Measured before this change, on live `8dc9db76` and on r3 `fec89d33`:
#        _has_citation('PR #12 @ defaced')     -> True
#        _has_citation('PR #12 head defaced')  -> True
#        _has_citation('PR #12 @ effaced')     -> True
#        _has_citation('PR #12 @ decade')      -> False (6 chars: under the floor)
#   F2 a second `#` never bridges a number to a head, and a bare word is not a repo
#      reference. Measured on the round-2 candidate, the far number came from the
#      bare-word alternative re-anchoring on `and #1718` (`_PR_QUAL` cannot match
#      `#` at all), so a word ref must now carry a slug separator (`-`, `.` or `/`).
#      `PEP #1717 and #1718 @ 38ca5991` refuses; it never credits #1718.
#   F3 the bare `#N` form (`_PR_BARE_RE`) survives only with all three of: an `@`
#      join, a digit-bearing head (F1), and a number the card declares elsewhere in
#      a keyworded ref when it declares one (`_PR_DECL_RE`). `#3494 @ b27e72e4`
#      declares no other number and still stands on its own.
# The round-2 claim that "a backtick, a fence or any other punctuation stops the
# match" is DELETED, not implemented: measured on 8dc9db76 and on the round-2
# candidate, a backtick, a pipe, a comma or a bracket after the head does not stop
# the match, and a fence stops it only in a BODY (because `_strip_fenced` runs
# first) - a fence or a backtick in a TITLE does not stop it either.
_PR_LEGACY_CITE = rf"\bPR(?:{_PR_NUM}|{_PR_REPO})(?:[ \t]*@[ \t]*|[ \t]+head[ \t]+){_PR_SHA}\b"
# F1: the widened branch and the bare form read the SAME object as the legacy
# branch. This name is kept only so existing references keep resolving; it is
# not a second rule (asserted: candidate trees have `_PR_SHA_WIDE == _PR_SHA`).
_PR_SHA_WIDE = _PR_SHA
_PR_REF = (
    r"(?:\b(?:PR|PEP|MR|UD)\b[ \t]*#?[ \t]*"
    r"|[A-Za-z0-9_.-]*[-./][A-Za-z0-9_.-]*[ \t]*#[ \t]*)"
)
_PR_NUM_WIDE = r"\d{1,7}"
# t_27f0c690: the qualifier between the number and the head token may name the repo
# the PR lives in. Measured on t_1676ad1e, whose only citation read
# `PR **#4188** in `LAMBODOG/underdogs-store`, head **`<sha>`**` - the repo path plus
# its comma is the whole 3-token budget. The token stays a WORD with at most one `/`
# continuation, so F2 is untouched: the class still cannot consume `#`
# (test_a_second_number_is_never_credited asserts exactly that).
_PR_QUAL_TOK = r"(?:[A-Za-z][A-Za-z0-9-]*(?:/[A-Za-z0-9_.-]+)?|,)"
_PR_QUAL = rf"(?:[ \t]*{_PR_QUAL_TOK}){{0,3}}"
_PR_JOIN = r"(?:[ \t]*@[ \t]*|[ \t]+head[ \t]+|[ \t]+)"
_PR_CITE_RE = re.compile(
    rf"(?i)(?:{_PR_LEGACY_CITE}|{_PR_REF}{_PR_NUM_WIDE}{_PR_QUAL}{_PR_JOIN}{_PR_SHA}\b)"
)
# F3: the bare `#N @ <head>` form, on its own, never with a bare-space join.
_PR_BARE_RE = re.compile(
    rf"(?i)#[ \t]*(?P<num>\d{{1,7}}){_PR_QUAL}[ \t]*@[ \t]*{_PR_SHA}\b"
)
# Numbers a card declares in a keyworded ref: `PR #n`, `PEP #n`, `slug#n`.
_PR_DECL_RE = re.compile(
    rf"(?i)(?:\b(?:PR|PEP|MR|UD)\b[ \t]*#?[ \t]*(?P<a>\d{{1,7}})"
    rf"|[A-Za-z0-9_.-]*[-./][A-Za-z0-9_.-]*[ \t]*#[ \t]*(?P<b>\d{{1,7}}))"
)
_GRADED_RE = re.compile(
    r"(?im)^[ \t]*GRADED:[ \t]*(\S+)[ \t]+(?:@|sha256)[ \t]*([0-9a-fA-F]{7,64})\s*$"
)
# t_9e415fbf: a citation match has already decided the shape; this reads the head
# back off the END of that match, so a head the grammar never credited is not a head.
_SHA_TAIL_RE = re.compile(rf"(?i){_PR_SHA}\b$")
_CITATION_MAX_DEPTH = 4

# t_27f0c690: markdown decoration carries no identifier content, so the citation
# grammar reads the plain form. The measured false refusal (t_1676ad1e, merging
# PR #4188 behind a redcell APPROVE) was one line of prose -
# `PR **#4188** in `LAMBODOG/underdogs-store`, head **`<sha>`**` - refused with
# "missing citation" purely for the bold and the backticks. Nothing about line
# ADJACENCY is relaxed: `PR #4115` on one line with `head <sha>` on the next is
# still not a citation (t_2c86cb85), so decoration is stripped and the lines are
# not joined.
#
# t_9e415fbf (correction): this comment used to claim "six RemoteBuildLedgerTests
# rows asserting `missing citation`". Two rows in that class assert it
# (test_review_independence.py:1846, :1910); the other rows in the class prove
# something else. The pin is two rows, not six.
_MD_DECOR_RE = re.compile(r"\*{1,3}|`{1,3}|~{2,4}|_{2,4}")


def _undecorate(text: str) -> str:
    """Markdown emphasis/code decoration removed. Decoration names nothing."""
    return _MD_DECOR_RE.sub("", text or "")


def _flagged_view(text: str) -> str:
    """Fences then decoration removed: what the citation grammar reads.

    Fences go FIRST (F4: a fenced body citation stays uncited).
    """
    return _undecorate(_strip_fenced(text or ""))


def _is_verdict_card(card: dict) -> bool:
    """Title shape OR reviewer-profile assignee. Pure: no run row required."""
    assignee = (card.get("assignee") or "").strip().lower()
    return is_review_title(card.get("title") or "") or assignee in _REVIEWER_PROFILES


def _pr_declared_numbers(*texts: str) -> set[int]:
    """PR numbers the card declares in a keyworded ref (`PR #n`, `PEP #n`, `slug#n`).

    A bare `#N` is not a declaration: it is the form under test in F3.
    """
    found: set[int] = set()
    for text in texts:
        for m in _PR_DECL_RE.finditer(text or ""):
            token = m.group("a") or m.group("b")
            if token:
                found.add(int(token))
    return found


def _pr_cite(text: str, declared: set[int]) -> bool:
    """A same-line PR citation, widened branch included (F1/F2/F3).

    The legacy branch and a keyworded ref count on their own. The bare `#N` form
    counts only when `@` joins it to a digit-bearing head AND its number is one the
    card declares elsewhere in a keyworded ref; a card that declares no number at
    all may still stand on the bare form (`#3494 @ b27e72e4`).
    """
    if _PR_CITE_RE.search(text or ""):
        return True
    for m in _PR_BARE_RE.finditer(text or ""):
        if not declared or int(m.group("num")) in declared:
            return True
    return False


def _has_citation(body: str, title: str = "") -> bool:
    """A citation names the graded artifact. It may be in the body or the title.

    The title is one stored line, so it has no fence to strip, and only the
    same-line PR grammar counts there. A GRADED or BUILDER-CARD citation is a
    body line; a title cannot carry one.
    """
    flagged = _flagged_view(body or "")
    title_text = _undecorate(title or "")
    declared = _pr_declared_numbers(flagged, title_text)
    if builder_card_ids(body) or _pr_cite(flagged, declared) or _GRADED_RE.search(flagged):
        return True
    return _pr_cite(title_text, declared)


def _tail_heads(span: str) -> set[str]:
    """The head token a same-line citation match ends with, if any.

    Every alternative of ``_PR_CITE_RE``/``_PR_BARE_RE`` ends with ``_PR_SHA``, so the
    head is read back from the match itself rather than from the surrounding text.
    """
    m = _SHA_TAIL_RE.search(span or "")
    return {m.group(0).lower()} if m else set()


def _citation_heads(card: dict) -> set[str]:
    """The heads this card's CITATION GRAMMAR credits, read from the body and the title.

    A head inside a fence, in prose, on the line after the PR token, or absent
    entirely is not a citation of anything, so it is not a head this card cites
    (t_9e415fbf direction 2). The title is one stored line: no fence to strip, only
    the same-line grammar, and no GRADED citation, exactly as ``_has_citation`` reads it.
    """
    body = _flagged_view(card.get("body") or "")
    title = _undecorate(card.get("title") or "")
    declared = _pr_declared_numbers(body, title)
    heads: set[str] = set()
    for text in (body, title):
        for m in _PR_CITE_RE.finditer(text):
            heads |= _tail_heads(m.group(0))
        for m in _PR_BARE_RE.finditer(text):
            if not declared or int(m.group("num")) in declared:
                heads |= _tail_heads(m.group(0))
    for m in _GRADED_RE.finditer(body):
        heads.add((m.group(2) or "").lower())
    return heads


def _pr_citation_backs_declaration(body: str, title: str = "") -> bool:
    """True when a same-line PR citation is the only citation.

    `PR #<n> @ <sha>`, `PR #<n> head <sha>`, and `PR <owner/repo>#<n> head <sha>`
    name the graded artifact and supply no family. The sha has to be on that
    line. The line may be in the body or the title: a title is stored text, and
    for 12 cards it is the only place the citation was written. A GRADED
    citation does not back a declaration. A BUILDER-CARD line must resolve on
    its own; a PR beside it does not paper over a missing or contradicting card.
    A title with no sha, or a sha with no PR token, is not a citation.
    """
    if builder_card_ids(body):
        return False
    text = _flagged_view(body or "")
    title_text = _undecorate(title or "")
    declared = _pr_declared_numbers(text, title_text)
    # A title is one stored line: no fence, and only the same-line grammar.
    return _pr_cite(text, declared) or _pr_cite(title_text, declared)


def _cited_families(card: dict, depth: int, seen: frozenset) -> set[str]:
    """Families measured on the cited BUILDER-CARD(s). PR/GRADED citations supply none.

    Each cited id is resolved through ``load_builder_card`` -- the allowlisted board first,
    then READ-ONLY off-board (t_6a8403da). This function is reached by the verdict plugin's
    reviewer branch through ``implementer_families``, which is why the off-board lookup
    cannot live in ``measured_implementer_families`` alone: --merge-check went green while
    the reviewer was still refused "implementer families unmeasured" on every re-homed AR
    card. Fail-closed is unchanged: an id that resolves in no db supplies no evidence, so
    the caller returns its existing refusal byte for byte.
    """
    found: set[str] = set()
    for bid in builder_card_ids(card["body"]):
        linked, _where = load_builder_card(bid)
        found |= implementer_families(bid, _depth=depth + 1, _seen=seen, _card=linked)
    return found


def implementer_families(
    task_id: str, *, _depth: int = 0, _seen: frozenset | None = None,
    _card: dict | None = None, measured_only: bool = False,
) -> set[str]:
    """Implementer families of a card: its own measured runs, else (verdict cards only)
    the durable machine declaration / BUILDER: declaration backed by a citation.

    ``_depth`` / ``_seen`` are internal recursion guards (cap 4, cycle = no evidence).
    ``_card`` is an ALREADY-RESOLVED card dict for ``task_id``, passed only by a caller
    that resolved it off-board (``load_builder_card``, t_6a8403da). It does not widen the
    lookup: with no ``_card`` the old ``load_card`` call runs unchanged, so a card the
    allowlist cannot see still measures nothing here.

    ``measured_only=True`` returns the MEASURED set only -- no declaration can enter. Used
    by the authoritative resolver so admission and the verdict cannot be moved by prose.
    """
    seen = _seen or frozenset()
    if _depth > _CITATION_MAX_DEPTH or task_id in seen:
        return set()
    card = _card if _card is not None else load_card(task_id)
    if not card:
        return set()
    measured = _own_implementer_families(card)
    if measured:
        return measured
    if measured_only:
        return set()
    body = card["body"]
    if not _is_verdict_card(card) or declaration_fault(body) is not None:
        return set()
    # SHA-5749: a machine-written comment / `builder_family` field is a declared
    # builder source and makes the implementers KNOWN exactly as now-validated
    # declarations do. Without this the verdict plugin (implementer_known) refuses a
    # review card whose only builder evidence is the durable comment it was told to add.
    # The declaration is never labelled measured: it only clears the verdict gate.
    machine = machine_declared_builder_families(card)
    if machine:
        return machine
    declared = declared_builder_families(body)
    if not declared or not _has_citation(body):
        return set()
    evidence = _cited_families(card, _depth, seen | {task_id})
    # A citation constrains a declaration. It never supplies one.
    if not evidence or not evidence <= declared:
        return set()
    return declared


def citation_fault(card) -> str:
    """Why a verdict card's citation refuses it, or "" when this path has no objection.

    Fires only for a verdict card whose own runs measured nothing and whose declaration
    parses. ``card`` is the load_card dict (a task id is accepted too).
    """
    if isinstance(card, str):
        card = load_card(card)
    if not card or not _is_verdict_card(card):
        return ""
    body = card["body"]
    if declaration_fault(body) is not None:
        return ""
    if _own_implementer_families(card):
        return ""
    # A citation is required only of a declaration that names a model family.
    # `BUILDER: human` names none, and a verdict card that declares no builder
    # at all still owes the existing "add BUILDER:" refusal, not this one.
    if not declared_builder_families(body):
        return ""
    if not _has_citation(body, card.get("title") or ""):
        return (
            "missing citation: this verdict card names no graded artifact. Cite it with a "
            "`BUILDER-CARD: t_<id>` line, a `PR #<n> @ <sha>` / `PR #<n> head <sha>` / "
            "`PR <owner/repo>#<n> head <sha>` line, or a "
            "`GRADED: <path> @ <sha>` line."
        )
    declared = declared_builder_families(body)
    if not declared:
        return ""
    evidence = _cited_families(card, 0, frozenset({card["id"]}))
    if evidence and not evidence <= declared:
        return (
            f"builder citation contradicts the declaration: BUILDER declares {sorted(declared)} "
            f"but the cited artifact's families are {sorted(evidence)}. "
            "Fix the declaration or the citation."
        )
    if not evidence and not _pr_citation_backs_declaration(body, card.get("title") or ""):
        return (
            "builder unknown: citation resolved to no measured family; "
            "a BUILDER: declaration cannot supply one."
        )
    return ""


def contradiction_fault(card) -> str:
    """A declared builder family the cited artifact's own evidence rules out, or "".

    Empty unless the card is a verdict card, its own runs measured nothing, it cites a
    graded artifact, and that artifact's measured families are not among the declared
    ones. A missing citation is not a contradiction; that case is named separately.
    """
    fault = citation_fault(card)
    return fault if fault.startswith("builder citation contradicts") else ""


def _session_run_id(card: dict, session_id: str) -> int | None:
    if not session_id:
        return None
    for run in _runs(card["db"], card["id"]):
        meta = _payload(run["metadata"])
        if session_id in {meta.get("worker_session_id"), meta.get("session_id")}:
            return run["id"]
        if _owner_session(card["db"], run["id"]) == session_id:
            return run["id"]
    return None


def _claim_source_status(db: str, run_id: int) -> str:
    try:
        con = _connect(Path(db))
    except sqlite3.Error:
        return ""
    try:
        row = con.execute(
            "SELECT payload FROM task_events WHERE run_id=? AND kind='claimed' ORDER BY id DESC LIMIT 1",
            (run_id,),
        ).fetchone()
    except sqlite3.Error:
        return ""
    finally:
        con.close()
    if not row:
        return ""
    return str(_payload(row["payload"]).get("source_status") or "")


# --- t_35185d64: a review run is decided by the CLAIM, not by the card or the profile --------
#
# Two things must never happen at merge time, and both need the same fact - WHICH of this
# card's runs are REVIEW runs:
#   (a) the judge measured as an implementer of the round it judges, which puts the judge's
#       OWN family in `forbidden` and refuses it naming itself (t_a8e44304: served=['xai']
#       forbidden=['deepseek','xai']);
#   (b) the builder's own hand-off run colliding with the builder set, which refuses a
#       genuinely independent reviewer with "same-family review" (t_4a613681).
# The claim carries the fact. `claim_review_task` CASes `review -> running` and writes
# `event_extra={"source_status": "review"}` (hermes_cli/kanban_db.py:2582); `claim_task`
# CASes `ready -> running` and writes no key at all (kanban_db.py:2547). Those two are the
# ONLY callers of `_claim_and_open_run`, so the absent key is not missing data: it is the
# dispatcher's own encoding of a `ready` claim. Measured on the bank-readiness board
# 2026-12-01: 12,617 `claimed` events, 1,446 carry `source_status`, every one `"review"`,
# and no other value appears.
#
# A claim written by an older dispatcher (or any writer that omits the key) still gets the
# same answer: the status at claim time is RECONSTRUCTED from the card's own event stream,
# and `_status_at_claim` reports which route fired so the verdict names it. It never
# guesses - with no evidence either way it answers `ready`, the default the dispatcher
# itself uses (`_retry_status_for_run`).
_CLAIM_STATUS_EVENTS = {
    "created": "status",          # payload["status"]
    "promoted": "ready",
    "unblocked": "ready",
    "dependency_wait": "todo",
    "review_requested": "review",
    "completed": "done",
    "blocked": "blocked",
    "claimed": "running",
}
_CLAIM_SOURCE_STATUS = "claim source_status"
_CLAIM_STATUS_MEMO: dict[tuple[str, str], dict[int, dict]] = {}


def _status_before(marks: list, claim_id: int) -> tuple[str, str]:
    """(status the card was in just before `claim_id`, how that was established).

    Reads the card's own recorded events newest-first and stops at the first one that moves
    the status. Nothing is inferred from a profile, an assignee or a title: this is the same
    event stream the board renders.
    """
    for mark in reversed(marks):
        if int(mark["id"]) >= claim_id:
            continue
        kind = mark["kind"]
        payload = _payload(mark["payload"])
        if kind == "created":
            status = str(payload.get("status") or "").strip().lower() or "ready"
        elif kind == "blocked":
            status = str(payload.get("source_status") or "").strip().lower() or "blocked"
        else:
            status = _CLAIM_STATUS_EVENTS[kind]
        return status, f"event {mark['id']} {kind}"
    # No status-bearing event precedes the claim. `claim_review_task` ALWAYS writes the key,
    # so a keyless claim with no history can only be `claim_task`'s `ready` CAS.
    return "ready", "dispatcher default (keyless claim, no status event before it)"


def _status_at_claim(db: str, task_id: str) -> dict[int, dict]:
    """Per run of this card: {"status": <status at claim time>, "how": <evidence>}.

    One pass per card, memoised for the process (`merge_check` clears the memo, so a fixture
    rewritten under the same path is re-read).
    """
    key = (str(db), str(task_id))
    if key in _CLAIM_STATUS_MEMO:
        return _CLAIM_STATUS_MEMO[key]
    out: dict[int, dict] = {}
    _CLAIM_STATUS_MEMO[key] = out
    if not db or not task_id:
        return out
    try:
        con = _connect(Path(db))
    except sqlite3.Error:
        return out
    kinds = tuple(_CLAIM_STATUS_EVENTS)
    try:
        claims = con.execute(
            "SELECT id, run_id, payload FROM task_events WHERE task_id=? AND kind='claimed'"
            " AND run_id IS NOT NULL ORDER BY id",
            (task_id,),
        ).fetchall()
        marks = con.execute(
            f"SELECT id, kind, payload FROM task_events WHERE task_id=? AND kind IN"
            f" ({','.join('?' * len(kinds))}) ORDER BY id",
            (task_id, *kinds),
        ).fetchall()
    except sqlite3.Error:
        return out
    finally:
        con.close()
    for claim in claims:
        declared = str(_payload(claim["payload"]).get("source_status") or "").strip().lower()
        if declared:
            how = _CLAIM_SOURCE_STATUS
            status = declared
        else:
            status, how = _status_before(marks, int(claim["id"]))
        out[int(claim["run_id"])] = {"status": status, "how": how}
    return out


def _runs_claimed_from_review(db: str, task_id: str) -> set[int]:
    """Run ids of this card whose OWN claim came from the review column.

    The one review signal that is a fact about the RUN rather than about the session
    that happens to be asking (`is_reviewer_run`'s other signals are the card's status
    and the newest hand-off, both of which are the same for every run of the card).
    A run claimed from `review` IS the review: it must not be measured as an
    implementer of the round it judges, or the gate measures the judge's own family
    from the judge's own run and refuses it naming its own family (t_3bd31b4e run
    13247: a `cc` judge, `served=['minimax'] forbidden=['deepseek','minimax','xai']`).
    Measured on the bank-readiness board: 1,378 claims carry a `source_status`.

    t_35185d64: the status at claim time, not the presence of one key, is what decides this.
    `_status_at_claim` reads `source_status` when a claim carries it and otherwise
    reconstructs the same fact from the card's events, so a review claimed by a writer that
    omitted the key is still classified as a review - and a keyless claim from `ready` is
    still an implementer claim. Requirement 3's alternative ("fall back to the task status at
    claim time") is this; it is not a widening, because the fallback answers `review` only
    where the card's own events say the card WAS in review.
    """
    return {
        run_id
        for run_id, info in _status_at_claim(db, task_id).items()
        if info["status"] == "review"
    }


def claim_status_notes(card: dict) -> list[str]:
    """Audit lines naming every claim classified WITHOUT a `source_status` (t_35185d64 T5).

    Printed with the verdict so a reader can see that the classification came from the card's
    events rather than from the claim payload, and which event it came from.
    """
    notes: list[str] = []
    for run_id, info in sorted(_status_at_claim(card.get("db") or "", card.get("id") or "").items()):
        if info["how"] == _CLAIM_SOURCE_STATUS or info["status"] != "review":
            continue
        notes.append(
            f"claim run {run_id}: no source_status; status at claim time = 'review'"
            f" ({info['how']}) - classified as a REVIEW run"
        )
    return notes


def _is_review_run(card: dict, run: sqlite3.Row) -> bool:
    """True when this run performed the REVIEW of this card rather than work on it.

    Three named sources, every one a fact about this RUN:
      * its claim came from the review column (`_runs_claimed_from_review`, which reads the
        claim payload and falls back to the card's own events);
      * its profile is a reviewer profile (`_REVIEWER_PROFILES`) - unchanged, and as of
        t_35185d64 no longer NECESSARY: a grok-specialist / codex / nodecode / critic judge
        claims from review and is classified by that claim, so the allowlist stops being the
        only door;
      * it is a doctrine-sanctioned orchestrator-recorded verdict (`_orchestrator_recorded`).
    """
    if int(run["id"]) in _runs_claimed_from_review(card.get("db") or "", card.get("id") or ""):
        return True
    if (run["profile"] or "").strip().lower() in _REVIEWER_PROFILES:
        return True
    return bool(_orchestrator_recorded(run, card["db"]))


# t_35185d64 ROUND 2 (reviewer Critical; operator direction 2026-12-01). The review dimension
# has THREE states, not two, and the empty set was doing double duty for two of them:
#
#   * "the reviewer's family was MEASURED and is disjoint from the builder" - proof, may pass;
#   * "a review run EXISTS but its family could not be MEASURED" - NO proof, must refuse.
#
# `_families_of_run` is empty for a review run that never resolved an owned served session: a
# `rate_limited`, `blocked` or `crashed` review run has no session of its own, so nothing it
# answered can be measured. Round 1 returned `set()` for both, the caller handed that set to
# `refuse_reason(..., served_known=True)` (skipping the live "cannot prove what answered" branch)
# and `set() & forbidden` is empty -> no refusal -> rc 0 = PASS. The printed audit line was
# IDENTICAL to a measured-disjoint PASS, so the evidence showed a forbidden family inside `served`
# while the exit code said PASS. Measured 2026-12-01, round-1 bytes vs live: t_835cb62b 8 -> 0,
# t_e611b8a4 8 -> 0, t_fc554d9f 8 -> 0. A gate that cannot see the evidence must not resolve that
# in the permissive direction: an unmeasurable reviewer is NOT an independent reviewer.
REVIEW_NONE = "no-review-run"     # no classifiable review run on this card
REVIEW_MEASURED = "measured"      # every classifiable review run resolved a served family
REVIEW_UNMEASURED = "unmeasured"  # >=1 classifiable review run resolved NOTHING
NOTE_RUNS = 8                     # per-run detail in the audit line up to this many review runs
MAX_UNMEASURED_LINES = 40         # per-run refusal lines before the rest are listed as run ids


def review_runs_of(card: dict) -> list[tuple[int, str, str, set[str]]]:
    """`(run id, profile, outcome, families)` for each classifiable review run, oldest first.

    `families` is the run's MEASURED family, resolved through the gate's own evidence order: the
    run's served session, else a doctrine-sanctioned orchestrator-recorded declaration
    (`_orchestrator_recorded_families`, the same source `served_families_of` trusts at its
    recorded-verdict branch). A declaration that does not resolve to the recorded reviewer session
    returns empty, so it cannot manufacture evidence.
    """
    rows: list[tuple[int, str, str, set[str]]] = []
    for run in sorted(_runs(card["db"], card["id"]), key=lambda row: int(row["id"])):
        if _is_review_run(card, run):
            rows.append(
                (
                    int(run["id"]),
                    (run["profile"] or "") or "?",
                    (run["outcome"] or "") or "",
                    _review_run_families(card, run),
                )
            )
    return rows


def _review_run_families(card: dict, run: sqlite3.Row) -> set[str]:
    """The family a review run MEASURED: its served session, else its recorded declaration."""
    if _orchestrator_recorded(run, card["db"]):
        recorded = _orchestrator_recorded_families(card, card["id"], run)
        if recorded:
            return recorded
    return _families_of_run(card, run)


def review_classification(
    card: dict, served: set[str]
) -> tuple[set[str], str, list[tuple[int, str, str, set[str]]]]:
    """`(collision set, state, review runs)` - the ONE place the review dimension is decided.

    `collision` is all `refuse_reason` may see: the MEASURED review-run families intersected with
    `served`. The intersection is load-bearing - `_families_of_run` is session-wide, so a review
    session that served some other family earlier in its life would otherwise drag that family in
    (measured: 13 cards whose live verdict is rc 0 would have been refused rc 8 by the
    un-intersected set, e.g. t_bfb719cd refused on an `xai` its review run's SESSION had served).
    Falling back to the union when the intersection is empty is the other half of round 1's
    Critical: on such a card every family in `served` is an implementer family already in
    `forbidden`, so the union collides the builder with itself.

    `state` is the fail-closed carrier, and it is what `_merge_check` decides on:
      REVIEW_NONE       - no classifiable review run: `served` unchanged, the old union, the old
                          refusals, byte for byte (this is the only path that returns `served`);
      REVIEW_MEASURED   - every classifiable review run resolved a family: `collision` is proof
                          and may pass when disjoint;
      REVIEW_UNMEASURED - at least one classifiable review run resolved NOTHING: refuse (rc 18,
                          `NO_FAMILY_MEASURABLE <card> <run>`). This state is NEVER allowed to
                          reach `refuse_reason` as an empty set presented as proof.
    """
    runs = review_runs_of(card)
    if not runs:
        return served, REVIEW_NONE, []
    measured: set[str] = set()
    for _run_id, _profile, _outcome, families in runs:
        measured |= families
    collision = (measured & served) if measured else set()
    state = REVIEW_MEASURED if all(row[3] for row in runs) else REVIEW_UNMEASURED
    return collision, state, runs


def review_answer_families(card: dict, served: set[str]) -> set[str]:
    """The COLLISION SET only (`review_classification(card, served)[0]`) - NEVER a verdict.

    Kept because round 1's reproducers call it. It is empty BOTH for a measured-disjoint reviewer
    and for an unmeasurable one, which is exactly the ambiguity the reviewer's Critical named, so
    the decision lives in `review_classification`'s state and `_merge_check` reads that state.
    """
    return review_classification(card, served)[0]


def review_family_state(card: dict) -> tuple[str, list[tuple[int, str, str, set[str]]]]:
    """The probe `_merge_check` fails closed on: `(state, review runs)`."""
    _collision, state, runs = review_classification(card, set())
    return state, runs


def review_state_note(
    state: str, runs: list[tuple[int, str, str, set[str]]], collision: set[str]
) -> str:
    """Additive audit line that makes a PASS explainable (reviewer finding 4).

    Names every run read as a review run, its family when measured and `UNMEASURED` when not, and
    the collision set actually used. Printed only when the card holds a review run, so a card with
    none keeps the live gate's stdout byte for byte. Beyond NOTE_RUNS the per-run list is collapsed
    to counts + run ids: one card on this board carries 96 review runs and the line was 4 KB.
    """
    if not runs:
        return ""
    if len(runs) <= NOTE_RUNS:
        parts = []
        for run_id, profile, outcome, families in runs:
            outcome_note = f" outcome={outcome}" if outcome else ""
            families_note = f"={sorted(families)}" if families else "=UNMEASURED"
            parts.append(f"review run {run_id} ({profile}{outcome_note}){families_note}")
        detail = "; ".join(parts)
    else:
        measured = sum(1 for row in runs if row[3])
        ids = [str(row[0]) for row in runs]
        detail = (
            f"{len(runs)} review runs ({measured} measured, {len(runs) - measured} unmeasured);"
            f" run ids {', '.join(ids[:4])} ... {', '.join(ids[-2:])}"
        )
    if state == REVIEW_MEASURED:
        tail = f"collision set (reviewed & served) = {sorted(collision)}"
    else:
        tail = (
            f"collision set = {sorted(collision)} - a review run's family is UNMEASURABLE"
            " (refused, never passed)"
        )
    return f"review state={state}: {detail}; {tail}"


def unmeasured_review_refusal(card_id: str, runs: list[tuple[int, str, str, set[str]]]) -> str:
    """The named fail-closed state: one `NO_FAMILY_MEASURABLE <card> <run>` per unmeasured run.

    Every unmeasured run id appears in the output; past MAX_UNMEASURED_LINES the remaining ids are
    on one final line so a grep for `NO_FAMILY_MEASURABLE <card>` still enumerates all of them.
    """
    bad = [row for row in runs if not row[3]]
    lines = [
        f"NO_FAMILY_MEASURABLE {card_id} {run_id}"
        f" (profile={profile}{', outcome=' + outcome if outcome else ''})"
        for run_id, profile, outcome, _families in bad[:MAX_UNMEASURED_LINES]
    ]
    if len(bad) > MAX_UNMEASURED_LINES:
        rest = [str(row[0]) for row in bad[MAX_UNMEASURED_LINES:]]
        lines.append(
            f"NO_FAMILY_MEASURABLE {card_id} +{len(rest)} more unmeasured run(s): {', '.join(rest)}"
        )
    lines.append(
        f"cannot prove the reviewing family: {len(bad)} of {len(runs)} classifiable review run(s) "
        "resolved no served family (a rate_limited / blocked / crashed review run owns no session, "
        "so nothing it answered can be measured). An unmeasurable reviewer is not a provably "
        "independent reviewer, so this card is REFUSED (rc 18) instead of passing on an empty "
        "collision set."
    )
    return "\n".join(lines)


def is_reviewer_run(task_id: str, session_id: str) -> bool:
    """True when this session is recording a review, not implementing a rework."""
    card = load_card(task_id)
    if not card:
        return False
    if card.get("status") == "review":
        return True
    run_id = _session_run_id(card, session_id)
    if run_id is not None and _claim_source_status(card["db"], run_id) == "review":
        return True
    handoffs = _events(card["db"], task_id, ("review_requested", "changes_requested"))
    if not handoffs or run_id is None:
        return False
    latest = handoffs[-1]
    if latest["kind"] != "review_requested":
        return False
    return run_id > (latest["run_id"] or 0)


def last_request_changes_families(task_id: str) -> set[str] | None:
    """None if no REQUEST_CHANGES. Empty set if that run's family cannot be proved."""
    card = load_card(task_id)
    if not card:
        return None
    events = _events(card["db"], task_id, ("changes_requested",))
    if not events:
        return None
    run_id = events[-1]["run_id"]
    for run in _runs(card["db"], task_id):
        if run["id"] == run_id:
            return _families_of_run(card, run)
    return set()


_ANY_TASK_RE = re.compile(r"\bt_[0-9a-f]{8}\b", re.I)


def verified_card_id(title: str, body: str) -> str | None:
    text = f"{title or ''}\n{body or ''}"
    match = _VERIFY_RE.search(text)
    if match:
        return match.group(1)
    # Fallback (11-15, t_d6711a83): AR-VERIFY bodies routinely cite the reviewed
    # card as "verbatim from the AR verdict, card t_1470b087 comment 6975" instead
    # of the literal "findings of t_<id>". With no match, `forbidden` kept only the
    # builder family, so a verifier served by the REVIEWER's own family passed the
    # gate against that reviewer's findings. Bind the first mentioned card whose
    # assignee is a reviewer profile, so naming the PR or builder card cannot win.
    for tok in _ANY_TASK_RE.findall(text):
        other = load_card(tok)
        if not other:
            continue
        if (other.get("assignee") or "").strip().lower() in _REVIEWER_PROFILES:
            return tok
    return None


def _ancestor_contribution(parent_id: str) -> set[str]:
    """What a parent adds to a descendant's forbidden set: implementer families only.

    A review card produced a verdict, not an artifact, so it contributes nothing —
    its served family is the reviewer's, and forbidding that family removes a legal
    reviewer (t_bcae18d7: AR parents served deepseek). A non-review parent contributes
    the families that implemented it, never the families that served a review of it.
    """
    parent = load_card(parent_id)
    if not parent or is_review_title(parent.get("title") or ""):
        return set()
    return implementer_families(parent_id)


def forbidden_families(task_id: str, *, _depth: int = 0, _measured: set[str] | None = None) -> set[str]:
    """``_measured``: the implementer set the caller ALREADY measured for this card.

    Only a caller that has measured it may pass it (``_merge_check`` does, right before it
    unions the same set in). Used by the last-resort fallback below so the gate does not
    walk the runs twice on a bodyless card. It never adds a family the caller did not
    measure, and an empty/absent value leaves the fallback exactly as it was.
    """
    card = load_card(task_id)
    if not card:
        return set()
    # SHA-5749 (AR F2/F3): ONE resolver. Measured implementation lineage is authoritative;
    # the durable machine declarations (comment / authorized `builder_family` field) and then
    # body prose are fallback-only. A body token can neither widen nor narrow a measured
    # builder set, so a false `BUILDER: xai` line cannot clear a measured deepseek review.
    found, _builder_source, _builder_gap = authoritative_builder_families(card)
    found = set(found)
    # An AR card's declared REVIEWER is the family that must be PERMITTED; an
    # AR-VERIFY card's is a second family that must be EXCLUDED. Same body line,
    # opposite meaning -> branch on the card kind before discarding.
    if "ar-verify" not in card["title"].lower():
        declared_reviewer = declared_reviewer_family(card["body"])
        if declared_reviewer and (found - {declared_reviewer}):
            found.discard(declared_reviewer)
    # Added AFTER the declared-reviewer discard: an explicit "forbidden" line outranks it.
    found |= card_text_forbidden(card["body"])
    if _depth == 0:
        # Every parent contributes its implementer families, bound or not. A review
        # parent contributed a reviewer family under served_families_of; that leak is
        # the defect. Binding still never shrinks this set.
        for parent_id in _parent_ids(card["db"], task_id):
            found |= _ancestor_contribution(parent_id)
        if "ar-verify" in card["title"].lower():
            verified = verified_card_id(card["title"], card["body"])
            if verified and verified != task_id:
                # Reviewer family of the card this one verifies: its served runs
                # plus the same body source (family_guard / BUILDER line).
                found |= served_families_of(verified)
                other = load_card(verified)
                if other:
                    found |= builder_families(other["body"])
    if not found and _depth == 0:
        # DECLARATION-FIRST, MEASUREMENT SECOND. With no `BUILDER:` line, no parent
        # contribution and no text-forbidden family this returned the empty set, which
        # reads as "nothing forbidden" (AR, t_fe2b963a post-filing) while the card's own
        # implementing run had deepseek on record. Fall back to the runs. In _merge_check
        # this is a no-op whenever `measured` is non-empty -- that union already carries
        # the same set -- so it cannot move a gate verdict by itself; it stops the OTHER
        # callers (a reviewer's operator, forbidden-shrink-check, claim-warning) reading
        # an empty set off a bodyless card.
        if _measured:
            # The caller already measured this card (the gate unions the same set in one
            # line later). Reuse it: identical answer, no second run walk on the merge
            # gate's hot path.
            found |= _measured
        else:
            found |= _builder_families_from_runs(card)[0]
    return found


def refuse_reason(
    *, served: set[str], forbidden: set[str], served_known: bool, implementer_known: bool = True
) -> str | None:
    """``implementer_known=False``: the caller asked for implementer families and measured none.

    An empty measurement is "unknown", never "cleared", even when a BUILDER: line made
    ``forbidden`` non-empty. The default keeps callers that never measure implementers unchanged.
    """
    if not forbidden:
        return "builder unknown: add `BUILDER: <family>` to the card body"
    if not implementer_known:
        return (
            "builder unknown: implementer families unmeasured (no implementer run resolved a served session); "
            "a BUILDER: line alone cannot clear the reviewer. Block the card with kind=capability ENGINE-TRUTH."
        )
    if not served_known:
        return "cannot prove what answered (served-family history empty)"
    hit = set(served) & set(forbidden)
    if hit:
        return (
            "verdict refused: same-family review. "
            f"served={sorted(served)} forbidden={sorted(forbidden)}. "
            "Block the card with kind=capability ENGINE-TRUTH."
        )
    return None


def rework_refuse(served: set[str], reviewer_families: set[str] | None) -> str | None:
    """F7. None means no REQUEST_CHANGES to compare, or the families are independent."""
    if reviewer_families is None:
        return None
    if not reviewer_families:
        return (
            "rework refused: cannot prove the family that recorded the last REQUEST_CHANGES. "
            "Block the card with kind=capability ENGINE-TRUTH."
        )
    if not served:
        return (
            "rework refused: cannot prove what answered (served-family history empty). "
            "Block the card with kind=capability ENGINE-TRUTH."
        )
    if set(served) & set(reviewer_families):
        return (
            "rework refused: served family matches the family that recorded the last REQUEST_CHANGES. "
            f"served={sorted(served)} reviewer={sorted(reviewer_families)}. "
            "Block the card with kind=capability ENGINE-TRUTH."
        )
    return None


def _state_path(session_id: str) -> Path:
    return state_dir() / f"{_safe_sid(session_id)}.json"


def _read_state(path: Path) -> dict:
    if not path.exists():
        return {"calls": []}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError:
        return {"calls": []}
    if not isinstance(data, dict):
        return {"calls": []}
    data.setdefault("calls", [])
    return data


def record_served(session_id: str, model: str, provider: str) -> str | None:
    """Append one served (model, provider) -> family. Crash-safe enough to resume."""
    path = _state_path(session_id)
    fam = provider_family(model, provider)
    lock_path = path.with_suffix(".lock")
    with lock_path.open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        data = _read_state(path)
        data["calls"].append({
            "ts": time.time(),
            "model": model,
            "provider": provider,
            "family": fam,
        })
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(data))
        os.replace(tmp, path)
        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
    return fam


def session_families(session_id: str) -> set[str]:
    if not session_id or not _SID_RE.match(session_id):
        return set()
    data = _read_state(_state_path(session_id))
    return {c["family"] for c in data.get("calls", []) if isinstance(c, dict) and c.get("family")}


def log_exception() -> None:
    path = state_dir() / "errors.log"
    with path.open("a") as fh:
        fh.write(traceback.format_exc())
        fh.write("\n")




# --- Linear SHA-n sink (2026-11-11) -----------------------------------------------------------------
# Fleet-pulled ARs land on Linear, not on a kanban card, so load_card() can never resolve
# "SHA-4610" and the family gate refused every approved PR with rc=15 "cannot load card".
# This sink resolves the SAME evidence ar-verdict-text.py already accepts as a verdict sink:
# the Linear issue's own AR comment. Families come from the canonical resolver
# (fleet_family.provider_family); anything unprovable fails closed. No accept: override.
HA = Path.home() / ".hermes" / "hermes-agent"
SHA_ID_RE = re.compile(r"^SHA-\d+$")
LINEAR_Q = ("query($id:String!){issue(id:$id){identifier title description "
            "comments(first:100){nodes{body createdAt}}}}")
_AR_HEAD = re.compile(r"^\*\*AR\*\*\s+hand:")
_AR_VERDICT = re.compile(r"\*\*(APPROVE|REQUEST_CHANGES)\*\*")
_META = re.compile(r"\(([^)]*)\)")
_SERVED_FIELD = re.compile(r"(?<!builder )\bserved\s+([^;\s]+)")
_BUILDER_FIELD = re.compile(r"\bbuilder served\s+([^;\s]+)")


class LinearCredentialMissing(Exception):
    """The merge path supplied no readable Linear credential. Fail closed."""


def _linear_key() -> str:
    """Credential the merge path can supply: LINEAR_KEY_FILE, else the 0600
    state file. An env LINEAR_API_KEY is accepted only when no file is named,
    because safe-merge.sh does not export one. Never returns a partial key:
    a named file that is missing, group-readable, or empty is a hard miss."""
    named = os.environ.get("LINEAR_KEY_FILE", "").strip()
    path = Path(named) if named else Path.home() / ".hermes" / "state" / "linear-api-key"
    try:
        mode = path.stat().st_mode
    except OSError:
        if named:
            raise LinearCredentialMissing(f"linear key missing: {path}")
    else:
        if mode & 0o077:
            raise LinearCredentialMissing(f"linear key unreadable: {path} mode {oct(mode & 0o777)}")
        try:
            key = path.read_text().strip()
        except OSError as exc:
            raise LinearCredentialMissing(f"linear key missing: {path}") from exc
        if not key:
            raise LinearCredentialMissing(f"linear key missing: {path}")
        return key
    key = os.environ.get("LINEAR_API_KEY", "").strip()
    if not key:
        raise LinearCredentialMissing("linear key missing: no LINEAR_KEY_FILE and no LINEAR_API_KEY")
    return key


def _linear_fetch_here(ident: str):
    """In-process Linear fetch. The key comes from a file the merge path can
    pass; the hermes venv secret loader is not on this path, so a system
    python3 can resolve it."""
    import urllib.request
    key = _linear_key()
    req = urllib.request.Request(
        "https://api.linear.app/graphql",
        data=json.dumps({"query": LINEAR_Q, "variables": {"id": ident}}).encode(),
        headers={"Content-Type": "application/json", "Authorization": key},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        d = json.loads(r.read() or b"{}")
    if d.get("errors"):
        return None
    return (d.get("data") or {}).get("issue") or None


def linear_issue(ident: str):
    """Issue dict, or None when the fetch itself failed. A missing credential is
    not a fetch failure: it propagates so the caller can name it and refuse."""
    venv = HA / "venv"
    try:
        if (venv / "bin" / "python3").exists() and Path(sys.prefix).resolve() != venv.resolve():
            p = subprocess.run(
                [str(venv / "bin" / "python3"), str(Path(__file__).resolve()), "--linear-json", ident],
                capture_output=True, text=True, timeout=90)
            err = (p.stderr or "").strip().splitlines()
            if err and err[-1].startswith("linear key "):
                raise LinearCredentialMissing(err[-1])
            return json.loads(p.stdout or "null")
        return _linear_fetch_here(ident)
    except LinearCredentialMissing:
        raise
    except Exception:
        return None


def linear_ar_heads(issue: dict) -> list[str]:
    """Head line of every verdict-bearing AR comment, oldest first.

    Only '**AR** hand:...' comments carry a verdict. '**AR VOID**', '**AR BLOCKED**' and
    '**AR REQUEUED**' are puller bookkeeping and never reviewed the PR, so they are not
    evidence of what answered.
    """
    nodes = list((issue.get("comments") or {}).get("nodes") or [])
    nodes.sort(key=lambda c: str(c.get("createdAt") or ""))
    out = []
    for c in nodes:
        body = c.get("body") or ""
        for raw in body.split("\n"):
            line = raw.strip()
            if _AR_HEAD.search(line) and _AR_VERDICT.search(line):
                out.append(line)
                break
    return out


def _split_provider_model(field: str):
    """'provider/model' where the model may itself contain slashes."""
    field = (field or "").strip()
    if "/" not in field:
        return field, ""
    provider, _, model = field.partition("/")
    return provider, model


def linear_families(head: str):
    """(served_family, builder_family) from one AR head line, or (None, None).

    The puller writes: '**AR** hand:<h> engine:<e> run `<id>` (pinned <model>/<provider>;
    served <provider>/<model>; builder served <provider>/<model>): **APPROVE**'
    """
    m = _META.search(head)
    meta = m.group(1) if m else head
    sv = _SERVED_FIELD.search(meta)
    bv = _BUILDER_FIELD.search(meta)
    if not sv or not bv:
        return None, None
    s_prov, s_model = _split_provider_model(sv.group(1))
    b_prov, b_model = _split_provider_model(bv.group(1))
    return provider_family(s_model, s_prov), provider_family(b_model, b_prov)


def linear_merge_check(card_id: str) -> tuple[int, str]:
    """Family gate for a Linear SHA-n issue. Same rule, same resolver, same fail-closed
    posture as the kanban path: unknown builder -> 17, unprovable reviewer -> 18,
    same family -> 8, unreadable issue -> 15, missing credential -> 15 with the
    credential's own one-line reason. No accept: override."""
    try:
        issue = linear_issue(card_id)
    except LinearCredentialMissing as exc:
        return EXIT_CANNOT_LOAD, str(exc)
    if not issue:
        return EXIT_CANNOT_LOAD, f"cannot load Linear issue {card_id}"
    heads = linear_ar_heads(issue)
    if not heads:
        return EXIT_NOT_REVIEW, f"no verdict-bearing **AR** comment on {card_id}"
    head = heads[-1]
    served, builder = linear_families(head)
    if not builder:
        return EXIT_UNKNOWN_BUILDER, (
            f"builder family unprovable from the AR comment on {card_id}: {head}"
        )
    if not served:
        return EXIT_CANNOT_PROVE, f"cannot prove what answered on {card_id}: {head}"
    evidence = f"served={sorted([served])} forbidden={sorted([builder])}"
    reason = refuse_reason(served={served}, forbidden={builder}, served_known=True)
    if reason:
        return EXIT_SAME_FAMILY, f"{evidence}\n{reason}"
    return EXIT_PASS, evidence


# 11-12 DIRECT-RUN EVIDENCE: an AR run launched by the orchestrator via ~/orchestrator/grok-run.sh
# (dispatcher slots stalled) has no agent.log session, so served_families_of() is empty and the
# merge gate refused a real cross-family APPROVE (PR #3536). Prove the served family from the
# harness's own append-only records instead, fail-closed: COMMAND_LOG block for grok-run whose
# order file names this card ("kanban card <id> owns this"), exit 0, and whose run log carries
# "VERDICT: <word> @ <head sha from the card title>". Model = the block's "- model:" line, else
# the script default grok-4.7 (blocks written before the model line existed). grok CLI = xAI only.
_DIRECT_CMD_LOG = Path.home() / "orchestrator" / "COMMAND_LOG.md"
_TITLE_SHA_RE = re.compile(r"@\s*([0-9a-f]{40})")


def direct_run_families(card_id: str, title: str) -> set[str]:
    m = _TITLE_SHA_RE.search(title or "")
    if not m or not _DIRECT_CMD_LOG.exists():
        return set()
    sha = m.group(1)
    found: set[str] = set()
    for block in _DIRECT_CMD_LOG.read_text(errors="replace").split("\n## ")[1:]:
        head = block.split("\n", 1)[0]
        if not head.rstrip().endswith(" grok-run"):
            continue
        fields = {}
        for line in block.splitlines()[1:]:
            if line.startswith("- ") and ": " in line:
                k, _, v = line[2:].partition(": ")
                fields[k.strip()] = v.strip()
        # no exit-line check: concurrent grok-run.sh instances append end/exit lines to whichever
        # block is last in COMMAND_LOG (interleaved, seen 11-12), so exit lines are not per-block.
        # The bound evidence is the order file + the verdict@sha in that run's own log.
        try:
            order = Path(fields.get("order", "")).read_text(errors="replace")
            log = Path(fields.get("log", "")).read_text(errors="replace")
        except OSError:
            continue
        if f"kanban card {card_id} owns this" not in order:
            continue
        if not re.search(r"VERDICT:\s*(APPROVE|REQUEST_CHANGES)\s*@\s*" + sha, log):
            continue
        fam = provider_family(fields.get("model") or "grok-4.7", "xai-oauth")
        if fam:
            found.add(fam)
    return found


def unresolved_implementer_sessions(task_id: str) -> list[str]:
    """Implementer runs that SUPPLIED a worker_session_id which does not resolve (§8).

    Ownership uses the existing profile-scoped lookup only (`_families_for_session`:
    lookup_served_pairs under the card assignee, then the run profile). A supplied
    session that yields no served pair under those profiles has no resolvable owner, so
    the implementer set is unprovable. A run that supplied NO session is a missing
    measurement, not an unresolved owner: it is skipped here and stays rc17 upstream.
    Covers this card, each loadable BUILDER-CARD, and each bound parent, over the same
    run round `implementer_families` reads.
    """
    card = load_card(task_id)
    if not card:
        return []
    cards = [card]
    for bid in builder_card_ids(card["body"]):
        linked = load_card(bid)
        if linked is not None:
            cards.append(linked)
    for pid in _bound_parents(card)[0]:
        parent = load_card(pid)
        if parent is not None:
            cards.append(parent)
    bad: list[str] = []
    for c in cards:
        runs = sorted(_runs(c["db"], c["id"]), key=lambda r: r["id"])
        start = 0
        for idx, run in enumerate(runs):
            if _records_review_verdict(run, c["db"]):
                start = idx + 1
        scope = runs[start:]
        if not _families_of_implementer_runs(c, scope):
            scope = runs  # same whole-history fallback as implementer_families
        for run in scope:
            if (run["profile"] or "").strip().lower() in _REVIEWER_PROFILES:
                continue
            # An attestation's session is the operator's vouch, not the build's.
            if is_attestation_run(run):
                continue
            meta = _payload(run["metadata"])
            sid = str(meta.get("worker_session_id") or meta.get("session_id") or "").strip()
            if sid and not _families_for_session(c, run, sid):
                bad.append(f"{c['id']} run {run['id']} session {sid}")
    return bad


def measured_implementer_families(
    task_id: str, *, _provenance: list[str] | None = None, measured_only: bool = False
) -> tuple[set[str], str | None]:
    """Implementer families from this card, each BUILDER-CARD, and each parent.

    Returns (families, fail_reason). fail_reason is set only when a
    BUILDER-CARD line is present and does not resolve. A bad pointer fails
    closed even if this card or a parent already measured an implementer.
    Reuses implementer_families; do not write another session/family walker.

    Parents are one level only (task_links where child_id=this card). An
    unlinked card with no BUILDER-CARD and no own measurement stays empty,
    which is the existing fail-closed path.

    ``_provenance``: optional out-list the caller prints. A BUILDER-CARD the allowlist
    cannot see is resolved read-only off-board (``load_builder_card``, t_6a8403da) and
    the board it was found on is appended here, so the verdict records WHERE the builder
    was resolved instead of reporting a re-homed card as nonexistent. Passing no list
    leaves every existing caller's return value untouched.
    """
    card = load_card(task_id)
    if not card:
        return set(), None
    linked: set[str] = set()
    for bid in builder_card_ids(card["body"]):
        linked_card, where = load_builder_card(bid)
        if linked_card is None:
            return set(), (
                f"builder unknown: BUILDER-CARD {bid} names a nonexistent task; "
                "implementer families unmeasured (no implementer run resolved a served session); "
                "a BUILDER: line alone cannot clear the reviewer. "
                "Block the card with kind=capability ENGINE-TRUTH."
            )
        if _provenance is not None and where:
            _provenance.append(f"builder card {bid} resolved on board {where}")
        fams = implementer_families(bid, _card=linked_card, measured_only=measured_only)
        if not fams:
            return set(), (
                f"builder unknown: BUILDER-CARD {bid} has no measured implementer session; "
                "implementer families unmeasured (no implementer run resolved a served session); "
                "a BUILDER: line alone cannot clear the reviewer. "
                "Block the card with kind=capability ENGINE-TRUTH."
            )
        # Only a positive PR/head contradiction refuses (exit 17); resolved + measurable
        # with no identifiers to compare is trusted (t_6b917563 §6). The artifact may be
        # DECLARED from either side: the review's own citation, or the builder card's own
        # completion metadata plus the heads its own citation grammar credits (t_27f0c690
        # - a builder card cannot know its PR URL at creation time). A PR number in the
        # builder's BODY is no longer enough to clear it (t_e13bc52b F1), and the refusal
        # says WHICH check fired (t_e13bc52b F4).
        kind = builder_pointer_fault_kind(card, linked_card)
        if kind:
            return set(), _pointer_fault_reason(bid, kind, card, linked_card)
        linked |= fams
    found = implementer_families(task_id, measured_only=measured_only) | linked
    bound, unbound = _bound_parents(card)
    # t_3fc5ca10: a parent may not SUPPLY the implementer families that clear a review
    # unless it POSITIVELY names this card's artifact. ``_bound_parents`` trusts any
    # parent that resolves and does not contradict (t_6b917563 §6), so a review card with
    # no measurable build of its own was cleared by linking any resolvable card that ran
    # on a family other than the reviewer's, without that parent ever naming the
    # artifact: an APPROVE route resting on the ABSENCE of evidence (AR F3, reproduced
    # rc 0 through the real CLI). ``names_same_artifact`` is the module's existing notion
    # of "the same artifact", so a parent that does name it is trusted exactly as before.
    # ``forbidden_families`` still unions EVERY parent's families, bound or not, so this
    # can only shrink the set that CLEARS; the safety set that REFUSES never shrinks and
    # t_6b917563's invariant holds.
    for parent_id in bound:
        parent = load_card(parent_id)
        if parent is None or not names_same_artifact(card, parent):
            continue
        found |= implementer_families(
            parent_id, _card=parent, measured_only=measured_only
        )
    # A build that ran on another host is measured only from the puller's ledger.
    # Card prose (BUILDER: / BUILDER-SERVED:) never reaches this set.
    found |= _remote_build_families(card, _artifact)
    if not found and unbound:
        return found, (
            f"builder unknown: parent {unbound[0]} does not name this artifact; "
            "implementer families unmeasured (no implementer run resolved a served session); "
            "a BUILDER: line alone cannot clear the reviewer. "
            "Block the card with kind=capability ENGINE-TRUTH."
        )
    return found, None


# ---------------------------------------------------------------------------
# REWORK-3 item 2: a card the verdict has just moved back to its implementer.
#
# The reviewer's own post-filing measurement of t_fe2b963a read rc 16
# `EXIT_NOT_REVIEW` ("not a review card") on a card that HAD been reviewed, whose
# verdict was filed, and which was back on `cc` reworking -- with its resolved
# builder family (deepseek) reported as an empty `forbidden_families` because the
# body carried no `BUILDER:` line.
# ---------------------------------------------------------------------------
# Statuses that mean the card is back in an implementer's hands. 'review' is the
# only status that keeps the old rc-16 answer (a review card with no verdict yet)
# and the terminal statuses never reach here; an unknown status keeps the old
# answer too -- an allowlist on purpose, fail-closed.
_REWORK_STATUSES = frozenset({"ready", "todo", "running", "blocked", "triage", "scheduled"})


def _builder_families_from_runs(card: dict) -> tuple[set[str], str, str]:
    """Builder families of the artifact this card carries, MEASURED from its own runs.

    `forbidden_families()` is declaration-first, so a card with no `BUILDER:` line and
    no parent contributes nothing and an operator reads the empty set as "nothing
    forbidden" -- while the card's own implementing run has a served family on record.
    Declared evidence still wins; this is the measurement behind it and behind
    `forbidden_families()`'s last-resort fallback.

    Returns (families, provenance, gap). `families` is empty ONLY with a named `gap`,
    never silently. No second session walker: the set is `implementer_families`'
    (round-scoped, same as the gate).

    The provenance is read from each run's OWN payload (`_families_from_metadata`,
    honestly labelled ``declared``) and, when that is silent, from the session the run
    OWNS (``_run_owned_session``, labelled with the session id). It deliberately does
    NOT re-resolve a served family per run: measured on t_9b1a06f9, one
    ``_families_of_run`` call costs ~134 ms (it walks the profile's engine log), so a
    provenance loop over it made ``forbidden_families`` cost ~266 ms on a card with one
    run -- 100x the 2 ms the declaration path costs, on the merge gate's hot path.
    The set is unchanged; only the label's source is cheaper.
    """
    task_id = card["id"]
    fams = implementer_families(task_id)
    origin: list[str] = []
    considered = 0
    for run in sorted(_runs(card["db"], task_id), key=lambda r: r["id"], reverse=True):
        if (run["profile"] or "").strip().lower() in _REVIEWER_PROFILES:
            continue
        if is_attestation_run(run):
            continue
        considered += 1
        declared = _families_from_metadata(run)
        if declared:
            origin.append(f"run {run['id']} ({run['profile']}) declared {sorted(declared)}")
        else:
            sid = _run_owned_session(card, run)
            if sid:
                origin.append(f"run {run['id']} ({run['profile']}) owns session {sid[:8]}")
        if len(origin) == 2:
            break
    if fams:
        return fams, "; ".join(origin) or "no single run names it", ""
    return set(), "", (
        f"no implementer run of {task_id} resolved a served family ({considered} "
        "non-reviewer run(s) considered, none carried a served session or a declared "
        "engine) and the card body declares no `BUILDER: <family>`"
    )


def rework_state(card: dict) -> str | None:
    """The "reviewed / verdict-filed / reworking" reason, or None when it does not apply.

    Applies only when the card is not a review card (title and assignee already
    established by the caller), its status is a WORK status -- so the verdict has
    demonstrably moved it back to an implementer -- the LAST verdict-bearing hand-off
    on it is a reviewer-profile `changes_requested`, and the verdict is real enough
    that `_records_review_verdict` still honours it. Then nothing is under review: the
    card is reworking, and answer "not a review card" throws the filed verdict away.

    Never a pass and never a relaxation: this is a refusal (rc 21) that names the
    state, the filed verdict, where the card sits now, and the builder family.
    """
    task_id = card["id"]
    status = (card.get("status") or "").strip().lower()
    if status not in _REWORK_STATUSES:
        return None
    handoffs = _events(
        card["db"], task_id, ("changes_requested", "review_requested", "completed")
    )
    if not handoffs or handoffs[-1]["kind"] != "changes_requested":
        return None
    filed = handoffs[-1]
    runs = {run["id"]: run for run in _runs(card["db"], task_id)}
    verdict_run = runs.get(filed["run_id"])
    if verdict_run is None or not _records_review_verdict(verdict_run, card["db"]):
        return None
    reviewer_fams = sorted(_families_of_run(card, verdict_run))
    fams, provenance, gap = _builder_families_from_runs(card)
    if fams:
        derived = f"builder family {sorted(fams)} (derived from {provenance})"
    else:
        derived = (
            f"builder family UNDERIVABLE (fail closed): {gap}. "
            "Block the card with kind=capability ENGINE-TRUTH."
        )
    return (
        "reviewed / verdict-filed / reworking: the newest verdict-bearing hand-off on "
        f"this card is CHANGES_REQUESTED (run {filed['run_id']}, reviewer family "
        f"{reviewer_fams or ['?']}), and the verdict moved the card back to an "
        f"implementer (assignee={card.get('assignee')!r}, status={status!r}). Nothing "
        "merges until a reviewer files a fresh verdict on the rework.\n" + derived
    )


def _is_review_parent(parent_id: str) -> bool:
    """True when a parent produced a verdict rather than an artifact.

    ``_ancestor_contribution`` builds ``forbidden`` from a parent's IMPLEMENTER families,
    never from what served a review of it — so an AR parent whose reviewer ran a CLI with
    no API-call lines cannot shrink ``forbidden`` and must not refuse the merge. Measured
    2026-12-01: ``t_9b1a4e9a`` refused rc 18 because AR parent ``t_d6fcd5ad`` had no
    resolved served session, while the card under merge had its own independence measured
    (served=['moonshot'] vs forbidden=['deepseek','xai']).

    Deliberately NOT ``assignee in _REVIEWER_PROFILES``: a builder card is re-assigned to
    its reviewer on handoff, so that test would exempt exactly the parents that DO
    contribute implementer families. A parent counts as review-shaped only when every run
    it ever had was a reviewer run.
    """
    parent = load_card(parent_id)
    if not parent:
        return False
    if is_review_title(parent.get("title") or ""):
        return True
    profiles = {
        (run["profile"] or "").strip().lower()
        for run in _runs(parent["db"], parent_id)
        if (run["profile"] or "").strip()
    }
    return bool(profiles) and profiles <= _REVIEWER_PROFILES


def merge_check(card_id: str) -> tuple[int, str]:
    """0 = pass. 8 = same-family. 15-21 = other fail-closed causes. No accept override.

    Runs with _GATE_MODE set: every card lookup below is confined to GATE_BOARD_ALLOWLIST.
    """
    global _GATE_MODE
    prior, _GATE_MODE = _GATE_MODE, True
    _CLAIM_STATUS_MEMO.clear()
    try:
        return _merge_check(card_id)
    finally:
        _GATE_MODE = prior


def _merge_check(card_id: str) -> tuple[int, str]:
    try:
        if SHA_ID_RE.match(card_id):
            return linear_merge_check(card_id)
        if not gate_allowlist()[0]:
            return EXIT_CANNOT_LOAD, "REFUSED: gate card allowlist missing or unsealed"
        card = load_card(card_id)
        if card is None:
            # SHA-5777: the refusal names the board this card actually lives on and the
            # remedy that opens it, instead of a parenthetical list of every slug on disk.
            return EXIT_CANNOT_LOAD, not_on_allowlisted_board(card_id)
        # Whether the card's own recorded VERDICT is what opened the gate. An
        # AR-shaped title opens it by itself and never consults a verdict; a
        # non-AR-shaped card is a review only because it carries one.
        opened_by_verdict = False
        if not is_review_title(card["title"]):
            reviewer = (card.get("assignee") or "").strip().lower()
            if not (
                reviewer in _REVIEWER_PROFILES
                and _card_records_verdict(card["db"], card_id)
            ):
                # Reviewed, verdict filed, verdict moved it back to an implementer:
                # describe that state (rc 21) instead of "not a review card".
                reworking = rework_state(card)
                if reworking is not None:
                    return EXIT_REWORKING, reworking
                return EXIT_NOT_REVIEW, f"not a review card: {card['title']!r}"
            opened_by_verdict = True

        fault = declaration_fault(card["body"])
        if fault is not None:
            return EXIT_UNPARSEABLE_DECLARATION, (
                f"UNPARSEABLE_DECLARATION: unclosed fence at line {fault.line}"
            )
        # A contradicted citation is judged before measured_implementer_families, because
        # that walker treats the cited card as a measurement and would otherwise clear a
        # forged declaration. A merely missing citation is not a contradiction and is left
        # to the measurement path below.
        contradicted = contradiction_fault(card)
        if contradicted:
            return EXIT_UNKNOWN_BUILDER, contradicted
        # WHERE each BUILDER-CARD resolved is printed with the verdict (t_6a8403da): a
        # re-homed AR card names the board its builder lives on instead of the gate
        # reporting an archived root-DB card as a nonexistent task.
        provenance: list[str] = []
        measured, link_reason = measured_implementer_families(card_id, _provenance=provenance)
        forbidden = forbidden_families(card_id, _measured=measured)
        # A measured implementer is engine truth. A missing BUILDER: line is
        # fatal only when that measurement is also empty (t_d8d28eb8).
        if measured:
            forbidden |= measured
        # t_cbd3ac70 Q1: BUILDER FAMILIES of the artifact this review names, through the
        # BUILDER-CARD's own runs, never through _ancestor_contribution() /
        # measured_implementer_families(). It is used for the rc-17 tooth below, NOT unioned into
        # `forbidden`: forbidden_families() already derives the implementer side by its own
        # doctrine, and adding these runs on top refused 9 cards the live gate passes
        # (measured: ImplementerKnownWiringTests + OrchestratorRecordedVerdictTests, e.g.
        # served=['deepseek','xai'] forbidden=['deepseek']).
        builder_runs, unanswered_builder = builder_run_families(card)
        # Deliberately NOT `forbidden |= builder_runs` here - see the comment above: measured to
        # turn 9 cards the live gate passes into rc 8 refusals.
        _ = builder_runs
        # t_cbd3ac70 Q3: WHAT ANSWERED, its own named source (the card's own answer plus the
        # blocked verdict-carrying run :883-891 drops). The preimage fallback below is unchanged,
        # so an answer-less card keeps the old rc 18 and the mutation is decidable.
        served = answered_families_of(card_id)
        if not served:
            served = direct_run_families(card_id, card["title"])
        evidence = f"served={sorted(served)} forbidden={sorted(forbidden)}"
        if provenance:
            evidence += "\n" + "\n".join(provenance)
        # t_35185d64: name every claim classified from the card's events instead of from a
        # `source_status`, and say which event it came from.
        claim_notes = claim_status_notes(card)
        if claim_notes:
            evidence += "\n" + "\n".join(claim_notes)
        # A supplied worker_session_id whose owner cannot resolve makes the implementer
        # set unprovable (18), even when another run resolved. Same-family stays 8.
        unresolved = unresolved_implementer_sessions(card_id)
        if unresolved and not (served & forbidden):
            return EXIT_CANNOT_PROVE, (
                f"{evidence}\ncannot prove implementer ownership: supplied worker_session_id "
                f"does not resolve ({unresolved[0]})"
            )
        # t_cbd3ac70 Q1 teeth: the named BUILDER-CARD has runs and NONE of them measured a
        # family. rc 17, naming BOTH the card and the run that could not be measured.
        if unanswered_builder and not builder_runs and not measured:
            bad_card, bad_run = unanswered_builder[0]
            return EXIT_UNKNOWN_BUILDER, (
                f"{evidence}\nbuilder unknown: BUILDER-CARD {bad_card} run {bad_run} "
                "has no measured family"
            )
        if link_reason:
            return EXIT_UNKNOWN_BUILDER, f"{evidence}\n{link_reason}"
        # A BUILDER: line is a claim. It never clears the gate by itself.
        # A `PR #<n> @ <sha>` citation makes that claim admissible: the citation
        # supplies no family, and refuse_reason is not relaxed — same-family
        # still refuses. GRADED citations never take this path.
        # `BUILDER: human` is the one declaration that is not a family:
        # there is no model to collide with, so reviewer-vs-builder is
        # impossible. A cited remote record already in `measured` outranks it.
        # SHA-5749: a comment/`builder_family` field is a declared, machine-written
        # builder source and makes the builder KNOWN exactly as a measured run does.
        # A body-only BUILDER: line keeps the strict old behaviour.
        known = bool(measured) or bool(machine_declared_builder_families(card))
        if not known and not forbidden and declared_human_builder(card["body"]):
            # `BUILDER: human` needs PROOF, not a string: an orchestrator-attested run on this
            # card (provenance_run). Without it the gate refuses; it never treats the
            # declaration as independent.
            if not provenance_run(card):
                return EXIT_CANNOT_PROVE, (
                    f"{evidence}\nREFUSED: BUILDER human declared without operator provenance (card {card_id})"
                )
            if not served:
                return EXIT_CANNOT_PROVE, (
                    f"{evidence}\ncannot prove what answered (served-family history empty)"
                )
            return EXIT_PASS, f"{evidence}\nbuilder declared human (no model family)"
        if not forbidden:
            return EXIT_UNKNOWN_BUILDER, (
                f"{evidence}\nbuilder unknown: add `BUILDER: <family>` to the card body"
            )
        if not served:
            return EXIT_CANNOT_PROVE, (
                f"{evidence}\ncannot prove what answered (served-family history empty)"
            )
        # A missing citation is named only when nothing else measured the builder. Placed
        # after the exit-18 checks so it cannot swallow an unprovable card, and it returns
        # 17, which cannot mask a same-family refusal.
        if not measured:
            cite_fault = citation_fault(card)
            if cite_fault:
                return EXIT_UNKNOWN_BUILDER, cite_fault
            # The PR citation made the declaration admissible without supplying a
            # family. The declaration is then the known builder; refuse_reason
            # itself is unchanged, so a same-family hit still refuses.
            if _pr_citation_backs_declaration(card["body"], card.get("title") or ""):
                known = True
        # t_35185d64 ROUND 2: tri-state. `review_served` is the MEASURED collision set; the state
        # is what decides fail-closed. A classifiable review run whose family could not be measured
        # refuses here (rc 18, `NO_FAMILY_MEASURABLE <card> <run>`) instead of clearing the refusal
        # on an empty set the way round 1 did. A MEASURED same-family reviewer still lands in
        # `review_served`, so the protection is still rc 8.
        review_served, review_state, review_runs = review_classification(card, served)
        review_note = review_state_note(review_state, review_runs, review_served)
        if review_note:
            # ABOVE the served=/forbidden= line on purpose: readers (and the round-boundary suite)
            # treat everything after the LAST "forbidden=" as the verdict tail, so the review state
            # must not append to it.
            evidence = f"{review_note}\n{evidence}"
        reason = refuse_reason(
            served=review_served, forbidden=forbidden, served_known=True, implementer_known=known
        )
        if reason:
            code = EXIT_UNKNOWN_BUILDER if reason.startswith("builder unknown:") else EXIT_SAME_FAMILY
            return code, f"{evidence}\n{reason}"
        if review_state == REVIEW_UNMEASURED:
            refusal = unmeasured_review_refusal(card["id"], review_runs)
            return EXIT_CANNOT_PROVE, f"{evidence}\n{refusal}"
        # ROUND-SCOPED VERDICT (2026-11-27, t_d447e4c0). Everything above has passed: the
        # families are disjoint, so this card WOULD merge. But it must not merge on a
        # SUPERSEDED round's verdict line.
        #
        # `_card_records_verdict` is CARD-scoped -- it reads `tasks.result`, the last five
        # comments and the last three completed events -- so a verdict line from an
        # earlier round keeps answering "yes" for a round that has not ruled yet.
        # Measured: a card whose CURRENT round had recorded NO verdict was green-lit
        # (rc 0) purely because the PREVIOUS round had left a `VERDICT: REQUEST_CHANGES`
        # comment; without that stale comment the same card refused rc 16.
        #
        # The check sits AFTER the family comparison on purpose: a same-family card must
        # still be refused with rc 8 ("same-family review"), which names the collision,
        # rather than being re-labelled "not a review card" (rc 16). It applies only
        # where a verdict actually opened the gate; an AR-shaped title opened the gate
        # by itself and is untouched.
        if opened_by_verdict and not _current_round_records_verdict(card["db"], card_id):
            return EXIT_NOT_REVIEW, (
                f"{evidence}\nnot a review card: {card['title']!r} "
                "(the round under review has recorded no verdict; a superseded round's "
                "verdict line does not green-light this card)"
            )

        # Last gate before PASS: a parent we cannot measure at ALL makes `forbidden`
        # unprovable. The measure that matters is the parent's IMPLEMENTER family, because
        # that is what `_ancestor_contribution` unions into `forbidden` — its served
        # families are the reviewer's and are excluded by design.
        # Measured 2026-12-01: the old `not served_families_of(p)` test refused `t_9b1a4e9a`
        # (rc 18) on AR parent `t_d6fcd5ad`, which contributed a MEASURED implementer family
        # (xai) while its reviewer CLI run left no API-call lines; the refusal was about the
        # reviewer family, which cannot shrink `forbidden`. Review-shaped parents (no
        # builder run at all) are exempt: they contribute nothing.
        # Placed after the same-family/unknown-builder refusals so those keep rc 8/17.
        unmeasured = [
            p for p in _parent_ids(card["db"], card_id)
            if not implementer_families(p) and not _is_review_parent(p)
        ]
        if unmeasured:
            return EXIT_CANNOT_PROVE, (
                f"{evidence}\ncannot prove forbidden families: parent {unmeasured[0]} "
                "has no resolved served session"
            )
        return EXIT_PASS, evidence
    except Exception:
        log_exception()
        return EXIT_LOOKUP_FAILED, "lookup failed (fail closed)"


MISSING_BUILDER_WARNING = (
    "REVIEW-INDEPENDENCE: card body has no BUILDER: <family> token. "
    "The verdict gate parses tasks.body only and will refuse to record this review. "
    "Record the builder family on the card before reviewing, or the review deadlocks the merge."
)


def missing_builder_warning(title: str, body: str, assignee: str = "", card: dict | None = None) -> str | None:
    """Claim-time trap. A reviewer card with no BUILDER token cannot record a verdict.

    Returns the warning text, or None when the card is not a review card or the
    token is present. Fired before any review work, not after it.

    Fires for a reviewer-OWNED card (assignee is a reviewer profile) as well as for an
    AR-shaped title, because the gate itself gates on either (is_review_title OR the
    serving profile is the card's reviewer) and the trap is identical. An earlier
    assignee-is-not-a-reviewer veto silently skipped a reviewer-owned card whose title
    was not AR-shaped. This only injects text: it never refuses a claim.
    """
    reviewer_owned = (assignee or "").strip().lower() in _REVIEWER_PROFILES
    if not reviewer_owned and not is_review_title(title):
        return None
    if builder_families(body) or declared_human_builder(body):
        return None
    if card is not None and machine_declared_builder_families(card):
        return None
    return MISSING_BUILDER_WARNING


def _print_claim_warning(argv: list[str]) -> int:
    """--claim-warning CARD_ID. Exit 0 always: a warning must not refuse the claim.

    With no card id, read {title, body, assignee} as JSON on stdin (fixture path).
    """
    if len(argv) >= 3:
        card = load_card(argv[2])
        if not card:
            print(f"card not found: {argv[2]}", file=sys.stderr)
            return 2
        title, body, assignee = card.get("title") or "", card.get("body") or "", card.get("assignee") or ""
    else:
        try:
            raw = json.loads(sys.stdin.read() or "{}")
        except json.JSONDecodeError as exc:
            print(f"bad fixture json: {exc}", file=sys.stderr)
            return 2
        title = raw.get("title") or ""
        body = raw.get("body") or ""
        assignee = raw.get("assignee") or ""
    warning = missing_builder_warning(title, body, assignee)
    if warning:
        print(warning)
    return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 3 and argv[1] == "--linear-json":  # re-exec helper for linear_issue()
        try:
            print(json.dumps(_linear_fetch_here(argv[2])))
        except LinearCredentialMissing as exc:
            print(str(exc), file=sys.stderr)
            print("null")
        except Exception:
            print("null")
        return 0
    if len(argv) >= 3 and argv[1] == "--merge-check":
        rc, msg = merge_check(argv[2])
        print(msg)
        return rc
    if len(argv) >= 2 and argv[1] == "--claim-warning":
        return _print_claim_warning(argv)
    print("usage: review_independence.py --merge-check CARD_ID | --claim-warning [CARD_ID]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
