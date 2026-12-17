#!/usr/bin/env python3
"""Append-only ledger of a build that ran on another host.

linear-fleet-pull-v2 writes a row when it posts a dispatch or engine-verified
comment. review_independence reads it. A row clears the family gate only when
all of these hold:

  * kind is an engine-verified completion (ok / build_routed_ar), not a dispatch
  * run_id is present and source is a Linear comment id or linear.app url
  * served model+provider resolve through fleet_family.provider_family
  * the row's PR or head is the artifact the review card itself names, and
    neither identifier contradicts the card. A row with a PR and no head binds
    only a card that names that PR as its own artifact clause — the leading
    title clause, an explicit `PR #N` / `pull/N` when the title cites no other
    PR, a column-0 body stamp that cites `head <sha>` or `@ <sha>` (a `t_` id
    on that line does not make it narrative), a column-0 `ARTIFACT` / `TARGET`
    / `PR` line that cites `pull/N`, or a column-0 `PARENT REVIEW` line naming
    that PR when a column-0 instruction line directs a push (any wording; a
    quoted critique does not). A title aside, prose that names a PR and a card
    with no head, a `PARENT REVIEW` line with no push directive, or a card
    whose body has a column-0 `STOPS: read-only` line does not own the row.

A family field on the row is ignored. Card prose never writes this file.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
from pathlib import Path

from fleet_family import provider_family

_DEFAULT = Path.home() / ".hermes" / "state" / "remote-builds.jsonl"
_CLEARING_KINDS = frozenset({"ok", "build_routed_ar"})
_RUN_RE = re.compile(r"^run_[A-Za-z0-9_-]{8,80}$")
_SOURCE_RE = re.compile(
    r"^(https://linear\.app/\S+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$",
    re.I,
)
_HEAD_RE = re.compile(r"^[0-9a-f]{7,40}$", re.I)
_PR_RE = re.compile(r"^\d{1,7}$")
# Token matchers. The whitespace around the optional '#' is bounded: two
# adjacent unbounded \s* quantifiers backtrack quadratically (`PR` + 100k
# spaces was 64s per call). Bound 16. Measured over 6190 cards: the gap
# between \bPR and a following number is 3 (t_f22f65e9, 'PR\n  41565');
# a \s run after \bPR that is not before a number reaches 5 (t_f26f48cf).
_PR_WS = r"\s{0,16}"
_OWN_PR_RE = re.compile(rf"(?:\bpull/|\bPR{_PR_WS}#?{_PR_WS})(\d{{1,7}})\b", re.I)
_TITLE_PR_RE = re.compile(rf"(?:\bpull/|\bPR{_PR_WS}#?{_PR_WS}|#)(\d{{1,7}})\b", re.I)
# A parenthetical that names another card is a narrative aside, not an artifact.
_TASK_PAREN_RE = re.compile(r"\([^)]*\bt_[0-9a-f]{8}\b[^)]*\)")
_TASK_ID_RE = re.compile(r"\bt_[0-9a-f]{8}\b")
_EMDASH_RE = re.compile(r"\s[—–]\s")
# Column-0 artifact stamp. An indented example (`  PR #4122"`) does not match.
_BODY_STAMP_RE = re.compile(
    rf"^(?:[-*] )?`?(?:PR{_PR_WS}#?{_PR_WS}(\d{{1,7}})\b"
    rf"|(?:ARTIFACT|TARGET)\b[^\n]*?\bPR{_PR_WS}#?{_PR_WS}(\d{{1,7}})\b)",
    re.I,
)
_PULL_RE = re.compile(r"\bpull/(\d{1,7})\b", re.I)
# A rework directed onto the PR its PARENT REVIEW line names owns that row.
# The t_ id on that line is the reviewer, not a narrative subject.
_PARENT_REVIEW_LINE_RE = re.compile(r"^PARENT REVIEW\b", re.I)
# Kept so a body-global mutant can restore the old substring search. Ownership
# no longer uses it: a quoted critique of this sentence is not a directive.
_PUSH_ONTO_BRANCH_RE = re.compile(
    r"\bPush the fix onto the existing PR branch\b",
    re.I,
)
# A head citation. Bounded whitespace — same reason as _PR_WS. Forms the
# operator ruled: `head <sha>` and `@ <sha>`. Not a new stamp prefix.
_HEAD_CITE_RE = re.compile(
    rf"(?:\bhead\b{_PR_WS}|@){_PR_WS}([0-9a-f]{{7,40}})\b",
    re.I,
)
_STAMP_PREFIX_RE = re.compile(r"^(?:[-*] )?`?(?:PR|ARTIFACT|TARGET)\b", re.I)
_READ_ONLY_LINE_RE = re.compile(r"^\s*STOPS?:\s*read-only\b", re.I)
_QUOTE_SPAN_RE = re.compile(r'"[^"\n]{0,240}"|' + "\u201c[^\u201d\n]{0,240}\u201d")
# Negated push, including `no force-push` / `no force push`. Bounded.
_NEGATED_PUSH_RE = re.compile(
    rf"\b(?:do{_PR_WS}not|don't|never|no){_PR_WS}(?:force[-\s]{{1,16}})?push\b",
    re.I,
)


def ledger_path() -> Path:
    override = (os.environ.get("RI_REMOTE_BUILDS") or "").strip()
    return Path(override) if override else _DEFAULT


def append_remote_build(row: dict, path: Path | None = None) -> bool:
    """Append one JSON row. False when run_id is missing — nothing is written."""
    if not isinstance(row, dict):
        return False
    run_id = str(row.get("run_id") or "").strip()
    if not _RUN_RE.match(run_id):
        return False
    dest = path or ledger_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
    with dest.open("a") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    return True


def _served_pair(row: dict) -> tuple[str, str]:
    model = str(row.get("model") or "").strip()
    provider = str(row.get("provider") or "").strip()
    if model or provider:
        return model, provider
    served = str(row.get("served") or "").strip()
    if not served or "/" not in served:
        return served, ""
    provider, _, model = served.partition("/")
    return model.strip(), provider.strip()


def _cited(row: dict) -> bool:
    if str(row.get("kind") or "") not in _CLEARING_KINDS:
        return False
    if not _RUN_RE.match(str(row.get("run_id") or "").strip()):
        return False
    source = str(row.get("source") or row.get("comment_id") or "").strip()
    return bool(_SOURCE_RE.match(source))


def _sha_hit(row_head: str, shas: set[str]) -> bool:
    if not row_head or not _HEAD_RE.match(row_head):
        return False
    head = row_head.lower()
    for sha in shas:
        other = str(sha or "").lower()
        if len(other) < 7 or not _HEAD_RE.match(other):
            continue
        if head.startswith(other) or other.startswith(head):
            return True
    return False


def _title_owns(title: str, pr: str) -> bool:
    """True when `pr` is in the title's artifact clause, not a narrative aside.

    A parenthetical that names another card (`t_` + 8 hex) is an aside. When
    the leading clause (before the first em/en dash) already cites a PR, a bare
    `#N` after the dash is narrative (t_5e9a8bcd owns #4123, not #4108). An
    explicit `PR #N` / `pull/N` after the dash still owns — some titles put the
    artifact there, and a title whose only citation is after the dash owns that
    citation (the dash is the separator, not a narrative marker, in that case).
    """
    cleaned = _TASK_PAREN_RE.sub(" ", title or "")
    parts = _EMDASH_RE.split(cleaned, maxsplit=1)
    leading = parts[0]
    trailing = parts[1] if len(parts) > 1 else ""
    if pr in _TITLE_PR_RE.findall(leading):
        return True
    if _TITLE_PR_RE.search(leading):
        return pr in _OWN_PR_RE.findall(trailing)
    return pr in _TITLE_PR_RE.findall(cleaned)


def _parent_review_artifact(line: str, pr: str) -> bool:
    """True when a column-0 PARENT REVIEW line names `pr` as the review target."""
    return bool(_PARENT_REVIEW_LINE_RE.match(line) and pr in _OWN_PR_RE.findall(line))


def _cites_head(line: str) -> bool:
    """True when the line cites `head <sha>` or `@ <sha>`."""
    return _HEAD_CITE_RE.search(line or "") is not None


def _stamp_cites_head(line: str, pr: str) -> bool:
    """Column-0 stamp names `pr` and cites a head on the same line."""
    if not _cites_head(line):
        return False
    match = _BODY_STAMP_RE.match(line)
    return bool(match and pr in {g for g in match.groups() if g})


def _stamp_pull(line: str, pr: str) -> bool:
    """Column-0 ARTIFACT/TARGET/PR line cites `pull/N`. A `t_` id does not un-cite it."""
    if not _STAMP_PREFIX_RE.match(line or ""):
        return False
    return pr in _PULL_RE.findall(line)


def _read_only_review(body: str) -> bool:
    """True when a column-0 line declares this card read-only."""
    return any(_READ_ONLY_LINE_RE.match(line) for line in (body or "").splitlines())


def _head_cited_prs(card: dict) -> set[str]:
    """PRs a line cites together with a head, in the title or the body."""
    cited = set()
    title = str(card.get("title") or "")
    body = str(card.get("body") or "")
    for line in [title, *body.splitlines()]:
        if not _cites_head(line):
            continue
        cited.update(_OWN_PR_RE.findall(line))
        cited.update(_TITLE_PR_RE.findall(line))
        cited.update(_PULL_RE.findall(line))
    return cited


def _read_only_unbound(card: dict, pr: str) -> bool:
    """True when a read-only card names `pr` and cites no head for it.

    The operator's unbound row is `[AR] … PR #n … STOPS: read-only` with no
    head cited for that PR. A read-only card that cites a head for the PR
    still owns it (t_aa8df1bf / #4098). Applied before the title arm: the
    live control's title cites the PR, so a body-only skip leaves it bound.
    """
    if not _read_only_review(str(card.get("body") or "")):
        return False
    return pr not in _head_cited_prs(card)


def _line_push_directive(line: str) -> bool:
    """True when this line, not a quote inside it, instructs a push.

    Line-scoped: an indented line, a blockquote, or a line that says the
    sentence was quoted, is not a directive. `no push` / `no force-push` is
    not a directive. Any affirmative wording counts — not one verbatim sentence.
    """
    if not line or line[0] in (" ", "\t", ">"):
        return False
    if re.search(r"\bquoted\b", line, re.I):
        return False
    bare = _QUOTE_SPAN_RE.sub(" ", line)
    bare = _NEGATED_PUSH_RE.sub(" ", bare)
    return re.search(r"\bpush\b", bare, re.I) is not None


def _push_directed(body: str) -> bool:
    """True when some instruction line directs a push. Not a body substring search."""
    return any(_line_push_directive(line) for line in (body or "").splitlines())


def _body_owns(body: str, pr: str) -> bool:
    """True when a body line declares `pr` as this card's artifact.

    A `t_` id on a line does not make that line narrative. Naming a PR with no
    head for it does. A column-0 stamp that cites `head <sha>` or `@ <sha>`
    owns even when the same line names a card. A column-0 `ARTIFACT` /
    `TARGET` / `PR` line that cites `pull/N` owns that PR even with a `t_` id
    on the line. A column-0 `PARENT REVIEW` line owns only when an instruction
    line (not a quoted critique) directs a push, any wording. Prose that names
    a card and a PR and cites no head does not own it.
    """
    text = body or ""
    directed = _push_directed(text)
    for line in text.splitlines():
        if _TASK_ID_RE.search(line):
            if directed and _parent_review_artifact(line, pr):
                return True
            if _stamp_cites_head(line, pr):
                return True
            if _stamp_pull(line, pr):
                return True
            continue
        if pr in _PULL_RE.findall(line):
            return True
        match = _BODY_STAMP_RE.match(line)
        if match and pr in {g for g in match.groups() if g}:
            return True
    return False


def _owns_pr(card: dict, pr: str) -> bool:
    """True when the card names `pr` as its own artifact, not in passing.

    A bare `#N` in the body is prose (t_43580cde / #4087). A card that owns the
    PR keeps the measurement even when it also names a head of its own —
    `if row_pr and row_pr in prs and not row_head and shas: return False` dropped
    that and must not be reintroduced (t_7ef0524f / #4122). A `STOPS: read-only`
    card does not own the PR its title cites (t_3c2185e3 / #62). A read-only
    card that cites a head for the PR still owns it.
    """
    if _read_only_unbound(card, pr):
        return False
    if _title_owns(str(card.get("title") or ""), pr):
        return True
    return _body_owns(str(card.get("body") or ""), pr)


def _bound(row: dict, prs: set[str], shas: set[str], card: dict | None = None) -> bool:
    """True only when the row names this card's artifact and contradicts nothing.

    A headless row (PR set, head empty) has no sha that could contradict it, so
    the PR hit alone used to bind any card that mentioned the number. It binds
    only a card that owns the PR. `card` is optional so a caller that only has
    the artifact sets keeps the previous behaviour.
    """
    row_pr = str(row.get("pr") or "").strip()
    row_head = str(row.get("head") or "").strip().lower()
    if row_pr and not _PR_RE.match(row_pr):
        return False
    if row_head and not _HEAD_RE.match(row_head):
        return False
    if row_pr and prs and row_pr not in prs:
        return False
    sha_hit = _sha_hit(row_head, shas)
    if row_head and shas and not sha_hit:
        return False
    if row_pr and row_pr in prs and not row_head and card is not None:
        if not _owns_pr(card, row_pr):
            return False
    return bool((row_pr and row_pr in prs) or sha_hit)


def remote_build_families(card: dict, artifact) -> set[str]:
    """Families of cited remote builds bound to this card. Empty is fail-closed.

    `artifact(card)` is review_independence._artifact, passed in so this module
    does not import the gate.
    """
    if not isinstance(card, dict):
        return set()
    prs, shas = artifact(card)
    if not prs and not shas:
        return set()
    path = ledger_path()
    if not path.is_file():
        return set()
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        return set()
    found: set[str] = set()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(row, dict) or not _cited(row) or not _bound(row, prs, shas, card):
            continue
        model, provider = _served_pair(row)
        fam = provider_family(model, provider)
        if fam:
            found.add(fam)
    return found
