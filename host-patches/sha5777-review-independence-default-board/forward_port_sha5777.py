#!/usr/bin/env python3
"""SHA-5777 forward port for the SEALED review-independence gate.

The sealed gate is the operator's live file (``~/.hermes/scripts/review_independence.py``,
sha256 ``d953f70a9cdeebce19b96f63727cbc17a659c18222e2364b3036dbd5f4474d3d``).  This program
*edits that file in place*.  It never replaces the sealed program with a copy: every byte the
sealed file carries that this port does not have to change is preserved, including
``builder_token_unparsed``, ``is_standalone_review_card`` and ``_merge_check_core``.

Safety, in order:

1. The input sha256 must be the sealed revision this port was cut against (or an explicit
   ``--allow-sha`` used by the tests).  Anything else is refused before a byte is written.
2. "Already patched" is only ever reported for a file this port itself produced: the patch
   writes a provenance marker that records the sha256 of the revision it was applied to.  A
   file that merely carries the patch text without that marker is refused (exit 3) -- the
   rejected r1 replacement copy had exactly that shape, and blessing it would delete the
   sealed-only merge-path stops.
3. Each edit is anchored on exact source text.  An anchor that does not match exactly once is
   a refusal, not a guess.
4. The rc-15 call site is rewritten with the identifier that is actually IN SCOPE in the
   enclosing function (resolved from the source, not hardcoded ``card_id``), and a local the
   rewrite would delete is only deleted when nothing else in that function reads it.
5. A timestamped backup is written next to the file and its sha is read back.
6. The result must parse and compile, must define the new helpers, must route the rc-15 branch
   through ``not_on_allowlisted_board(<in-scope id>)``, must leave no known-false rule comment
   behind, and must still define every function and method the input defined.
7. Only then is the patched text moved into place, and the new sha is printed for read-back.

Usage::

    python3 forward_port_sha5777.py --check                 # report, write nothing
    python3 forward_port_sha5777.py --apply                 # backup + patch + verify
    python3 forward_port_sha5777.py --apply --diff          # and print the unified diff
    RI_SEALED_PATH=/path/to/gate python3 forward_port_sha5777.py --apply

Exit codes: 0 applied / already patched by this port; 2 usage; 3 sha not accepted (or patch
text with no provenance marker); 4 anchor missing or unreadable; 5 post-condition failed;
6 target is uchg/immutable.
"""
from __future__ import annotations

import argparse
import ast
import builtins
import difflib
import hashlib
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path

SEALED_SHA256 = "d953f70a9cdeebce19b96f63727cbc17a659c18222e2364b3036dbd5f4474d3d"
DEFAULT_SEALED = Path.home() / ".hermes" / "scripts" / "review_independence.py"

# Functions the SEALED revision carries and the rejected r1 replacement copy did not (the
# prior AR diffed the two files for exactly these).  A file that is reported "already
# patched" must still define them, or the port would be certifying the wrong program.
SEALED_ONLY_SYMBOLS = (
    "builder_token_unparsed",
    "is_standalone_review_card",
    "_merge_check_core",
)
# Symbols a ported file must still define, keyed by the revision it was ported FROM.
LINEAGE_FUNCTIONS: dict[str, tuple[str, ...]] = {SEALED_SHA256: SEALED_ONLY_SYMBOLS}

# The root db IS the default board (hermes_cli/kanban_db_workspace.py:121) and the gate's own
# board_label() names it ``root`` -- the provenance label the verdict records.  The allowlist
# entry uses that same name, so an allowlisted board and a board DIRECTORY called ``default``
# can never be confused with each other in the refusal sentence.
ROOT_BOARD_SLUG = "root"
ROOT_BOARD_ENTRY = '("%s", str(Path.home() / ".hermes" / "kanban.db"))' % ROOT_BOARD_SLUG

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_SHA = 3
EXIT_ANCHOR = 4
EXIT_VERIFY = 5
EXIT_IMMUTABLE = 6

# --------------------------------------------------------------------------------------
# The provenance marker.  Written once, inside the inserted helper block, so a later run can
# tell a file THIS port produced from a different program that happens to carry the patch
# text (the rejected r1 replacement copy).
# --------------------------------------------------------------------------------------
MARKER_PREFIX = "# --- SHA-5777 forward port: applied in place to the gate whose sha256 was "
MARKER_RE = re.compile(re.escape(MARKER_PREFIX) + r"([0-9a-f]{64})$", re.MULTILINE)

# The report-only helpers, inserted verbatim before ``def board_dbs()``.  They need only names
# the sealed gate already defines: GATE_BOARD_ALLOWLIST, builder_lookup_dbs, board_label,
# _load_card_in.  None of them feeds a decision.
HELPERS = '''
# --- SHA-5777 forward port: applied in place to the gate whose sha256 was __SOURCE_SHA__

def gate_board_slugs() -> list[str]:
    """Slug of every allowlisted board, in allowlist order (report only).

    Reads the code constant itself, not the existence-filtered view, so the refusal can
    always name a board the operator can act on even when that db is absent right now.
    """
    try:
        return [str(item[0]) for item in GATE_BOARD_ALLOWLIST]
    except Exception:
        return []


def _allowlisted_board_phrase() -> str:
    """The board the refusal tells the operator to re-home onto, with the label it records.

    Uses the gate's own board_label(), so the root db reads as ``root`` here exactly as it
    does in a verdict -- never as a second name for the same db.
    """
    try:
        for slug, db in GATE_BOARD_ALLOWLIST:
            return "board '%s' (%s)" % (board_label(str(db)), db)
    except Exception:
        pass
    return "<an allowlisted board>"


def card_board_on_disk(task_id: str) -> tuple[str, Path] | None:
    """Read-only: (provenance label, db) of the live db that holds this card, or None.

    REPORT ONLY, and reached only AFTER ``merge_check()`` has already decided to refuse.  It
    names where the card lives in the rc-15 sentence; it never adds a board to what the gate
    opens, and ``load_card()`` is untouched, so F8 is unchanged.  The label comes from the
    gate's own ``builder_lookup_dbs()``/``board_label()`` naming, so the root db is ``root``
    everywhere and a board *directory* named ``default`` stays ``default``.
    """
    for label, db in builder_lookup_dbs():
        try:
            if _load_card_in(db, task_id) is not None:
                return (label, db)
        except (sqlite3.Error, OSError):
            continue
    return None


def not_on_allowlisted_board(task_id: str) -> str:
    """The rc-15 sentence: the board this card lives on, and the remedy that opens it.

    One sentence a human can act on.  The remedy is the documented one -- re-home the AR
    card onto an allowlisted board -- with the code-constant escape hatch named for the
    operator (adding a board is a code change plus a reseal, never an env var or a file).
    """
    found = card_board_on_disk(task_id)
    if found is None:
        where = "it resolves on no live local board db, so nothing names it"
    else:
        where = "it lives on board '%s' (%s)" % found
    remedy = (
        "re-home the AR card onto the allowlisted %s, or add its board to "
        "GATE_BOARD_ALLOWLIST in review_independence.py (a code change plus a reseal, which "
        "is an operator action)" % _allowlisted_board_phrase()
    )
    return f"REFUSED: card {task_id} is not on an allowlisted gate board -- {where}; {remedy}."

'''

# The re-home paragraph SHA-5777 makes false: it says a root-db card can never receive a
# verdict because the gate reads GATE_BOARD_ALLOWLIST only, and that the root db is not a
# board the gate can open.
FALSE_COMMENT = """# A root-DB card can never receive a verdict (the gate reads GATE_BOARD_ALLOWLIST only),
# so an AR card is RE-HOMED onto an allowlisted board while the card that BUILT the
# artifact stays archived where it was built -- `~/.hermes/kanban.db`, which is not a
# board directory at all. load_card() then read the re-homed card's `BUILDER-CARD:` line
# as "nonexistent task", so the gate refused for a bookkeeping reason rather than an
# evidence reason and an honest verdict could not be filed: the guard was defeatable by
# where a card happened to live."""

TRUE_COMMENT = """# Historically a root-DB card could never receive a verdict (the gate reads
# GATE_BOARD_ALLOWLIST only, and that constant named no root db), so an AR card was
# RE-HOMED onto an allowlisted board while the card that BUILT the artifact stayed
# archived where it was built. SHA-5777 adds the default board (`~/.hermes/kanban.db`,
# allowlist slug `root` -- the label a verdict records) to that constant, so the card
# UNDER REVIEW now resolves there too; the fallback below remains for BUILDER-CARD
# resolution, where a builder may live on any local board -- before it, load_card() read a
# re-homed card's `BUILDER-CARD:` line as "nonexistent task", so the gate refused for a
# bookkeeping reason rather than an evidence reason."""

FALSE_CLAIM_HOMED = "can never receive a verdict"
TRUE_CLAIM_HOMED = "Historically a root-DB card could never receive a verdict"

# The F8 trust-anchor block.  Its sentence "... a card that resolves anywhere else is never
# read" stops being true once the rc-15 message reads other board dbs (read-only, after the
# refusal) to name where the card lives.
F8_HEADER = "# --- F8 trust anchor:"
FALSE_CLAIM_F8 = "anywhere else is never read"
TRUE_CLAIM_F8 = "No read outside this constant can produce a verdict"
F8_BLOCK = """# --- F8 trust anchor: the board allowlist is a CODE CONSTANT (t_6462e418, mechanism from t_5cc8f7d3 bundle-r3) ---
# At uid 501 a worker can write an env var, a glob target, a state file, a sealed byte copy and
# the `uchg` flag alike, so none of those can anchor trust. The decision `--merge-check` makes
# opens ONLY the boards named here: a card the gate cannot find on one of them is refused
# (rc 15) and no other db can change that verdict. Adding a board is a code change plus a
# reseal, which is an operator action. Tests monkeypatch this attribute in-process; there is
# deliberately no environment route to it.
#
# SHA-5777 correction: that third sentence used to say the gate reads no card outside this
# constant. That stopped being true when the rc-15 message gained a locator
# (card_board_on_disk()): to name WHERE the card lives, the refusal branch reads that card's
# row out of the other local board dbs, read-only (`mode=ro`), AFTER the refusal is already
# decided, and only to build the sentence. No read outside this constant can produce a verdict.
"""

ALLOWLIST_RE = re.compile(
    r"^(?P<indent>[ \t]*)GATE_BOARD_ALLOWLIST[^\n=]*=\s*\(\s*$", re.MULTILINE
)
BOARD_DBS_RE = re.compile(r"^def board_dbs\(\) -> list\[Path\]:", re.MULTILINE)
SETUP_LOCAL_RE = re.compile(r"^[ \t]*([A-Za-z_]\w*)\s*(?::[^=]+)?=")

RC15_MARKER = "not on an allowlisted board"
RC15_WIRED = "return EXIT_CANNOT_LOAD, not_on_allowlisted_board("

# The shape of a file that CARRIES the patch (any issued variant of it).  A file with this
# shape but no provenance marker was produced by a different program, not by this port: the
# rejected r1 replacement copy is exactly that.
PATCH_SHAPE_HELPERS = (
    "def gate_board_slugs(",
    "def card_board_on_disk(",
    "def not_on_allowlisted_board(",
)


class Refusal(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------------------
# AST helpers: scopes, returns, and the function census.
# --------------------------------------------------------------------------------------
def defined_functions(text: str) -> set[str]:
    """Every function and method NAME the source defines (AST census, not a line grep).

    An indented ``def`` is a class body or a nested function, and both are preserved by this
    port, so both belong in the census.  Callers raise on unparsable input.
    """
    tree = ast.parse(text)
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _parse(text: str, code: int, what: str) -> ast.Module:
    try:
        return ast.parse(text)
    except SyntaxError as exc:
        raise Refusal(code, "%s does not parse (line %s): %s" % (what, exc.lineno, exc.msg))


def _function_at(tree: ast.Module, lineno: int):
    """Innermost function whose body spans ``lineno`` (1-based), or None."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", None) or node.lineno
            if node.lineno <= lineno <= end:
                found.append(node)
    if not found:
        return None
    found.sort(key=lambda n: n.lineno)
    return found[-1]


def _return_at(tree: ast.Module, lineno: int):
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Return):
            end = getattr(node, "end_lineno", None) or node.lineno
            if node.lineno <= lineno <= end:
                found.append(node)
    if not found:
        return None
    found.sort(key=lambda n: n.lineno)
    return found[-1]


def _referenced(node) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}


def _bound_names(func, tree: ast.Module) -> set[str]:
    """Names bound inside ``func`` plus module-level bindings and builtins.

    Deliberately NOT every function's locals: an over-broad answer here is what lets a
    NameError through a scope check.
    """
    names: set[str] = set(dir(builtins))
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for tgt in targets:
                for sub in ast.walk(tgt):
                    if isinstance(sub, ast.Name):
                        names.add(sub.id)
    if func is None:
        return names
    args = func.args
    for arg in list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs):
        names.add(arg.arg)
    for arg in (args.vararg, args.kwarg):
        if arg is not None:
            names.add(arg.arg)
    for node in ast.walk(func):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets = [node.target]
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            targets = [node.target]
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            targets = [node.optional_vars]
        for tgt in targets:
            for sub in ast.walk(tgt):
                if isinstance(sub, ast.Name):
                    names.add(sub.id)
    return names


def _interpolated_names(expr) -> set[str]:
    """Names that appear inside the f-string interpolations of an expression."""
    out: set[str] = set()
    for node in ast.walk(expr):
        if isinstance(node, ast.FormattedValue):
            out |= _referenced(node.value)
    return out


def _rc15_call(text: str) -> tuple[str, ast.Call]:
    """(argument name, Call node) of the ONE rewired rc-15 call, verified in scope."""
    tree = _parse(text, EXIT_VERIFY, "patched gate")
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "not_on_allowlisted_board"
    ]
    if len(calls) != 1:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: the rc-15 branch must call not_on_allowlisted_board() exactly "
            "once (found %d)" % len(calls),
        )
    call = calls[0]
    if len(call.args) != 1 or not isinstance(call.args[0], ast.Name):
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: not_on_allowlisted_board() must be called with one bare "
            "identifier, not %s" % ast.dump(call.args[0])[:80],
        )
    arg = call.args[0].id
    func = _function_at(tree, call.lineno)
    if func is None or arg not in _bound_names(func, tree):
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: not_on_allowlisted_board(%s) is called outside the scope that "
            "binds %s -- the refusal path would raise NameError instead of returning rc 15"
            % (arg, arg),
        )
    return arg, call


# --------------------------------------------------------------------------------------
# The anchored edits.
# --------------------------------------------------------------------------------------
def _allowlist_region(text: str, start: int) -> str:
    """Text of the GATE_BOARD_ALLOWLIST tuple literal starting at ``start``."""
    depth = 0
    i = text.index("(", start)
    for j in range(i, len(text)):
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[i : j + 1]
    raise Refusal(EXIT_ANCHOR, "GATE_BOARD_ALLOWLIST tuple is not closed")


def edit_allowlist(text: str) -> tuple[str, bool]:
    matches = list(ALLOWLIST_RE.finditer(text))
    if len(matches) != 1:
        raise Refusal(
            EXIT_ANCHOR,
            "GATE_BOARD_ALLOWLIST assignment anchor matched %d times (need exactly 1)"
            % len(matches),
        )
    m = matches[0]
    region = _allowlist_region(text, m.start())
    if ROOT_BOARD_ENTRY in re.sub(r"\s+", " ", region):
        return text, False
    if re.search(r"\(\s*%r\s*," % ROOT_BOARD_SLUG, region):
        return text, False
    indent = m.group("indent") + "    "
    entry = "%s%s," % (indent, ROOT_BOARD_ENTRY)
    return text[: m.end()] + "\n" + entry + text[m.end() :], True


def edit_helpers(text: str, source_sha: str) -> tuple[str, bool]:
    if MARKER_RE.search(text) and "def not_on_allowlisted_board(" in text:
        return text, False
    matches = list(BOARD_DBS_RE.finditer(text))
    if len(matches) != 1:
        raise Refusal(
            EXIT_ANCHOR,
            "`def board_dbs() -> list[Path]:` anchor matched %d times (need exactly 1)"
            % len(matches),
        )
    for name in ("_load_card_in", "gate_allowlist", "_BOARD_SCAN_ROOT", "builder_lookup_dbs",
                 "board_label"):
        if not re.search(r"\b%s\b" % re.escape(name), text):
            raise Refusal(
                EXIT_ANCHOR,
                "sealed gate does not define %s, so a board cannot be named without guessing; "
                "refusing" % name,
            )
    m = matches[0]
    block = HELPERS.lstrip("\n").replace("__SOURCE_SHA__", source_sha)
    return text[: m.start()] + block + "\n\n" + text[m.start() :], True


def _return_span(lines: list[str], idx: int) -> tuple[int, int, int]:
    """(setup start, return line, statement end) line indexes for the return at ``idx``."""
    ret = idx
    while ret > 0 and not re.match(r"^[ \t]*return\b", lines[ret]):
        ret -= 1
    if not re.match(r"^[ \t]*return\b", lines[ret]):
        raise Refusal(EXIT_ANCHOR, "no enclosing return statement for the rc-15 refusal")
    depth = 0
    end = ret
    for j in range(ret, len(lines)):
        code = lines[j].split("#", 1)[0]
        depth += code.count("(") + code.count("[") + code.count("{")
        depth -= code.count(")") + code.count("]") + code.count("}")
        end = j
        if depth <= 0 and code.rstrip() and not code.rstrip().endswith("\\"):
            break
    start = ret
    while start > 0 and re.match(r"^[ \t]*(names|tail)\s*(?::[^=]+)?=", lines[start - 1]):
        start -= 1
    return start, ret, end


def edit_rc15(text: str, facts: dict) -> tuple[str, bool]:
    if RC15_WIRED in text:
        return text, False
    if text.count(RC15_MARKER) == 0:
        raise Refusal(EXIT_ANCHOR, "rc-15 refusal text %r not found" % RC15_MARKER)
    lines = text.splitlines(keepends=True)
    candidates: list[tuple[int, int, int]] = []
    for i, line in enumerate(lines):
        if RC15_MARKER not in line:
            continue
        if line.lstrip().startswith("#") or '"""' in line:
            continue
        start, ret, end = _return_span(lines, i)
        if "EXIT_CANNOT_LOAD" in "".join(lines[start : end + 1]):
            candidates.append((start, ret, end))
    if len(candidates) != 1:
        raise Refusal(
            EXIT_ANCHOR,
            "rc-15 refusal statement matched %d times (need exactly 1)" % len(candidates),
        )
    start, ret, end = candidates[0]

    # The identifier the rc-15 message prints is the identifier the new call must use.  Read it
    # out of the source instead of assuming it is ``card_id``: the sealed revision's rc-15 site
    # may sit in a function whose parameter is named something else, and a hardcoded name
    # compiles clean while dying with NameError on the refusal path (AR finding 2).
    tree = _parse(text, EXIT_ANCHOR, "input gate")
    node = _return_at(tree, ret + 1)
    if node is None:
        raise Refusal(EXIT_ANCHOR, "no return statement node at line %d" % (ret + 1))
    func = _function_at(tree, ret + 1)
    if func is None:
        raise Refusal(
            EXIT_ANCHOR,
            "the rc-15 return at line %d is not inside a function; refusing to guess the "
            "card id in scope" % (ret + 1),
        )
    folded = {}
    for i in range(start, ret):
        m = SETUP_LOCAL_RE.match(lines[i])
        if m:
            folded[m.group(1)] = i
    interpolated = _interpolated_names(node.value)
    bound = _bound_names(func, tree)
    in_scope = sorted(n for n in interpolated if n in bound and n not in folded)
    if len(in_scope) != 1:
        raise Refusal(
            EXIT_ANCHOR,
            "cannot determine the card id in scope at the rc-15 return (line %d in %s()): "
            "the message interpolates %s, of which %s are bound there; refusing to guess"
            % (ret + 1, func.name, sorted(interpolated) or "nothing", in_scope or "none"),
        )
    card_arg = in_scope[0]
    facts["card_arg"] = card_arg

    indent = re.match(r"^[ \t]*", lines[start]).group(0)
    replacement = "%sreturn EXIT_CANNOT_LOAD, not_on_allowlisted_board(%s)\n" % (indent, card_arg)
    tentative = "".join(lines[:start] + [replacement] + lines[end + 1 :])

    # A folded ``names``/``tail`` assignment may only be DELETED when nothing else in the same
    # function reads it.  The prior port deleted it unconditionally, so a later branch that
    # reused the local raised NameError (rc 19) instead of the intended rc 15 (AR finding 3).
    keep: set[str] = set()
    if folded:
        t_tree = _parse(tentative, EXIT_VERIFY, "tentative patch")
        t_func = _function_at(t_tree, start + 1)
        still_used = _referenced(t_func) if t_func is not None else set()
        keep = {name for name in folded if name in still_used}
    kept_lines = [lines[i] for name, i in sorted(folded.items(), key=lambda kv: kv[1])
                  if name in keep]
    new_lines = lines[:start] + kept_lines + [replacement] + lines[end + 1 :]
    facts["deleted_locals"] = sorted(set(folded) - keep)
    facts["kept_locals"] = sorted(keep)
    return "".join(new_lines), True


def edit_comment(text: str, facts: dict) -> tuple[str, bool, str]:
    if TRUE_CLAIM_HOMED in text:
        facts["homed_claim"] = "already correct"
        return text, False, "already corrected"
    if FALSE_COMMENT in text:
        facts["homed_claim"] = "corrected"
        return text.replace(FALSE_COMMENT, TRUE_COMMENT, 1), True, "corrected"
    if FALSE_CLAIM_HOMED in text:
        raise Refusal(
            EXIT_ANCHOR,
            "the re-home paragraph still claims a root-db card %r, but not in the wording this "
            "port rewrites; inspect it by hand -- a false rule next to the fix is not "
            "shippable, and this port will not guess the replacement" % FALSE_CLAIM_HOMED,
        )
    facts["homed_claim"] = "claim absent"
    return text, False, "stale claim absent, nothing to correct"


def _comment_run(lines: list[str], head: int) -> int:
    """Index of the last line of the contiguous ``#`` run that starts at ``head``."""
    end = head
    while end + 1 < len(lines) and lines[end + 1].startswith("#"):
        end += 1
    return end


def edit_f8(text: str, facts: dict) -> tuple[str, bool, str]:
    """Correct the F8 trust-anchor sentence that the new locator makes false (AR finding 4)."""
    if TRUE_CLAIM_F8 in text:
        facts["f8"] = "already correct"
        return text, False, "already corrected"
    lines = text.splitlines(keepends=True)
    hits = [i for i, line in enumerate(lines) if line.startswith(F8_HEADER)]
    if len(hits) == 1:
        head = hits[0]
        end = _comment_run(lines, head)
        run = " ".join(line.lstrip("# ").strip() for line in lines[head : end + 1])
        if FALSE_CLAIM_F8 in run and (end - head) <= 20:
            # The claim spans a line-wrap, so the WHOLE paragraph is replaced; replacing only
            # the line the phrase happens to land on leaves half a sentence behind.
            facts["f8"] = "corrected"
            return "".join(lines[:head]) + F8_BLOCK + "".join(lines[end + 1 :]), True, "corrected"
    if FALSE_CLAIM_F8 in text:
        raise Refusal(
            EXIT_ANCHOR,
            "the phrase %r survives outside the F8 block this port rewrites; the trust-anchor "
            "sentence has moved and this port will not guess. Inspect the F8 comment by hand."
            % FALSE_CLAIM_F8,
        )
    facts["f8"] = "claim absent"
    return text, False, "no F8 'never read' claim present, nothing to correct"


def transform(text: str, source_sha: str) -> tuple[str, list[str], dict]:
    facts: dict = {"source_sha": source_sha, "deleted_locals": [], "kept_locals": []}
    notes: list[str] = []
    text, changed = edit_allowlist(text)
    notes.append("allowlist entry (%s): %s" % (ROOT_BOARD_SLUG,
                                               "inserted" if changed else "present"))
    text, changed = edit_helpers(text, source_sha)
    notes.append("report helpers: %s" % ("inserted" if changed else "present"))
    text, changed = edit_rc15(text, facts)
    notes.append("rc-15 call site: %s (%s)" % ("rewired" if changed else "already rewired",
                                               facts.get("card_arg", "existing")))
    if facts.get("kept_locals"):
        notes.append("kept local assignment(s) still read by the same function: %s"
                     % ", ".join(facts["kept_locals"]))
    text, changed, why = edit_comment(text, facts)
    notes.append("stale re-home comment: %s" % why)
    text, changed, why = edit_f8(text, facts)
    notes.append("F8 trust-anchor sentence: %s" % why)
    return text, notes, facts


def verify(before: str, after: str, facts: dict) -> None:
    if ROOT_BOARD_ENTRY not in after:
        raise Refusal(EXIT_VERIFY, "post-condition missing: %s" % ROOT_BOARD_ENTRY)
    for needed in (
        "def gate_board_slugs(",
        "def card_board_on_disk(",
        "def not_on_allowlisted_board(",
    ):
        if needed not in after:
            raise Refusal(EXIT_VERIFY, "post-condition missing: %s" % needed)
    marker = MARKER_RE.search(after)
    if marker is None or marker.group(1) != facts["source_sha"]:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: provenance marker missing or not recording %s" % facts["source_sha"],
        )
    _rc15_call(after)  # exactly one call, argument bound in its enclosing scope
    if FALSE_CLAIM_HOMED in after:
        raise Refusal(EXIT_VERIFY, "post-condition: the false re-home claim survives the patch")
    if FALSE_CLAIM_F8 in after:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: the F8 sentence still claims a card outside the allowlist is "
            "never read, while the patch adds a locator that reads it",
        )
    if facts.get("f8") == "corrected" and TRUE_CLAIM_F8 not in after:
        raise Refusal(EXIT_VERIFY, "post-condition: the corrected F8 sentence is absent")
    deleted = [n for n in facts.get("deleted_locals", []) if n not in facts.get("kept_locals", [])]
    if deleted:
        tree = _parse(after, EXIT_VERIFY, "patched gate")
        _, call = _rc15_call(after)
        func = _function_at(tree, call.lineno)
        dangling = sorted(set(deleted) & (_referenced(func) if func is not None else set()))
        if dangling:
            raise Refusal(
                EXIT_VERIFY,
                "post-condition: the rc-15 rewrite removed local assignment(s) the enclosing "
                "function still reads: %s" % ", ".join(dangling),
            )
    try:
        lost = defined_functions(before) - defined_functions(after)
    except SyntaxError as exc:  # pragma: no cover - both sides parse before this point
        raise Refusal(EXIT_VERIFY, "post-condition: function census failed to parse: %s" % exc)
    if lost:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: functions lost (sealed-only code would be deleted): %s"
            % ", ".join(sorted(lost)),
        )
    sealed_lost = [s for s in LINEAGE_FUNCTIONS.get(facts["source_sha"], ())
                   if s not in defined_functions(after)]
    if sealed_lost:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: this revision is required to still define %s"
            % ", ".join(sealed_lost),
        )
    try:
        ast.parse(after)
        compile(after, "<review_independence.py>", "exec")
    except SyntaxError as exc:
        raise Refusal(EXIT_VERIFY, "post-condition: patched source does not compile: %s" % exc)


def verify_already_ported(text: str, source_sha: str) -> None:
    """A file this port produced must still BE the ported sealed program.

    Carrying the five patch strings is not enough: the rejected r1 replacement copy carried
    them too, and blessing it would delete the sealed-only merge-path stops (AR finding 1).
    """
    tree = _parse(text, EXIT_VERIFY, "already-ported gate")
    del tree
    for needed in (
        ROOT_BOARD_ENTRY,
        "def gate_board_slugs(",
        "def card_board_on_disk(",
        "def not_on_allowlisted_board(",
    ):
        if needed not in text:
            raise Refusal(EXIT_VERIFY, "post-condition missing: %s" % needed)
    _rc15_call(text)
    if FALSE_CLAIM_F8 in text:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: the F8 sentence still claims a card outside the allowlist is "
            "never read",
        )
    if FALSE_CLAIM_HOMED in text:
        raise Refusal(EXIT_VERIFY, "post-condition: the false re-home claim survives")
    try:
        have = defined_functions(text)
    except SyntaxError as exc:
        raise Refusal(EXIT_VERIFY, "post-condition: function census failed to parse: %s" % exc)
    lost = [s for s in LINEAGE_FUNCTIONS.get(source_sha, ()) if s not in have]
    if lost:
        raise Refusal(
            EXIT_VERIFY,
            "the file records that it was ported from %s but does not define the sealed-only "
            "%s -- it is not that revision's program (the rejected r1 replacement copy has "
            "this shape). Restore the sealed backup and re-apply." % (source_sha, ", ".join(lost)),
        )
    try:
        compile(text, "<review_independence.py>", "exec")
    except SyntaxError as exc:
        raise Refusal(EXIT_VERIFY, "post-condition: already-ported source does not compile: %s" % exc)


def patch_marker(text: str) -> str | None:
    m = MARKER_RE.search(text)
    return m.group(1) if m else None


def looks_patched(text: str) -> bool:
    """True when the file carries the patch but no marker this port writes."""
    if not all(marker in text for marker in PATCH_SHAPE_HELPERS):
        return False
    if 'str(Path.home() / ".hermes" / "kanban.db"))' not in text:
        return False
    return RC15_WIRED in text or "not_on_allowlisted_board(card_id)" in text


def _backup_path(target: Path) -> Path:
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    candidate = target.with_name("%s.bak-sha5777-%s" % (target.name, stamp))
    n = 1
    while candidate.exists():
        candidate = target.with_name("%s.bak-sha5777-%s-%d" % (target.name, stamp, n))
        n += 1
    return candidate


def _unified(before: str, after: str, name: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile="a/%s" % name,
            tofile="b/%s" % name,
            n=3,
        )
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--file", default=os.environ.get("RI_SEALED_PATH") or str(DEFAULT_SEALED))
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report; write nothing")
    mode.add_argument("--apply", action="store_true", help="backup, patch, verify, read back")
    ap.add_argument("--diff", action="store_true", help="print the unified diff")
    ap.add_argument(
        "--allow-sha",
        action="append",
        default=[],
        help="additional accepted sha256 (tests and fixtures); repeatable",
    )
    args = ap.parse_args(argv)

    target = Path(args.file).expanduser()
    if not target.is_file():
        print("REFUSED: no such gate file: %s" % target, file=sys.stderr)
        return EXIT_USAGE
    raw = target.read_bytes()
    before = raw.decode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    accepted = [SEALED_SHA256.lower()] + [s.lower() for s in args.allow_sha]

    # Idempotence is keyed on the provenance marker this port writes, never on the patch text
    # alone: the rejected r1 replacement copy carries every patch string and no marker.
    marker = patch_marker(before)
    if marker is not None:
        if marker not in accepted:
            print(
                "REFUSED: %s\n  carries a SHA-5777 port marker recording source sha256 %s,\n"
                "  which is not a revision the current invocation accepts (expected %s).\n"
                "  Pass --allow-sha %s only if that is the tree you mean.  nothing was written."
                % (target, marker, SEALED_SHA256, marker),
                file=sys.stderr,
            )
            return EXIT_SHA
        try:
            verify_already_ported(before, marker)
        except Refusal as exc:
            print("REFUSED (%s): %s\n  nothing was written." % (target, exc.message), file=sys.stderr)
            return exc.code
        print(
            "already patched: %s (sha256 %s, ported in place from %s, provenance marker "
            "present and verified); nothing to do" % (target, digest, marker)
        )
        return EXIT_OK

    if looks_patched(before):
        print(
            "REFUSED: %s\n  carries SHA-5777 patch text but NOT the provenance marker this port\n"
            "  writes, so it is not a file this port produced -- the rejected r1 replacement copy\n"
            "  had exactly this shape (no builder_token_unparsed / is_standalone_review_card /\n"
            "  _merge_check_core).  Installing it would delete the sealed merge-path stops.\n"
            "  Restore the sealed backup and re-apply with this program.  nothing was written."
            % target,
            file=sys.stderr,
        )
        return EXIT_SHA

    if digest not in accepted:
        print(
            "REFUSED: %s\n  sha256 %s is not the sealed revision this port was cut against\n"
            "  expected %s\n  nothing was written."
            % (target, digest, SEALED_SHA256),
            file=sys.stderr,
        )
        return EXIT_SHA

    try:
        after, notes, facts = transform(before, digest)
        if after == before:
            print("already patched: %s (sha256 %s); nothing to do" % (target, digest))
            for note in notes:
                print("  %s" % note)
            return EXIT_OK
        verify(before, after, facts)
    except Refusal as exc:
        print("REFUSED (%s): %s\n  nothing was written." % (target, exc.message), file=sys.stderr)
        return exc.code

    after_digest = sha256_text(after)
    print("gate:   %s" % target)
    print("before: %s  (%d bytes)" % (digest, len(raw)))
    print("after:  %s  (%d bytes)" % (after_digest, len(after.encode("utf-8"))))
    for note in notes:
        print("  %s" % note)
    if args.diff:
        print(_unified(before, after, target.name))

    if args.check:
        print("check only: nothing was written")
        return EXIT_OK

    try:
        flags = target.stat().st_flags
    except AttributeError:
        flags = 0
    if flags & getattr(stat, "UF_IMMUTABLE", 0):
        print(
            "REFUSED: %s is uchg (immutable). Run the sanctioned sealed-script flow:\n"
            "  clear the flag, apply this port, re-seal, then read the sha back.\n"
            "  nothing was written." % target,
            file=sys.stderr,
        )
        return EXIT_IMMUTABLE

    backup = _backup_path(target)
    backup.write_bytes(raw)
    if hashlib.sha256(backup.read_bytes()).hexdigest() != digest:
        print("REFUSED: backup read-back does not match; nothing was written", file=sys.stderr)
        return EXIT_VERIFY

    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".sha5777-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(after.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, stat.S_IMODE(target.stat().st_mode))
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    read_back = hashlib.sha256(target.read_bytes()).hexdigest()
    print("backup: %s" % backup)
    print("read-back: %s" % read_back)
    if read_back != after_digest:
        print("FAILED: read-back sha does not match the patch; restore %s" % backup, file=sys.stderr)
        return EXIT_VERIFY
    print("ok: sealed gate forward-ported in place (no replacement copy was installed)")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
