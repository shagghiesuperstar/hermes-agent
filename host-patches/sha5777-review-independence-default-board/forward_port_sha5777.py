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
2. Each edit is anchored on exact source text.  An anchor that does not match exactly once is
   a refusal, not a guess.
3. A timestamped backup is written next to the file and its sha is read back.
4. The result must parse and compile, must define the three new helpers, must route the
   rc-15 branch through ``not_on_allowlisted_board(card_id)``, and must still define every
   top-level function the input defined.
5. Only then is the patched text moved into place, and the new sha is printed for read-back.

Usage::

    python3 forward_port_sha5777.py --check                 # report, write nothing
    python3 forward_port_sha5777.py --apply                 # backup + patch + verify
    python3 forward_port_sha5777.py --apply --diff          # and print the unified diff
    RI_SEALED_PATH=/path/to/gate python3 forward_port_sha5777.py --apply

Exit codes: 0 applied / already patched; 2 usage; 3 sha not accepted; 4 anchor missing;
5 post-condition failed; 6 target is uchg/immutable.
"""
from __future__ import annotations

import argparse
import ast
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

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_SHA = 3
EXIT_ANCHOR = 4
EXIT_VERIFY = 5
EXIT_IMMUTABLE = 6

# --------------------------------------------------------------------------------------
# The three report-only helpers.  They are inserted verbatim before ``def board_dbs()``.
# They need only names the sealed gate already defines: Path, sqlite3, _BOARD_SCAN_ROOT,
# _load_card_in, gate_allowlist.  None of them feeds a decision.
# --------------------------------------------------------------------------------------
HELPERS = '''

def gate_board_slugs() -> list[str]:
    """Slug of every allowlisted board, in allowlist order (report only).

    Reads the code constant itself, not the existence-filtered view, so the refusal can
    always name a board the operator can act on even when that db is absent right now.
    """
    try:
        return [str(item[0]) for item in GATE_BOARD_ALLOWLIST]
    except Exception:
        return []


def card_board_on_disk(task_id: str) -> tuple[str, Path] | None:
    """Read-only: (board label, db) of the live db that holds this card, or None.

    REPORT ONLY, and reached only AFTER ``merge_check()`` has already decided to refuse.  It
    names the board in the rc-15 sentence; it never adds a board to what the gate opens.
    ``load_card()`` is untouched, so F8 is unchanged: a card that resolves nowhere else is
    still refused, and the decision is still made from ``GATE_BOARD_ALLOWLIST`` alone.
    """
    root = Path.home() / ".hermes" / "kanban.db"
    candidates: list[tuple[str, Path]] = []
    try:
        if root.exists():
            # The home-root db IS the default board (hermes_cli/kanban_db_workspace.py),
            # so it is named the way a human sees it on the board, not as "root".
            candidates.append(("default", root))
    except OSError:
        pass
    try:
        for db in sorted(_BOARD_SCAN_ROOT.glob("*/kanban.db")):
            if db.exists():
                candidates.append((db.parent.name, db))
    except OSError:
        pass
    seen: set[str] = set()
    for label, db in candidates:
        try:
            key = os.path.realpath(db)
        except OSError:
            key = str(db)
        if key in seen:
            continue
        seen.add(key)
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

'''

# The comment SHA-5777 makes false: it says a root-db card can never receive a verdict.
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
# archived where it was built. SHA-5777 adds the default board (`~/.hermes/kanban.db`)
# to that constant, so the card UNDER REVIEW now resolves there too; the fallback below
# remains for BUILDER-CARD resolution, where a builder may live on any local board --
# before it, load_card() read a re-homed card's `BUILDER-CARD:` line as "nonexistent
# task", so the gate refused for a bookkeeping reason rather than an evidence reason."""

ALLOWLIST_RE = re.compile(
    r"^(?P<indent>[ \t]*)GATE_BOARD_ALLOWLIST[^\n=]*=\s*\(\s*$", re.MULTILINE
)
BOARD_DBS_RE = re.compile(r"^def board_dbs\(\) -> list\[Path\]:", re.MULTILINE)
DEF_RE = re.compile(r"^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", re.MULTILINE)


class Refusal(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def defined_functions(text: str) -> set[str]:
    return set(DEF_RE.findall(text))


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
    if re.search(r'\(\s*"default"\s*,', region):
        return text, False
    indent = m.group("indent") + "    "
    entry = '%s("default", str(Path.home() / ".hermes" / "kanban.db")),' % indent
    return text[: m.end()] + "\n" + entry + text[m.end() :], True


def edit_helpers(text: str) -> tuple[str, bool]:
    if "def not_on_allowlisted_board(" in text:
        return text, False
    matches = list(BOARD_DBS_RE.finditer(text))
    if len(matches) != 1:
        raise Refusal(
            EXIT_ANCHOR,
            "`def board_dbs() -> list[Path]:` anchor matched %d times (need exactly 1)"
            % len(matches),
        )
    for name in ("_load_card_in", "gate_allowlist", "_BOARD_SCAN_ROOT"):
        if not re.search(r"\b%s\b" % re.escape(name), text):
            raise Refusal(EXIT_ANCHOR, "sealed gate does not define %s; refusing to guess" % name)
    m = matches[0]
    return text[: m.start()] + HELPERS.lstrip("\n") + "\n\n" + text[m.start() :], True


def _return_span(lines: list[str], idx: int) -> tuple[int, int]:
    """(start, end) line indexes of the ``return`` statement containing ``lines[idx]``."""
    ret = idx
    while ret > 0 and not re.match(r"^[ \t]*return\b", lines[ret]):
        ret -= 1
    if not re.match(r"^[ \t]*return\b", lines[ret]):
        raise Refusal(EXIT_ANCHOR, "no enclosing return statement for the rc-15 refusal")
    # End of the statement: bracket depth returns to zero on the return line itself or on
    # the line that closes its continuation.  Count from the return line only.
    depth = 0
    end = ret
    for j in range(ret, len(lines)):
        code = lines[j].split("#", 1)[0]
        depth += code.count("(") + code.count("[") + code.count("{")
        depth -= code.count(")") + code.count("]") + code.count("}")
        end = j
        if depth <= 0 and code.rstrip() and not code.rstrip().endswith("\\"):
            break
    # Include the `names = ...` / `tail = ...` setup lines immediately above the return so
    # the replacement does not leave dead assignments behind.
    start = ret
    while start > 0 and re.match(r"^[ \t]*(names|tail)\s*(?::[^=]+)?=", lines[start - 1]):
        start -= 1
    return start, end


def edit_rc15(text: str) -> tuple[str, bool]:
    marker = "not on an allowlisted board"
    if "not_on_allowlisted_board(card_id)" in text:
        return text, False
    if text.count(marker) == 0:
        raise Refusal(EXIT_ANCHOR, "rc-15 refusal text %r not found" % marker)
    lines = text.splitlines(keepends=True)
    candidates: list[tuple[int, int]] = []
    for i, line in enumerate(lines):
        if marker not in line:
            continue
        if line.lstrip().startswith("#") or '"""' in line:
            continue
        start, end = _return_span(lines, i)
        if "EXIT_CANNOT_LOAD" in "".join(lines[start : end + 1]):
            candidates.append((start, end))
    if len(candidates) != 1:
        raise Refusal(
            EXIT_ANCHOR,
            "rc-15 refusal statement matched %d times (need exactly 1)" % len(candidates),
        )
    start, end = candidates[0]
    indent = re.match(r"^[ \t]*", lines[start]).group(0)
    replacement = "%sreturn EXIT_CANNOT_LOAD, not_on_allowlisted_board(card_id)\n" % indent
    new_lines = lines[:start] + [replacement] + lines[end + 1 :]
    return "".join(new_lines), True


def edit_comment(text: str) -> tuple[str, bool, str]:
    if TRUE_COMMENT in text:
        return text, False, "already corrected"
    if FALSE_COMMENT not in text:
        return text, False, "anchor absent (left for manual review)"
    return text.replace(FALSE_COMMENT, TRUE_COMMENT, 1), True, "corrected"


def is_patched(text: str) -> bool:
    """True when every part of the port is already present (a no-op, nothing is written)."""
    if '("default", str(Path.home() / ".hermes" / "kanban.db"))' not in text:
        return False
    for needed in (
        "def gate_board_slugs(",
        "def card_board_on_disk(",
        "def not_on_allowlisted_board(",
        "not_on_allowlisted_board(card_id)",
    ):
        if needed not in text:
            return False
    return True


def transform(text: str) -> tuple[str, list[str]]:
    notes: list[str] = []
    text, changed = edit_allowlist(text)
    notes.append("allowlist entry: %s" % ("inserted" if changed else "present"))
    text, changed = edit_helpers(text)
    notes.append("report helpers: %s" % ("inserted" if changed else "present"))
    text, changed = edit_rc15(text)
    notes.append("rc-15 call site: %s" % ("rewired" if changed else "already rewired"))
    text, changed, why = edit_comment(text)
    notes.append("stale comment: %s" % why)
    return text, notes


def verify(before: str, after: str) -> None:
    for needed in (
        '("default", str(Path.home() / ".hermes" / "kanban.db"))',
        "def gate_board_slugs(",
        "def card_board_on_disk(",
        "def not_on_allowlisted_board(",
        "not_on_allowlisted_board(card_id)",
    ):
        if needed not in after:
            raise Refusal(EXIT_VERIFY, "post-condition missing: %s" % needed)
    lost = defined_functions(before) - defined_functions(after)
    if lost:
        raise Refusal(
            EXIT_VERIFY,
            "post-condition: functions lost (sealed-only code would be deleted): %s"
            % ", ".join(sorted(lost)),
        )
    try:
        ast.parse(after)
        compile(after, "<review_independence.py>", "exec")
    except SyntaxError as exc:
        raise Refusal(EXIT_VERIFY, "post-condition: patched source does not compile: %s" % exc)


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

    # Idempotence first: a file that already carries every part of the port is a no-op, and
    # nothing is written, so accepting it here cannot smuggle a different program in.
    if is_patched(before):
        print("already patched: %s (sha256 %s); nothing to do" % (target, digest))
        return EXIT_OK

    accepted = [SEALED_SHA256.lower()] + [s.lower() for s in args.allow_sha]
    if digest not in accepted:
        print(
            "REFUSED: %s\n  sha256 %s is not the sealed revision this port was cut against\n"
            "  expected %s\n  nothing was written."
            % (target, digest, SEALED_SHA256),
            file=sys.stderr,
        )
        return EXIT_SHA

    try:
        after, notes = transform(before)
        if after == before:
            print("already patched: %s (sha256 %s); nothing to do" % (target, digest))
            for note in notes:
                print("  %s" % note)
            return EXIT_OK
        verify(before, after)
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
