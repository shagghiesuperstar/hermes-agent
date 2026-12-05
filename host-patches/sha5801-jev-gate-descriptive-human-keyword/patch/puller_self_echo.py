#!/usr/bin/env python3
"""SHA-5801 DONE-MEANS 2 — exclude the puller's OWN gate-verdict comment from classified_text.

WHY
===
Once a card is denied, the puller posts a Linear comment that echoes the denied
keyword back:

    Jev gate **DENY** (POLICY): human-only action — six-part ask to Shag via COS
    (matched: 'publish'). Not dispatched to hand:pi.

That comment is then part of the text the puller classifies on the next tick, so the
denial text re-denies the card forever, and no relaxation of the gate predicate can
ever clear it. The puller already excludes its Dispatched / BLOCKED / AR comments via
``BOT_COMMENT_RES``; this adds the gate-verdict form to that same tuple.

WHAT THE SPLICE DOES
====================
Appends ONE compiled pattern to the END of the existing ``BOT_COMMENT_RES`` tuple:

  * appended, never inserted: ``_newest_ar_verdict_comment()`` indexes
    ``BOT_COMMENT_RES[3]``, so shifting the tuple silently breaks AR-verdict parsing;
  * anchored at the START of the comment only (``human_comments()`` applies every
    pattern with ``.match()`` on the lstripped body), so prose that merely QUOTES the
    gate further down the body stays classified;
  * NOT anchored at the end, so an echo that carries a trailing paragraph is still
    excluded — that is the shape the pre-existing ``Jev gate **…**`` entry misses
    because it ends with ``\\Z``.

The live puller is NOT edited by this packet. Run this with ``--dry-run`` on the
puller host, then ``--apply`` (that install is Scooby's call, not this lane's).

    python3 patch/puller_self_echo.py --file ~/path/linear-fleet-pull-v2.py --dry-run
    python3 patch/puller_self_echo.py --file ~/path/linear-fleet-pull-v2.py --diff

Exit codes: 0 = planned/verified, 2 = refused (nothing written).
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import io
import os
import re
import shutil
import sys
import tempfile
import time

#: sha256 of the puller copy this packet was built and tested against. The splice is
#: refused on any other file unless --allow-sha-mismatch is passed, because the anchor
#: search below is only proven against this shape.
PREIMAGE_SHA = "6d1963dabe9ab49013502696ff5774ae43ceb7cfe50b0483e164ef7f3c8c9ac1"

TUPLE_ANCHOR = "BOT_COMMENT_RES = ("

#: The new element, appended at the end of the tuple. Indentation matches the tuple's
#: own style (4 spaces).
NEW_ELEMENT = '''    # SHA-5801 (DONE-MEANS 2): the puller's OWN gate-verdict comment. It echoes the denied
    # keyword back inside "(matched: '…')", so once a card was denied the denial text was
    # re-classified on every tick and could never clear. Anchored at the START of the
    # comment (human_comments() applies .match() to the lstripped body) and deliberately
    # NOT at the end, so an echo with a trailing paragraph is still excluded while prose
    # that only quotes the gate later in the body stays classified.
    re.compile(
        r"Jev gate \\*\\*(?:DENY|ALLOW)\\*\\* \\([^)\\n]*\\): [^\\n]*?\\(matched: '[^'\\n]{1,40}'\\)\\."
        r" Not dispatched to hand:[\\w.-]+\\."
    ),
'''


def sha256_file(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def find_tuple_close(src: str) -> int:
    """Index of the line that closes BOT_COMMENT_RES (a lone ``)`` at column 0)."""
    i = src.find(TUPLE_ANCHOR)
    if i == -1:
        raise SystemExit("REFUSED: BOT_COMMENT_RES tuple not found")
    if src.find(TUPLE_ANCHOR, i + 1) != -1:
        raise SystemExit("REFUSED: BOT_COMMENT_RES appears twice; ambiguous anchor")
    j = src.find("\n)", i)
    if j == -1:
        raise SystemExit("REFUSED: cannot find the closing ')' of BOT_COMMENT_RES")
    # the element is inserted immediately before that newline
    return j + 1


def splice(src: str) -> str:
    if "Not dispatched to hand:" in src and "SHA-5801 (DONE-MEANS 2)" in src:
        raise SystemExit("REFUSED: this file already carries the SHA-5801 gate-echo pattern")
    at = find_tuple_close(src)
    out = src[:at] + NEW_ELEMENT + src[at:]
    # structural check: the tuple must still parse and must have grown by exactly one
    tree = ast.parse(out)
    tuples = [
        n for n in tree.body
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "BOT_COMMENT_RES" for t in n.targets)
    ]
    if len(tuples) != 1:
        raise SystemExit("REFUSED: the spliced file no longer has exactly one BOT_COMMENT_RES")
    if not isinstance(tuples[0].value, ast.Tuple):
        raise SystemExit("REFUSED: BOT_COMMENT_RES is not a tuple after the splice")
    return out


def count_patterns(src: str) -> int:
    tree = ast.parse(src)
    for n in tree.body:
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "BOT_COMMENT_RES" for t in n.targets):
            return len(n.value.elts)
    raise SystemExit("REFUSED: BOT_COMMENT_RES not found while counting")


ECHO = (
    "Jev gate **DENY** (POLICY): human-only action — six-part ask to Shag via COS "
    "(matched: 'publish'). Not dispatched to hand:pi."
)
ECHO_TRAILING = ECHO + "\n\nRe-checked 12-05: still gated."
PROSE_QUOTE = (
    "Placement note for Scooby: the card is stuck because the stored reason says "
    "\"Jev gate **DENY** (POLICY): human-only action (matched: 'publish'). Not "
    "dispatched to hand:pi.\" — that is stale text, not the live reason."
)


def behaviour_check(path: str) -> list[str]:
    """Import the spliced puller and assert the exclusion behaviour, in order."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("puller_spliced_under_test", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"REFUSED: cannot import {path}")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except ImportError as exc:
        raise SystemExit(
            f"REFUSED: cannot import the spliced puller ({exc}). Its sibling helper modules "
            "are not on this host, so the behaviour probe cannot run here."
        )
    pats = mod.BOT_COMMENT_RES
    problems = []

    def excluded(body: str) -> bool:
        stripped = body.strip().lstrip()
        return any(p.match(stripped) for p in pats)

    if not excluded(ECHO):
        problems.append("the gate echo is still classified")
    if not excluded(ECHO_TRAILING):
        problems.append("an echo with a trailing paragraph is still classified")
    if excluded(PROSE_QUOTE):
        problems.append("a prose comment that quotes the gate was excluded")
    # index 3 is the AR-verdict pattern; appending must not shift it
    if not pats[3].match("**AR** hand:pi engine:codex run `run_1` (pinned gpt-6.1-sol/openai-codex; served "):
        problems.append("BOT_COMMENT_RES[3] is no longer the AR pattern (index shifted)")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument(
        "--file",
        default=os.environ.get("SHA5801_PULLER", "~/HermesWorkspace/linear-fleet-pull-v2.py"),
        help="path to the live puller (default: %(default)s)",
    )
    ap.add_argument("--apply", action="store_true", help="write the splice (default: dry run)")
    ap.add_argument("--dry-run", action="store_true", help="verify the plan, write nothing")
    ap.add_argument("--diff", action="store_true", help="print a unified diff and exit")
    ap.add_argument("--allow-sha-mismatch", action="store_true", help="not recommended")
    args = ap.parse_args()

    target = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(target):
        print(f"REFUSED: {target} is not a file (the puller is not on this lane)")
        return 2
    got = sha256_file(target)
    print(f"puller: {target}")
    print(f"sha256: {got}")
    if got != PREIMAGE_SHA and not args.allow_sha_mismatch:
        print(
            f"REFUSED: pre-image sha mismatch (expected {PREIMAGE_SHA}).\n"
            "Re-measure the live puller and re-pin PREIMAGE_SHA before installing; the\n"
            "anchor search is only proven against the pinned shape."
        )
        return 2
    if got != PREIMAGE_SHA:
        print("WARNING: sha mismatch allowed by flag; the anchor is unproven on this file")

    src = io.open(target, encoding="utf-8").read()
    before_n = count_patterns(src)
    out = splice(src)
    after_n = count_patterns(out)
    if after_n != before_n + 1:
        print(f"REFUSED: tuple did not grow by one ({before_n} -> {after_n})")
        return 2
    print(f"BOT_COMMENT_RES: {before_n} -> {after_n} patterns (appended at the END)")

    if args.diff:
        import difflib

        sys.stdout.writelines(
            difflib.unified_diff(
                src.splitlines(keepends=True),
                out.splitlines(keepends=True),
                fromfile=target,
                tofile=target + " (SHA-5801 self-echo)",
                n=3,
            )
        )
        return 0

    tmpdir = tempfile.mkdtemp(prefix="sha5801-puller-")
    probe = os.path.join(tmpdir, os.path.basename(target))
    io.open(probe, "w", encoding="utf-8").write(out)
    # import the SPLICED COPY, resolving the puller's sibling helpers from their real
    # directory (read-only: nothing is copied, nothing next to the live file is touched)
    sys.path.insert(0, os.path.dirname(target))
    problems = behaviour_check(probe)
    if problems:
        print("REFUSED: behaviour check failed after the splice:")
        for p in problems:
            print(f"  - {p}")
        return 2
    print("behaviour: echo excluded, echo+trailing excluded, prose quote still classified, AR index intact")

    if not args.apply:
        print("DRY RUN: nothing written.")
        return 0

    backup = f"{target}.bak-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
    shutil.copy2(target, backup)
    io.open(target, "w", encoding="utf-8").write(out)
    print(f"WROTE {target} (backup {backup})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
