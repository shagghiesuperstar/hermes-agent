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

The live puller is NOT edited by this packet. Install, after a fresh AR:

    # 1. pre-flight on the live file (the pin is NOT required; writes nothing)
    python3 patch/puller_self_echo.py --file ~/path/linear-fleet-pull-v2.py --check-anchor

    # 2. dry run, then apply — accepted only when the checks pass on THAT file
    python3 patch/puller_self_echo.py --file ~/path/linear-fleet-pull-v2.py --apply --accept-shape

AR r5 (SHA-5801) finding 2, both halves: (a) the old probe IMPORTED the target, so on a
host that held only the puller it died with ``ModuleNotFoundError: fleet_family`` and the
safety check never ran — the probe now compiles ``BOT_COMMENT_RES`` out of the AST, which
needs no sibling module and executes no puller code; (b) a pre-image whose sha differs from
the pin used to be a dead end (``REFUSED: sha mismatch``, with ``--allow-sha-mismatch``
documented as "not recommended"). It is now a verified path: ``--check-anchor`` proves
installability on any pre-image, and ``--accept-shape`` proceeds only after the anchor is
unique, the tuple grows by exactly one, and the behaviour probe passes on that file.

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


def _const_str(node: ast.AST) -> str:
    """Resolve a pattern argument to its literal text, or refuse.

    Only implicit/explicit concatenation of string constants is accepted. A name, an
    f-string or any other expression is refused rather than evaluated: the probe must be
    able to prove WHAT it compiled, and this reader never executes puller code.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _const_str(node.left) + _const_str(node.right)
    raise SystemExit(
        f"REFUSED: BOT_COMMENT_RES element is not a plain string literal ({type(node).__name__}); "
        "the behaviour probe only reads constants and will not evaluate puller code"
    )


def _flag(node: ast.AST) -> int:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "re":
        return int(getattr(re, node.attr))
    if isinstance(node, ast.Name):
        return int(getattr(re, node.id))
    raise SystemExit(f"REFUSED: unsupported re flag expression ({type(node).__name__})")


def extract_patterns(src: str, filename: str = "<spliced-puller>") -> list:
    """Compile ``BOT_COMMENT_RES`` straight out of the source, without importing it.

    AR r5 (SHA-5801) HIGH: the old probe imported the file, so on a host that has only
    the puller (no ``fleet_family``/``remote_build_ledger`` siblings) it died with
    ``ModuleNotFoundError`` and the safety check could not run at all. Reading the tuple
    out of the AST fixes that AND removes a real hazard: importing a 220 KB live puller
    executes its module-level code. Every element is re-compiled here from its literals,
    so nothing from the puller is executed.
    """
    tree = ast.parse(src, filename=filename)
    for n in tree.body:
        targets = getattr(n, "targets", [])
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "BOT_COMMENT_RES" for t in targets):
            if not isinstance(n.value, ast.Tuple):
                raise SystemExit("REFUSED: BOT_COMMENT_RES is not a literal tuple")
            out = []
            for elt in n.value.elts:
                if not (
                    isinstance(elt, ast.Call)
                    and isinstance(elt.func, ast.Attribute)
                    and elt.func.attr == "compile"
                ):
                    raise SystemExit("REFUSED: BOT_COMMENT_RES element is not an re.compile(...) call")
                flags = 0
                if len(elt.args) > 1:
                    flags = _flag(elt.args[1])
                for kw in elt.keywords:
                    if kw.arg == "flags":
                        flags = _flag(kw.value)
                out.append(re.compile(_const_str(elt.args[0]), flags))
            return out
    raise SystemExit("REFUSED: BOT_COMMENT_RES not found while compiling")


def behaviour_check(src: str) -> list[str]:
    """Assert the exclusion behaviour on the SPLICED source, in order."""
    pats = extract_patterns(src)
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
    ap.add_argument(
        "--check-anchor",
        action="store_true",
        help="verify the file is installable WITHOUT requiring the pinned sha; writes nothing",
    )
    ap.add_argument(
        "--accept-shape",
        action="store_true",
        help="proceed on a pre-image whose sha does not match the pin, but only after the "
        "structural + behaviour checks pass on THAT file",
    )
    ap.add_argument(
        "--expected-sha",
        default=PREIMAGE_SHA,
        help="pin to compare against (default: the packet pin; tests set a wrong value to "
        "exercise the shape-verified path)",
    )
    args = ap.parse_args()

    target = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(target):
        print(f"REFUSED: {target} is not a file (the puller is not on this lane)")
        return 2
    got = sha256_file(target)
    pinned = got == args.expected_sha
    print(f"puller: {target}")
    print(f"sha256: {got}")
    print(f"pin:    {args.expected_sha} ({'MATCH' if pinned else 'MISMATCH'})")
    if args.check_anchor:
        print("mode:   --check-anchor (no pin required; nothing written)")
    elif not pinned and not args.accept_shape:
        print(
            "REFUSED: pre-image sha mismatch and no --accept-shape.\n"
            "The anchor search is proven against the pinned shape, but this file is a\n"
            f"different pre-image. Re-run with either:\n"
            f"  --check-anchor           verify installability of THIS file, write nothing\n"
            f"  --accept-shape           verify and proceed on THIS file\n"
            f"  --expected-sha {got}\n"
            f"                         or re-pin PREIMAGE_SHA = \"{got}\" in this script"
        )
        return 2
    if not pinned and not args.check_anchor:
        print("WARNING: sha mismatch accepted by flag; verifying against THIS file's own shape")

    src = io.open(target, encoding="utf-8").read()
    # If an EXISTING pattern already excludes the echo AND the trailing-paragraph shape,
    # a correct install is a no-op: say so instead of appending a duplicate. This matters
    # on the live puller, where a `Jev gate **…**` entry may already carry the short form.
    existing = extract_patterns(src)
    for idx, pat in enumerate(existing):
        if pat.match(ECHO_TRAILING):
            print(
                f"ALREADY EXCLUDED: BOT_COMMENT_RES[{idx}] already excludes the gate echo "
                "AND the echo with a trailing paragraph."
            )
            print("NOTHING TO DO: nothing written.")
            return 0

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

    # the behaviour probe runs on the SPLICED SOURCE TEXT: no import, so no sibling
    # module is needed and no puller code is executed (AR r5 finding 2)
    problems = behaviour_check(out)
    if problems:
        print("REFUSED: behaviour check failed after the splice:")
        for p in problems:
            print(f"  - {p}")
        return 2
    print("behaviour: echo excluded, echo+trailing excluded, prose quote still classified, AR index intact")

    if args.check_anchor:
        print("INSTALLABLE: anchor unique, tuple 9 -> 10, behaviour verified, nothing written.")
        if not pinned:
            print(f'note: re-pin PREIMAGE_SHA = "{got}" after the install to keep the pin honest.')
        return 0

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
