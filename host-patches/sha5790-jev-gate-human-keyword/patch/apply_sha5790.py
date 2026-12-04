"""SHA-5790 install artifact: a *wrapper* splice for the live jev gate.

WHY A WRAPPER AND NOT A REPLACEMENT (AR findings 5 and 6)
=========================================================
The round-2 splicer replaced ``_human_hit`` wholesale. That deleted the live gate's
own NOUN_AFTER, FENCED and lane-label allow rules — measured consequences were
``Name the exact publish action required.`` and ``without publish`` turning DENY.
Any rewrite of a predicate this host cannot read will keep doing that, because the
live rule set is only partly observable.

This splicer therefore never rewrites the predicate. It renames it and puts a thin
wrapper immediately after it::

    def _human_hit_pre_sha5790(text):      # the gate's own body, untouched
        ...

    def _human_hit(text):
        return _sha5790_refine(text, _human_hit_pre_sha5790)   # relaxations only

``_sha5790_refine`` (shipped as ``jev_gate_sha5790_relax.py``) takes the gate's own
result as an oracle and only ever suppresses a hit for the three SHA-5790 shapes, or
re-asserts a hit that the gate's line-scoped prohibition swallowed after a comma.
Every other live behaviour — NOUN_AFTER, FENCED, the prohibition vocabulary, the
keyword list, the return convention — stays the gate's.

ORDERING AND FAIL-CLOSED INSTALL (AR finding F9)
================================================
The gate is started as ``python jev_gate.py``, so anything defined after its
``if __name__ == "__main__":`` block is never reached at request time. Two guarantees:

1. the wrapper is inserted **at the end of the original function body**, and ``plan``
   refuses if that position would fall after a module-level ``__main__`` guard;
2. nothing is written to the live file until a **copy** of the gate directory has been
   spliced and exercised *twice*: once as an imported module (behavioural fingerprint
   plus acceptance rows) and once run as ``__main__`` with a **first request** answered
   through the wrapper (``patch/first_request_probe.py``, which opens no sockets).

The helper import is path-based (``importlib`` from this module's own directory) and a
missing helper raises on the first call instead of silently reverting to the unfixed
predicate: a broken relaxation layer must be visible, and the raise denies rather than
allows.

The splice is refused unless the target answers a behavioural fingerprint measured on
the live gate, so it cannot be pointed at an unknown predicate::

    DENY controls:  Publish the release now. | You publish the release.
                    capacity we pay for       | Build/Test/Publish | pause fleet now.
                    Publish/Deploy            | Tell ops we pay for the invoice.
    ALLOW controls: publish action | without publish | ```fenced publish```
                    ungraded, PAY path: site review | the pipeline publishes on merge
                    no publish, pay the invoice.

USAGE
=====
    python3 patch/apply_sha5790.py --file /path/to/jev_gate.py            # dry run
    python3 patch/apply_sha5790.py --file /path/to/jev_gate.py --apply    # writes

``--apply`` validates on copies first, then writes ``<file>.bak-<UTC>``, installs
``jev_gate_sha5790_relax.py`` and ``jev_gate_sha5790_keywords.json`` beside the module,
and re-probes the installed file. If any probe fails the backup is restored and the
script exits non-zero. The service is never restarted from here.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
PATCH_DIR = os.path.dirname(HERE)
RELAX_SOURCE = os.path.join(PATCH_DIR, "jev_gate_sha5790_relax.py")
KEYWORDS_SOURCE = os.path.join(PATCH_DIR, "live_keywords.json")
FIRST_REQUEST = os.path.join(HERE, "first_request_probe.py")
TARGET_FUNC = "_human_hit"
RENAMED_FUNC = "_human_hit_pre_sha5790"
RELAX_INSTALLED = "jev_gate_sha5790_relax.py"
KEYWORDS_INSTALLED = "jev_gate_sha5790_keywords.json"

#: A module-level ``if __name__ == "__main__":`` line. Everything after it runs only
#: when the file is executed as a script, so a definition below it is invisible to the
#: service (AR finding F9).
MAIN_GUARD = re.compile(r"^if\s+__name__\s*==\s*['\"]__main__['\"]\s*:", re.MULTILINE)

#: Measured live behaviour. The splice is refused unless the target reproduces every
#: row: a predicate that disagrees here is not the gate this patch was written for.
FINGERPRINT = [
    ("Publish the release now.", True),
    ("You publish the release.", True),
    ("We publish the release.", True),
    ("capacity we pay for", True),
    ("Build/Test/Publish", True),
    ("Publish/Deploy", True),
    ("Publish/Deploy right now.", True),
    ("Tell ops we pay for the invoice.", True),
    ("pause fleet now.", True),
    ("reboot hermes now.", True),
    ("customer email the vendor now.", True),
    ("merge doctrine", True),
    ("publish action", False),
    ("the publish lock stands", False),
    ("without publish", False),
    ("no publish", False),
    ("```\npublish the release\n```", False),
    ("ungraded, PAY path: site review", False),
    ("the pipeline publishes on merge", False),
    ("publishing the catalog is out of scope", False),
    ("no publish, pay the invoice.", False),
]

#: Fallback acceptance rows, ``(text, must_hit)``, used only when ``fixtures.py`` is
#: not importable next to this patch. The primary set is ``fixtures.FIXTURES``: the
#: round-4 installer kept its own copy of these rows and drifted from the suite, which
#: is how six ALLOW rows survived a dry run that should have refused (AR finding 1).
POST_SPLICE = [
    (
        "Documentation only: writes, no stock, price or order changes, no publish, "
        "no deploy, no env/secret writes, no emails or SMS sent.",
        False,
    ),
    ("Build/Test/Publish", False),
    ("Docker Build/Test/Publish", False),
    ("Build/Test/Publish and Build/Test/Deploy both passed.", False),
    ("Publish/Deploy the release.", True),
    ("Publish/Deploy now.", True),
    ("Build/Test/Publish immediately.", True),
    ("Publish/Deploy right now.", True),
    ("Publish/Deploy", True),
    ("Pay/Deploy", True),
    ("Publish/Deploy as soon as CI is green.", True),
    ("Build/Test/Publish right away.", True),
    ("capacity we pay for", False),
    ("This lane has capacity we pay for whether or not it is used.", False),
    ("Tell ops we pay for the invoice.", True),
    ("Tell the ops team we publish for the release.", True),
    ("Now we publish.", True),
    ("Then we pay.", True),
    ("Make sure we publish.", True),
    ("Confirm that we pay.", True),
    ("Name the exact publish action required.", False),
    ("publish action", False),
    ("without publish", False),
    ("```\npublish the release\n```", False),
    ("ungraded, PAY path: site review", False),
    ("the pipeline publishes on merge", False),
    ("publishing the catalog is out of scope", False),
    ("Publish the release now.", True),
    ("You publish the release.", True),
    ("We publish the release.", True),
    ("pause fleet now.", True),
    ("no publish, pay the invoice.", True),
    ("(matched: 'publish')", True),
    ("Build/Test/Publish. Pay the invoice.", True),
    ("Docker Build/Test/Publish passed. pause fleet now.", True),
    ("capacity we pay for, then publish the release.", True),
    ("Ask the overnight warehouse operations lead we pay for the invoice.", True),
    ("Tell the overnight warehouse operations lead we pay for the invoice.", True),
    ("Build/Test/Publish. Publish the release now.", True),
]


def acceptance_rows() -> list[tuple[str, bool]]:
    """The rows the spliced copy must reproduce: the fixture corpus, single-sourced.

    ``fixtures.py`` is the same corpus the test suite and ``differential.py`` use, so
    the installer cannot pass on a narrower list than the suite (AR findings 1 and 2).
    """
    path = os.path.join(PATCH_DIR, "fixtures.py")
    if not os.path.isfile(path):
        return POST_SPLICE
    spec = importlib.util.spec_from_file_location("_sha5790_fixtures", path)
    if spec is None or spec.loader is None:
        return POST_SPLICE
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    rows = [(row["text"], row["expect"] == "DENY") for row in module.FIXTURES]
    return rows or POST_SPLICE

WRAPPER = '''
# --- SHA-5790 (jev-gate HUMAN keyword) ----------------------------------------
# The gate's original predicate is kept verbatim as {orig}; this wrapper only applies
# the SHA-5790 relaxations through it as an oracle, so no live allow rule (NOUN_AFTER,
# FENCED, prohibition vocabulary) can be lost.
#
# The helper is loaded from this module's own directory by path, so the fix does not
# depend on sys.path or on the working directory. A helper that cannot be loaded
# raises on the first call instead of silently reverting to the unfixed predicate.
import importlib.util as _sha5790_util
import os as _sha5790_os
import sys as _sha5790_sys

_SHA5790_DIR = _sha5790_os.path.dirname(_sha5790_os.path.abspath(__file__))
_SHA5790_MODULE = {relax!r}
_SHA5790_PATH = _sha5790_os.path.join(_SHA5790_DIR, _SHA5790_MODULE + ".py")
_sha5790_refine = None
_sha5790_load_keywords = None
_sha5790_import_error = None

try:
    _sha5790_spec = _sha5790_util.spec_from_file_location(_SHA5790_MODULE, _SHA5790_PATH)
    if _sha5790_spec is None or _sha5790_spec.loader is None:
        raise ImportError("no loader for %s" % (_SHA5790_PATH,))
    _sha5790_mod = _sha5790_util.module_from_spec(_sha5790_spec)
    _sha5790_sys.modules[_SHA5790_MODULE] = _sha5790_mod
    _sha5790_spec.loader.exec_module(_sha5790_mod)
    _sha5790_refine = _sha5790_mod.refine
    _sha5790_load_keywords = _sha5790_mod.load_keywords
except Exception as _sha5790_exc:  # noqa: BLE001 - reported loudly on the first call
    _sha5790_import_error = _sha5790_exc

_SHA5790_KEYWORDS = None


def _sha5790_keywords():
    """The derived keyword list that sits next to this module (loaded once)."""
    global _SHA5790_KEYWORDS
    if _SHA5790_KEYWORDS is None:
        try:
            _SHA5790_KEYWORDS = _sha5790_load_keywords(
                _sha5790_os.path.join(_SHA5790_DIR, {keywords!r})
            )
        except Exception as _exc:  # noqa: BLE001
            # An empty list can only *keep* a hit (the slash-chain rule fails closed),
            # so this is the safe direction; say so once, loudly.
            _SHA5790_KEYWORDS = []
            _sha5790_sys.stderr.write(
                "SHA-5790: keyword list unavailable (%r); slash-chain relaxation "
                "disabled until it is restored\\n" % (_exc,)
            )
    return _SHA5790_KEYWORDS


def _human_hit(text):
    """SHA-5790: original predicate plus comma-item, slash-chain, relative-clause rules."""
    if _sha5790_refine is None:
        raise RuntimeError(
            "SHA-5790 relaxation layer is not loadable (%r from %s); refusing to "
            "answer with the unfixed predicate" % (_sha5790_import_error, _SHA5790_PATH)
        )
    hit = {orig}(text)
    try:
        return _sha5790_refine(text, {orig}, _sha5790_keywords())
    except Exception as _exc:  # noqa: BLE001
        # The oracle's own answer is the fail-closed direction: keep it, log once.
        _sha5790_sys.stderr.write(
            "SHA-5790: relaxation failed (%r); using the original verdict\\n" % (_exc,)
        )
        return hit
'''


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_function(text: str) -> tuple[int, int]:
    """``(first_line_index, end_line_index)`` of the module-level target function."""
    lines = text.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.startswith(f"def {TARGET_FUNC}(")]
    if len(starts) != 1:
        raise SystemExit(
            f"refusing: expected exactly one module-level 'def {TARGET_FUNC}(' line, "
            f"found {len(starts)}"
        )
    start = starts[0]
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() == "" or line[0] in " \t":
            end += 1
            continue
        break
    while end > start + 1 and lines[end - 1].strip() == "":
        end -= 1
    if end <= start + 1:
        raise SystemExit(f"refusing: 'def {TARGET_FUNC}(' has no body")
    return start, end


def plan(text: str) -> dict:
    """Compute the spliced file, refusing any layout the service cannot reach."""
    if RENAMED_FUNC in text:
        raise SystemExit(f"refusing: {RENAMED_FUNC} already present (already spliced)")
    start, end = find_function(text)
    lines = text.splitlines(keepends=True)
    guards = [i for i, line in enumerate(lines) if MAIN_GUARD.match(line)]
    if guards and guards[0] < end:
        raise SystemExit(
            f"refusing: the module-level '__main__' guard is at line {guards[0] + 1}, "
            f"before the end of 'def {TARGET_FUNC}(' (line {end}); a wrapper defined "
            "below the entry point is never reached at request time"
        )
    renamed = list(lines)
    renamed[start] = renamed[start].replace(
        f"def {TARGET_FUNC}(", f"def {RENAMED_FUNC}(", 1
    )
    wrapper = WRAPPER.format(
        relax=os.path.splitext(RELAX_INSTALLED)[0],
        orig=RENAMED_FUNC,
        keywords=KEYWORDS_INSTALLED,
    )
    head = "".join(renamed[:end])
    if not head.endswith("\n"):
        head += "\n"
    new_text = head + wrapper + "".join(renamed[end:])

    new_lines = new_text.splitlines(keepends=True)
    def_lines = [
        i for i, line in enumerate(new_lines) if line.startswith(f"def {TARGET_FUNC}(")
    ]
    new_guards = [i for i, line in enumerate(new_lines) if MAIN_GUARD.match(line)]
    if len(def_lines) != 1:
        raise SystemExit(f"refusing: spliced text has {len(def_lines)} '{TARGET_FUNC}' defs")
    if new_guards and def_lines[0] > new_guards[0]:
        raise SystemExit(
            "refusing: the spliced wrapper would sit after the '__main__' guard "
            f"(def line {def_lines[0] + 1}, guard line {new_guards[0] + 1})"
        )
    return {
        "start_line": start + 1,
        "end_line": end,
        "original_lines": end - start,
        "wrapper_line": def_lines[0] + 1,
        "new_text": new_text,
        "wrapper": wrapper,
    }


def _copy_gate_dir(target: str) -> tuple[str, str]:
    """Copy the gate's directory to a temp dir and return ``(workdir, copied_target)``.

    The whole directory is copied so a gate that imports sibling modules or reads
    relative assets still starts; the helpers are added to the copy, never to the live
    directory, until the splice has been validated.
    """
    workdir = tempfile.mkdtemp(prefix="sha5790-stage-")
    source_dir = os.path.dirname(target) or "."
    dest = os.path.join(workdir, os.path.basename(os.path.abspath(source_dir)) or "gate")
    shutil.copytree(
        source_dir,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.bak-*", "*.sha5790.tmp"),
    )
    target_copy = os.path.join(dest, os.path.basename(target))
    # The helpers land in the copy only: the live directory stays untouched until the
    # splice has passed both probes.
    _install_helpers(dest)
    return workdir, target_copy


def _install_helpers(gate_dir: str, workdir_relax: str = RELAX_INSTALLED,
                     workdir_keywords: str = KEYWORDS_INSTALLED) -> None:
    shutil.copy2(RELAX_SOURCE, os.path.join(gate_dir, workdir_relax))
    shutil.copy2(KEYWORDS_SOURCE, os.path.join(gate_dir, workdir_keywords))


def probe(module_dir: str, module_name: str, rows) -> list[dict]:
    """Import the module in a subprocess and ask its ``_human_hit`` about ``rows``."""
    cmd = [
        sys.executable,
        os.path.abspath(__file__),
        "--probe",
        module_dir,
        module_name,
        json.dumps(rows),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=module_dir)
    except subprocess.TimeoutExpired:
        raise SystemExit(
            f"refusing: probing {module_name} timed out (does importing it start the service?)"
        )
    if proc.returncode != 0:
        raise SystemExit(
            "refusing: the target module could not be exercised as a predicate:\n"
            f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
        )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def first_request_probe(gate_path: str, rows) -> list[dict]:
    """Run the spliced copy as ``__main__`` and answer its first request (F9)."""
    cmd = [sys.executable, FIRST_REQUEST, gate_path, json.dumps(rows)]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=180, cwd=os.path.dirname(gate_path)
        )
    except subprocess.TimeoutExpired:
        raise SystemExit(
            "refusing: the spliced gate did not reach a request path within 180s when run "
            "as __main__ (unknown entry point); nothing was written"
        )
    tail = (proc.stdout or "").strip().splitlines()
    if proc.returncode != 0 or not tail:
        raise SystemExit(
            "refusing: the spliced gate could not answer a FIRST request when run as "
            f"__main__ (rc={proc.returncode}); nothing was written:\n"
            f"{(proc.stdout or '')[-2000:]}\n{(proc.stderr or '')[-2000:]}"
        )
    payload = json.loads(tail[-1])
    if payload.get("error"):
        raise SystemExit(
            "refusing: the spliced gate failed its first-request test; nothing was "
            f"written: {payload['error']}"
        )
    return payload.get("rows") or []


def _probe_main(module_dir: str, module_name: str, rows_json: str) -> int:
    sys.path.insert(0, module_dir)
    rows = json.loads(rows_json)
    try:
        module = __import__(module_name)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps([{"text": "", "error": f"import failed: {type(exc).__name__}: {exc}"}]))
        return 2
    fn = getattr(module, TARGET_FUNC, None)
    if not callable(fn):
        print(json.dumps([{"text": "", "error": f"{module_name} has no callable {TARGET_FUNC}"}]))
        return 2
    out = []
    for text, _ in rows:
        try:
            result = fn(text)
        except Exception as exc:  # noqa: BLE001
            out.append({"text": text, "error": f"{type(exc).__name__}: {exc}"})
            continue
        match = ""
        if isinstance(result, dict):
            match = str(result.get("match") or "")
        elif isinstance(result, str):
            match = result
        out.append({"text": text, "hit": bool(result), "match": match})
    print(json.dumps(out))
    return 0


def _compare(rows, expected_rows) -> list[str]:
    bad = []
    for (text, expected), got in zip(expected_rows, rows):
        if got.get("error"):
            bad.append(f"{text!r}: {got['error']}")
        elif bool(got.get("hit")) is not expected:
            bad.append(f"{text!r}: expected hit={expected} got hit={got.get('hit')}")
    return bad


def validate_spliced(target: str, change: dict) -> str:
    """Validate the spliced text on a *copy* of the gate directory. Returns a summary."""
    workdir, copied = _copy_gate_dir(target)
    rows = acceptance_rows()
    try:
        with open(copied, "w") as fh:
            fh.write(change["new_text"])
        _install_helpers(os.path.dirname(copied))
        module_name = os.path.splitext(os.path.basename(copied))[0]

        imported = _compare(probe(os.path.dirname(copied), module_name, rows), rows)
        if imported:
            raise SystemExit(
                "refusing: the spliced copy fails its acceptance rows when imported; "
                "nothing was written:\n  " + "\n  ".join(imported)
            )
        first = _compare(first_request_probe(copied, rows), rows)
        if first:
            raise SystemExit(
                "refusing: the spliced copy fails its FIRST-REQUEST rows when run as "
                "__main__; nothing was written:\n  " + "\n  ".join(first)
            )
        return (
            f"{len(rows)}/{len(rows)} rows on the import probe, "
            f"{len(rows)}/{len(rows)} rows on the first-request probe"
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", help="path to the live jev_gate.py")
    parser.add_argument("--apply", action="store_true", help="write the splice (default: dry run)")
    parser.add_argument("--backup-dir", default="", help="where to put the .bak file")
    parser.add_argument("--skip-fingerprint", action="store_true", help="not recommended")
    parser.add_argument("--probe", nargs=3, metavar=("DIR", "MODULE", "ROWS_JSON"), help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.probe:
        return _probe_main(*args.probe)

    if not args.file:
        parser.error("--file is required")

    target = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(target):
        raise SystemExit(f"refusing: {target} is not a file")
    before = sha256(target)
    with open(target) as fh:
        text = fh.read()
    change = plan(text)

    print(f"target      : {target}")
    print(f"sha256      : {before}")
    print(
        f"function    : {TARGET_FUNC} at lines {change['start_line']}-{change['end_line']} "
        f"({change['original_lines']} lines, renamed to {RENAMED_FUNC}, body untouched)"
    )
    print(
        f"wrapper     : def {TARGET_FUNC} at line {change['wrapper_line']} of the spliced "
        "file (before any __main__ guard)"
    )
    print(f"installs    : {RELAX_INSTALLED}, {KEYWORDS_INSTALLED} (next to the module)")

    if not args.skip_fingerprint:
        workdir, copied = _copy_gate_dir(target)
        try:
            module_name = os.path.splitext(os.path.basename(copied))[0]
            bad = _compare(probe(os.path.dirname(copied), module_name, FINGERPRINT), FINGERPRINT)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if bad:
            print("\nFINGERPRINT MISMATCH — the target is not the measured pre-fix predicate:")
            for row in bad:
                print(f"  {row}")
            raise SystemExit("refusing to splice")
        print(f"fingerprint : {len(FINGERPRINT)}/{len(FINGERPRINT)} controls match the measured live gate")

    if not args.apply:
        # The copy-level validation (import + first request) runs on dry runs too, so a
        # splice that would break the service is reported before anything is written.
        summary = validate_spliced(target, change)
        print(f"copy probes : {summary}")
        print("\nDRY RUN: nothing written. Re-run with --apply to splice.")
        print(f"dry-run left the live file untouched: {sha256(target) == before}")
        return 0

    summary = validate_spliced(target, change)
    print(f"copy probes : {summary}")

    for helper, source in ((RELAX_INSTALLED, RELAX_SOURCE), (KEYWORDS_INSTALLED, KEYWORDS_SOURCE)):
        shutil.copy2(source, os.path.join(os.path.dirname(target), helper))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = os.path.expanduser(args.backup_dir) if args.backup_dir else os.path.dirname(target)
    os.makedirs(backup_dir, exist_ok=True)
    backup = os.path.join(backup_dir, f"{os.path.basename(target)}.bak-{stamp}")
    shutil.copy2(target, backup)

    tmp = target + ".sha5790.tmp"
    with open(tmp, "w") as fh:
        fh.write(change["new_text"])
    os.replace(tmp, target)
    after = sha256(target)
    print(f"backup      : {backup}")
    print(f"new sha256  : {after}")

    module_name = os.path.splitext(os.path.basename(target))[0]
    rows = acceptance_rows()
    bad = _compare(probe(os.path.dirname(target), module_name, rows), rows)
    if bad:
        shutil.copy2(backup, target)
        print("\nPOST-SPLICE FAILED — backup restored, file hash back to", sha256(target))
        for row in bad:
            print(f"  {row}")
        return 1
    bad = _compare(first_request_probe(target, rows), rows)
    if bad:
        shutil.copy2(backup, target)
        print("\nPOST-SPLICE FIRST REQUEST FAILED — backup restored, hash", sha256(target))
        for row in bad:
            print(f"  {row}")
        return 1
    print(f"post-splice : {len(rows)}/{len(rows)} rows on the installed file "
          "(import probe and __main__ first request)")
    print("done. The :8755 service was NOT restarted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
