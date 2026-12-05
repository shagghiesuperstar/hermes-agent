"""SHA-5801 install artifact: a *wrapper* splice on top of SHA-5790's wrapper.

WHAT IT DOES TO THE LIVE FILE
=============================
The live `jev_gate.py` (sha256 ``17e2db92…``) already carries SHA-5790:

    def _human_hit(text):
        hit = _human_hit_pre_sha5790(text)
        try:
            return _sha5790_refine(text, _human_hit_pre_sha5790, _sha5790_keywords())
        except Exception:
            return hit

This installer renames that function to ``_human_hit_post_sha5790`` and puts a new
``_human_hit`` in its place:

    def _human_hit(text):
        live = lambda t: _human_hit_post_sha5790(t)      # the whole live chain
        return _sha5801_refine(text, live, _sha5801_keywords())

The oracle is therefore SHA-5790's output — not the pre-5790 predicate. That is not
cosmetic: the pre-5790 predicate re-DENYs the comma-inside-parens list, the CI job
name and the cost clause, so an oracle wired to it would make this layer a no-op
on D1-D5 while every isolated fixture still passed.

FAIL-CLOSED CONTRACT
====================
* a helper that cannot be imported raises on the first call (deny), never reverts
  silently to the unfixed chain;
* the splice is refused if ``_human_hit`` is missing, duplicated, already spliced,
  or placed after a module-level ``__main__`` guard;
* the keyword sidecar is installed under this packet's own name, and a sidecar that
  loads to ``[]`` is a failed install, not an empty vocabulary (the SHA-5790 lesson).

USAGE
=====
    python3 patch/apply_sha5801.py --file /path/to/jev_gate.py             # dry run
    python3 patch/apply_sha5801.py --file /path/to/jev_gate.py --apply     # writes

A dry run validates on a copy first (splice → import → first request) and proves the
live file's hash is unchanged. ``--apply`` additionally writes ``<file>.bak-<UTC>``,
installs the sidecar, and re-probes the installed file; on any failure the backup is
restored and the exit code is non-zero. The service is never restarted from here.
"""

from __future__ import annotations

import argparse
import hashlib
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
RELAX_SOURCE = os.path.join(PATCH_DIR, "jev_gate_sha5801_relax.py")
KEYWORDS_SOURCE = os.path.join(PATCH_DIR, "live_keywords.json")
FIRST_REQUEST = os.path.join(HERE, "first_request_probe.py")
TARGET_FUNC = "_human_hit"
RENAMED_FUNC = "_human_hit_post_sha5790"
RELAX_INSTALLED = "jev_gate_sha5801_relax.py"
KEYWORDS_INSTALLED = "jev_gate_sha5801_keywords.json"

#: The measured pre-image this packet was written against. ``--apply`` refuses any
#: other file; a dry run reports the mismatch and still measures (read-only).
PREIMAGE_SHA = "17e2db92bf7a069551f9acde278e2bd4736f68fee63b301285d53584bcd522f9"

#: The SHA-5790 chain must be present, or this packet's oracle does not exist.
REQUIRED_SHA5790_SYMBOLS = (
    "_human_hit_pre_sha5790",
    "_sha5790_refine",
    "_sha5790_keywords",
)

MAIN_GUARD = re.compile(r"^if\s+__name__\s*==\s*['\"]__main__['\"]\s*:", re.MULTILINE)

#: Rows whose answer must come from the FULL classifier (its routing is part of the
#: contract: ``Docker Build/Test/Publish`` legitimately routes HEAVY). Every other row
#: is judged on ``_human_hit`` alone, which is the predicate SHA-5801 changes.
#: Measured controls. The splice is refused unless the target reproduces every row:
#: a predicate that disagrees here is not the gate this packet was written for.
FINGERPRINT = [
    ("Publish the release now.", True),
    ("You publish the release.", True),
    ("We publish the release.", True),
    ("Please pay the invoice.", True),
    ("spend $500 on ads.", True),
    ("capacity we pay for", False),
    ("Build/Test/Publish", False),
    ("Docker Build/Test/Publish", False),
    ("no publish", False),
    ("without publish", False),
    ("publish action", False),
    ("the publish lock stands", False),
    ("```\npublish the release\n```", False),
    ("ungraded, PAY path: site review", False),
    ("publishing the catalog is out of scope", False),
    ("Documentation only: writes, no stock, price or order changes, no publish, no deploy.", False),
]

WRAPPER = '''
# --- SHA-5801 (jev-gate HUMAN keyword: discussion is not instruction) ---------
# The SHA-5790 chain is kept verbatim as {orig}; this wrapper runs SHA-5801's
# relaxations on top of IT, so the oracle is the live verdict and no SHA-5790
# relaxation (comma list, CI job name, cost clause) can be lost.
#
# The helper is loaded from this module's own directory by path. A helper that
# cannot be loaded raises on the first call instead of silently reverting.
import importlib.util as _sha5801_util
import os as _sha5801_os
import sys as _sha5801_sys

_SHA5801_DIR = _sha5801_os.path.dirname(_sha5801_os.path.abspath(__file__))
_SHA5801_MODULE = {relax!r}
_SHA5801_PATH = _sha5801_os.path.join(_SHA5801_DIR, _SHA5801_MODULE + ".py")
_sha5801_refine = None
_sha5801_import_error = None
_sha5801_keywords_cache = None

try:
    _sha5801_spec = _sha5801_util.spec_from_file_location(_SHA5801_MODULE, _SHA5801_PATH)
    if _sha5801_spec is None or _sha5801_spec.loader is None:
        raise ImportError("no loader for %s" % (_SHA5801_PATH,))
    _sha5801_mod = _sha5801_util.module_from_spec(_sha5801_spec)
    _sha5801_sys.modules[_SHA5801_MODULE] = _sha5801_mod
    _sha5801_spec.loader.exec_module(_sha5801_mod)
    _sha5801_refine = _sha5801_mod.refine
except Exception as _sha5801_exc:  # noqa: BLE001 - raised loudly on the first call
    _sha5801_import_error = _sha5801_exc


def _sha5801_keywords():
    """The vocabulary the live gate already matches (SHA-5790's sidecar).

    A sidecar that loads to an empty list is a failed install, so it raises here
    instead of silently leaving the gate with only its stock vocabulary.
    """
    global _sha5801_keywords_cache
    if _sha5801_keywords_cache is not None:
        return _sha5801_keywords_cache
    loaded = _sha5790_keywords()
    if not loaded:
        raise RuntimeError("SHA-5801: keyword sidecar loaded to [] (%s); refusing" % _SHA5801_PATH)
    _sha5801_keywords_cache = loaded
    return loaded


def _sha5801_live(text):
    """The live gate's own verdict: SHA-5790's refined result over the original predicate."""
    return _sha5790_refine(text, _human_hit_pre_sha5790, _sha5801_keywords())


def _human_hit(text):
    """SHA-5801: the live chain plus the discussion-is-not-instruction relaxations."""
    if _sha5801_refine is None:
        raise RuntimeError(
            "SHA-5801 relaxation layer is not loadable (%r from %s); refusing to "
            "answer with the unfixed chain" % (_sha5801_import_error, _SHA5801_PATH)
        )
    try:
        return _sha5801_refine(text, _sha5801_live, _sha5801_keywords())
    except Exception as _exc:  # noqa: BLE001
        _sha5801_sys.stderr.write(
            "SHA-5801: relaxation failed (%r); using the live verdict\\n" % (_exc,)
        )
        return _sha5801_live(text)
'''


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def find_function(text: str) -> tuple[int, int]:
    """``(start_line_index, end_line_index)`` of the module-level target function."""
    lines = text.splitlines(keepends=True)
    starts = [
        i
        for i, line in enumerate(lines)
        if re.match(rf"def\s+{re.escape(TARGET_FUNC)}\s*\(", line)
    ]
    if len(starts) != 1:
        raise SystemExit(
            f"refusing: expected exactly one module-level 'def {TARGET_FUNC}(' line, found {len(starts)}"
        )
    start = starts[0]
    end = start + 1
    while end < len(lines) and (lines[end].strip() == "" or lines[end][0] in " \t"):
        end += 1
    while end > start + 1 and lines[end - 1].strip() == "":
        end -= 1
    if end <= start + 1:
        raise SystemExit(f"refusing: 'def {TARGET_FUNC}(' has no body")
    return start, end


def plan(text: str) -> dict:
    """Compute the spliced file, refusing any layout the service cannot reach."""
    if RENAMED_FUNC in text:
        raise SystemExit(f"refusing: {RENAMED_FUNC} already present (already spliced)")
    missing = [s for s in REQUIRED_SHA5790_SYMBOLS if s not in text]
    if missing:
        raise SystemExit(
            "refusing: the target does not carry the SHA-5790 chain "
            f"(missing {', '.join(missing)}); SHA-5801 wraps that chain, it does not replace it"
        )
    start, end = find_function(text)
    lines = text.splitlines(keepends=True)
    guards = [i for i, line in enumerate(lines) if MAIN_GUARD.match(line)]
    if guards and guards[0] < end:
        raise SystemExit(
            f"refusing: the '__main__' guard is at line {guards[0] + 1}, before the end of "
            f"'def {TARGET_FUNC}(' (line {end}); a wrapper below the entry point is never reached"
        )
    renamed = list(lines)
    renamed[start] = re.sub(
        rf"^def\s+{re.escape(TARGET_FUNC)}\s*\(", f"def {RENAMED_FUNC}(", renamed[start]
    )
    wrapper = WRAPPER.format(relax=os.path.splitext(RELAX_INSTALLED)[0], orig=RENAMED_FUNC)
    head = "".join(renamed[:end])
    if not head.endswith("\n"):
        head += "\n"
    new_text = head + wrapper + "".join(renamed[end:])

    new_lines = new_text.splitlines(keepends=True)
    def_lines = [
        i
        for i, line in enumerate(new_lines)
        if re.match(rf"def\s+{re.escape(TARGET_FUNC)}\s*\(", line)
    ]
    if len(def_lines) != 1:
        raise SystemExit(f"refusing: spliced text has {len(def_lines)} '{TARGET_FUNC}' defs")
    new_guards = [i for i, line in enumerate(new_lines) if MAIN_GUARD.match(line)]
    if new_guards and def_lines[0] > new_guards[0]:
        raise SystemExit(
            "refusing: the spliced wrapper would sit after the '__main__' guard "
            f"(def line {def_lines[0] + 1}, guard line {new_guards[0] + 1})"
        )
    return {
        "start_line": start + 1,
        "end_line": end,
        "wrapper_line": def_lines[0] + 1,
        "new_text": new_text,
    }


def _copy_gate_dir(target: str, extra_helpers: bool = True) -> tuple[str, str]:
    """Copy the gate directory to a temp dir and return ``(workdir, copied_target)``."""
    workdir = tempfile.mkdtemp(prefix="sha5801-stage-")
    source_dir = os.path.dirname(target) or "."
    dest = os.path.join(workdir, os.path.basename(os.path.abspath(source_dir)) or "gate")
    shutil.copytree(
        source_dir, dest, ignore=shutil.ignore_patterns("__pycache__", "*.bak-*", "*.sha5801.tmp")
    )
    if extra_helpers:
        _install_helpers(dest, sidecar_only=True)
    return workdir, os.path.join(dest, os.path.basename(target))


def _install_helpers(gate_dir: str, sidecar_only: bool = False) -> None:
    """Install the SHA-5801 relax module (and/or the sidecar) beside the gate copy."""
    if not sidecar_only:
        shutil.copy2(RELAX_SOURCE, os.path.join(gate_dir, RELAX_INSTALLED))
    if not os.path.isfile(os.path.join(gate_dir, KEYWORDS_INSTALLED)):
        shutil.copy2(KEYWORDS_SOURCE, os.path.join(gate_dir, KEYWORDS_INSTALLED))


def _probe(module_dir: str, module_name: str, rows) -> list[dict]:
    cmd = [
        sys.executable,
        os.path.abspath(__file__),
        "--probe",
        module_dir,
        module_name,
        json.dumps(rows),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, cwd=module_dir)
    except subprocess.TimeoutExpired:
        raise SystemExit(f"refusing: probing {module_name} timed out (does importing start the service?)")
    if proc.returncode != 0:
        raise SystemExit(
            "refusing: the target module could not be exercised as a predicate:\n"
            f"{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
        )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _probe_main(module_dir: str, module_name: str, rows_json: str) -> int:
    sys.path.insert(0, module_dir)
    rows = json.loads(rows_json)
    try:
        module = __import__(module_name)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps([{"text": "", "error": f"import failed: {type(exc).__name__}: {exc}"}]))
        return 2
    fn = getattr(module, TARGET_FUNC, None)
    classify = getattr(module, "_classify", None)
    if not callable(fn):
        print(json.dumps([{"text": "", "error": f"{module_name} has no callable {TARGET_FUNC}"}]))
        return 2
    out = []
    only_cls = os.environ.get("SHA5801_CLASS_ONLY", "")
    for text in rows:
        try:
            if only_cls and classify is not None:
                verdict = classify({"text": text, "title": "", "focus_ok": True})
                result = None if verdict.get("decision") == "ALLOW" else (verdict.get("match") or "DENY")
            else:
                result = fn(text)
        except Exception as exc:  # noqa: BLE001
            out.append({"text": text, "error": f"{type(exc).__name__}: {exc}"})
            continue
        out.append({"text": text, "hit": bool(result), "match": str(result or "")})
    print(json.dumps(out))
    return 0


def _first_request(gate_path: str, rows) -> list[dict]:
    cmd = [sys.executable, FIRST_REQUEST, gate_path, json.dumps(rows)]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180, cwd=os.path.dirname(gate_path))
    except subprocess.TimeoutExpired:
        raise SystemExit("refusing: the spliced gate did not reach a request path in 180s as __main__")
    tail = (proc.stdout or "").strip().splitlines()
    if proc.returncode != 0 or not tail:
        raise SystemExit(
            "refusing: the spliced gate could not answer a FIRST request as __main__ "
            f"(rc={proc.returncode}):\n{(proc.stdout or '')[-2000:]}\n{(proc.stderr or '')[-2000:]}"
        )
    payload = json.loads(tail[-1])
    if payload.get("error"):
        raise SystemExit(f"refusing: first-request test failed: {payload['error']}")
    return payload.get("rows") or []


def _compare(got, expected) -> list[str]:
    bad = []
    for (text, expect_hit), row in zip(expected, got):
        if row.get("error"):
            bad.append(f"{text!r}: {row['error']}")
        elif bool(row.get("hit")) is not expect_hit:
            bad.append(f"{text!r}: expected hit={expect_hit} got hit={row.get('hit')}")
    return bad


def acceptance_rows():
    """(text, must_hit) rows: the fingerprint plus every fixture, single-sourced."""
    rows = list(FINGERPRINT)
    path = os.path.join(PATCH_DIR, "fixtures.py")
    if os.path.isfile(path):
        import importlib.util as util

        spec = util.spec_from_file_location("_sha5801_fixtures", path)
        mod = util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for f in mod.DESCRIPTIVE:
            rows.append((f["text"], f["expect"] == "DENY"))
        # O19 is ALLOW on the live gate already (measured); it is a known SHA-5790 gap,
        # documented on the row, and out of this card's scope.
        live_gaps = {"O19-caps-anywhere"}
        for name, text, _token in mod.ORDERS:
            if name in live_gaps:
                continue  # measured ALLOW on the live gate already; not this card's scope
            rows.append((text, True))
        # LIMITS carry their EXPECTED DECISION, which may be ALLOW for a deliberate
        # relaxation (a third-person report). They are graded like any other row.
        for _name, text, expect in mod.LIMITS:
            rows.append((text, expect == "DENY"))
        # The SHA-5802/RC1 repro strings are part of the install gate too: a helper that
        # regresses F1 (whole-text suppression) or F2 (comma split) must refuse to
        # install, not just fail a unit test. ``None`` means "must be ALLOWed".
        for _name, text, expect_token in mod.REWORK:
            rows.append((text, expect_token is not None))
        # r4: the two CONFIRMED findings are installer acceptance rows too. A helper that
        # lets a documentation mention silence a same-line order (F1) or that loses the
        # comma-imperative split (F2) must refuse to install, not merely fail pytest.
        for group in ("R4_F1", "R4_F2", "R5_RC3", "R5_TIGHTENED", "R5_IDENTS", "R6_SPANS"):
            for _name, text, expect_token in getattr(mod, group):
                rows.append((text, expect_token is not None))
        # r6 (AR r5 finding 1): a one-token span that only PUNCTUATES the verb is the verb,
        # so a helper that blanks it must refuse to install.
        for _name, text, expect_token, _note in getattr(mod, "R6_CODE_REFS"):
            rows.append((text, expect_token is not None))
    return rows


def fingerprint_rows():
    return list(FINGERPRINT)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--file",
        default=os.path.expanduser("~/HermesWorkspace/jev-gate/jev_gate.py"),
        help="path to the live jev_gate.py (default: %(default)s)",
    )
    ap.add_argument("--apply", action="store_true", help="write the splice (default: dry run)")
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="explicit dry run: verify the pre-image sha and plan the splice, write nothing (rc=0)",
    )
    ap.add_argument("--backup-dir", default="", help="where to put the .bak file")
    ap.add_argument("--skip-fingerprint", action="store_true", help="not recommended")
    ap.add_argument("--probe", nargs=3, metavar=("DIR", "MODULE", "ROWS_JSON"), help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.probe:
        return _probe_main(*args.probe)
    if not args.file:
        ap.error("--file is required")

    target = os.path.abspath(os.path.expanduser(args.file))
    if not os.path.isfile(target):
        raise SystemExit(f"refusing: {target} is not a file")
    before = sha256(target)
    with open(target) as fh:
        text = fh.read()

    print(f"target      : {target}")
    print(f"sha256      : {before}")
    print(f"pre-image   : {PREIMAGE_SHA}  {'MATCH' if before == PREIMAGE_SHA else 'MISMATCH'}")
    if args.dry_run:
        args.apply = False
    if args.apply and before != PREIMAGE_SHA:
        raise SystemExit("refusing: --apply requires the measured pre-image; nothing written")

    change = plan(text)
    print(
        f"function    : {TARGET_FUNC} at lines {change['start_line']}-{change['end_line']} "
        f"(renamed to {RENAMED_FUNC}, body untouched)"
    )
    print(f"wrapper     : def {TARGET_FUNC} at line {change['wrapper_line']} of the spliced file")
    print(f"installs    : {RELAX_INSTALLED}, {KEYWORDS_INSTALLED} (next to the module)")

    if not args.skip_fingerprint:
        workdir, copied = _copy_gate_dir(target, extra_helpers=False)
        try:
            rows = fingerprint_rows()
            got = _probe(os.path.dirname(copied), os.path.splitext(os.path.basename(copied))[0],
                         [t for t, _ in rows])
            bad = _compare(got, rows)
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        if bad:
            print("\nFINGERPRINT MISMATCH — the target is not the measured live chain:")
            for row in bad:
                print(f"  {row}")
            raise SystemExit("refusing to splice")
        print(f"fingerprint : {len(rows)}/{len(rows)} controls match the measured live chain")

    rows = acceptance_rows()
    workdir, copied = _copy_gate_dir(target)
    try:
        with open(copied, "w") as fh:
            fh.write(change["new_text"])
        gate_dir = os.path.dirname(copied)
        _install_helpers(gate_dir, sidecar_only=False)
        module_name = os.path.splitext(os.path.basename(copied))[0]
        texts = [t for t, _ in rows]
        bad = _compare(_probe(gate_dir, module_name, texts), rows)
        if bad:
            raise SystemExit(
                "refusing: the spliced copy fails its acceptance rows when imported:\n  " + "\n  ".join(bad)
            )
        bad = _compare(_first_request(copied, texts), rows)
        if bad:
            raise SystemExit(
                "refusing: the spliced copy fails its FIRST-REQUEST rows as __main__:\n  " + "\n  ".join(bad)
            )
        print(f"copy probes : {len(rows)}/{len(rows)} rows (import probe AND __main__ first request)")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    if not args.apply:
        print("\nDRY RUN: nothing written.")
        print(f"dry-run left the live file untouched: {sha256(target) == before}")
        return 0

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup_dir = os.path.expanduser(args.backup_dir) if args.backup_dir else os.path.dirname(target)
    os.makedirs(backup_dir, exist_ok=True)
    backup = os.path.join(backup_dir, f"{os.path.basename(target)}.bak-{stamp}")
    shutil.copy2(target, backup)
    _install_helpers(os.path.dirname(target), sidecar_only=False)
    tmp = target + ".sha5801.tmp"
    with open(tmp, "w") as fh:
        fh.write(change["new_text"])
    os.replace(tmp, target)
    after = sha256(target)
    print(f"backup      : {backup}")
    print(f"new sha256  : {after}")

    texts = [t for t, _ in rows]
    bad = _compare(_probe(os.path.dirname(target), os.path.splitext(os.path.basename(target))[0], texts), rows)
    if bad:
        shutil.copy2(backup, target)
        print("\nPOST-SPLICE FAILED — backup restored, hash back to", sha256(target))
        for row in bad:
            print(f"  {row}")
        return 1
    bad = _compare(_first_request(target, texts), rows)
    if bad:
        shutil.copy2(backup, target)
        print("\nPOST-SPLICE FIRST REQUEST FAILED — backup restored, hash", sha256(target))
        for row in bad:
            print(f"  {row}")
        return 1
    print(f"post-splice : {len(rows)}/{len(rows)} rows on the installed file")
    print("done. The :8755 service was NOT restarted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
