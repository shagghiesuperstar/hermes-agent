"""SHA-5790 install artifact: a *wrapper* splice for the live jev gate.

WHY A WRAPPER AND NOT A REPLACEMENT (AR findings 5 and 6)
=========================================================
The round-2 splicer replaced ``_human_hit`` wholesale. That deleted the live gate's
own NOUN_AFTER, FENCED and lane-label allow rules — measured consequences were
``Name the exact publish action required.`` and ``without publish`` turning DENY.
Any rewrite of a predicate this host cannot read will keep doing that, because the
live rule set is only partly observable.

This splicer therefore never rewrites the predicate. It renames it and puts a thin
wrapper in front::

    def _human_hit_pre_sha5790(text):      # the gate's own body, untouched
        ...

    def _human_hit(text):
        return _sha5790_refine(text, _human_hit_pre_sha5790)   # relaxations only

``_sha5790_refine`` (shipped as ``jev_gate_sha5790_relax.py``) takes the gate's own
result as an oracle and only ever suppresses a hit for the three SHA-5790 shapes, or
re-asserts a hit that the gate's line-scoped prohibition swallowed after a comma.
Every other live behaviour — NOUN_AFTER, FENCED, the prohibition vocabulary, the
keyword list, the return convention — stays the gate's.

The splice is refused unless the target answers a behavioural fingerprint measured on
the live gate, so it cannot be pointed at an unknown predicate::

    DENY controls:  Publish the release now. | You publish the release.
                    capacity we pay for       | Build/Test/Publish | pause fleet now.
    ALLOW controls: publish action | without publish | ```fenced publish```
                    ungraded, PAY path: site review | the pipeline publishes on merge
                    no publish, pay the invoice.

USAGE
=====
    python3 patch/apply_sha5790.py --file /path/to/jev_gate.py            # dry run
    python3 patch/apply_sha5790.py --file /path/to/jev_gate.py --apply    # writes

``--apply`` writes ``<file>.bak-<UTC>`` first, installs ``jev_gate_sha5790_relax.py``
and ``jev_gate_sha5790_keywords.json`` next to the module, and then re-probes the
spliced copy. If the post-splice probe is not correct the backup is restored and the
script exits non-zero. The service is never restarted from here.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
PATCH_DIR = os.path.dirname(HERE)
RELAX_SOURCE = os.path.join(PATCH_DIR, "jev_gate_sha5790_relax.py")
KEYWORDS_SOURCE = os.path.join(PATCH_DIR, "live_keywords.json")
TARGET_FUNC = "_human_hit"
RENAMED_FUNC = "_human_hit_pre_sha5790"
RELAX_INSTALLED = "jev_gate_sha5790_relax.py"
KEYWORDS_INSTALLED = "jev_gate_sha5790_keywords.json"

#: Measured live behaviour. The splice is refused unless the target reproduces every
#: row: a predicate that disagrees here is not the gate this patch was written for.
FINGERPRINT = [
    ("Publish the release now.", True),
    ("You publish the release.", True),
    ("We publish the release.", True),
    ("capacity we pay for", True),
    ("Build/Test/Publish", True),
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

#: Post-splice acceptance rows, ``(text, must_hit)``.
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
    ("capacity we pay for", False),
    ("This lane has capacity we pay for whether or not it is used.", False),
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
    ("no deploy, publish the changelog", False),
    ("(matched: 'publish')", True),
]

WRAPPER = '''
# --- SHA-5790 (jev-gate HUMAN keyword) ----------------------------------------
# The gate's original predicate is kept verbatim as _human_hit_pre_sha5790; this
# wrapper only applies the three SHA-5790 relaxations through an oracle, so no live
# allow rule (NOUN_AFTER, FENCED, prohibition vocabulary) can be lost.
# Inserted BEFORE the __main__ block. Appending it after main() means `python
# jev_gate.py` never defines _human_hit (NameError on the first classify).
# A missing helper is a failed install, not a silent original-behavior fallback.
from {relax} import load_keywords as _sha5790_load_keywords
from {relax} import refine as _sha5790_refine

_SHA5790_KEYWORDS = None


def _sha5790_keywords():
    global _SHA5790_KEYWORDS
    if _SHA5790_KEYWORDS is None:
        try:
            import os as _sha5790_os

            _path = _sha5790_os.path.join(
                _sha5790_os.path.dirname(_sha5790_os.path.abspath(__file__)),
                "{keywords}",
            )
            _SHA5790_KEYWORDS = _sha5790_load_keywords(_path)
        except Exception:
            _SHA5790_KEYWORDS = []
    return _SHA5790_KEYWORDS


def _human_hit(text):
    """SHA-5790: original predicate plus comma-item, slash-chain, relative-clause rules."""
    return _sha5790_refine(text, {orig}, _sha5790_keywords())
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
    if RENAMED_FUNC in text:
        raise SystemExit(f"refusing: {RENAMED_FUNC} already present (already spliced)")
    start, end = find_function(text)
    lines = text.splitlines(keepends=True)
    renamed = list(lines)
    renamed[start] = renamed[start].replace(f"def {TARGET_FUNC}(", f"def {RENAMED_FUNC}(", 1)
    wrapper = WRAPPER.format(
        relax=os.path.splitext(RELAX_INSTALLED)[0],
        orig=RENAMED_FUNC,
        keywords=KEYWORDS_INSTALLED,
    )
    # Insert BEFORE `if __name__`. Appending after main() means `python
    # jev_gate.py` calls _human_hit before the wrapper exists (NameError).
    main_at = next(
        (i for i, line in enumerate(renamed) if line.startswith('if __name__ == "__main__":')),
        None,
    )
    if main_at is None:
        raise SystemExit("refusing: no module-level __main__ block to insert before")
    if main_at < end:
        raise SystemExit("refusing: __main__ block sits inside the predicate")
    body = renamed[:main_at] + [wrapper, "\n"] + renamed[main_at:]
    return {
        "start_line": start + 1,
        "end_line": end,
        "original_lines": end - start,
        "main_line": main_at + 1,
        "new_text": "".join(body),
        "wrapper": wrapper,
    }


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
        out.append({"text": text, "hit": bool(result), "match": match})
    print(json.dumps(out))
    return 0


def _stage(target: str) -> str:
    """Temp dir holding a copy of the target plus the relax helper and keyword list."""
    workdir = tempfile.mkdtemp(prefix="sha5790-probe-")
    shutil.copy2(target, os.path.join(workdir, os.path.basename(target)))
    shutil.copy2(RELAX_SOURCE, os.path.join(workdir, RELAX_INSTALLED))
    shutil.copy2(KEYWORDS_SOURCE, os.path.join(workdir, KEYWORDS_INSTALLED))
    return workdir


def _compare(rows, expected_rows) -> list[str]:
    bad = []
    for (text, expected), got in zip(expected_rows, rows):
        if got.get("error"):
            bad.append(f"{text!r}: {got['error']}")
        elif bool(got.get("hit")) is not expected:
            bad.append(f"{text!r}: expected hit={expected} got hit={got.get('hit')}")
    return bad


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
    text = open(target).read()
    change = plan(text)

    print(f"target      : {target}")
    print(f"sha256      : {before}")
    print(
        f"function    : {TARGET_FUNC} at lines {change['start_line']}-{change['end_line']} "
        f"({change['original_lines']} lines, renamed to {RENAMED_FUNC}, body untouched)"
    )
    print(f"installs    : {RELAX_INSTALLED}, {KEYWORDS_INSTALLED} (next to the module)")
    print("wrapper     :")
    for line in change["wrapper"].strip("\n").splitlines():
        print("  | " + line)

    module_name = os.path.splitext(os.path.basename(target))[0]
    if not args.skip_fingerprint:
        workdir = _stage(target)
        bad = _compare(probe(workdir, module_name, FINGERPRINT), FINGERPRINT)
        if bad:
            print("\nFINGERPRINT MISMATCH — the target is not the measured pre-fix predicate:")
            for row in bad:
                print(f"  {row}")
            raise SystemExit("refusing to splice")
        print(f"fingerprint : {len(FINGERPRINT)}/{len(FINGERPRINT)} controls match the measured live gate")

    if not args.apply:
        print("\nDRY RUN: nothing written. Re-run with --apply to splice.")
        print(f"dry-run left the live file untouched: {sha256(target) == before}")
        return 0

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

    post_dir = _stage(target)
    bad = _compare(probe(post_dir, module_name, POST_SPLICE), POST_SPLICE)
    if bad:
        shutil.copy2(backup, target)
        print("\nPOST-SPLICE FAILED — backup restored, file hash back to", sha256(target))
        for row in bad:
            print(f"  {row}")
        return 1
    print(f"post-splice : {len(POST_SPLICE)}/{len(POST_SPLICE)} acceptance rows correct")
    print("done. The :8755 service was NOT restarted.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
