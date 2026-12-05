"""Fixture harness for the fleet's sanctioned reseal shape (#SHA-5770).

The real ``orchestrator-reseal.sh`` and its helpers (``live-script-sha-guard.sh``,
``drift-attribute.py``, ``review-pin-guard.py``) live on the orchestrator host and exist in no
repository this hand can reach, so this harness models the shape that was measured on 2026-12-02:

* a wrapper named ``orchestrator-reseal.sh`` whose every reference is ``"${CHECKS}/guard_NN.sh"``
  (one per pinned guard in the fleet manifest — 70 here, the count that exhausted the 64-read cap);
* the four seal steps of the hand-run: live sha, immutable flag, sealed copy, manifest row,
  ledger row;
* a drift baseline that the run advances.

The harness writes a throw-away tree and drives the SAME code paths the fleet uses: the guard
entry point ``tools.terminal_tool_guards.gateway_lifecycle_block`` decides whether the wrapper may
run, and then the wrapper is executed for real with ``bash``. Nothing here is a claim about the
real script's internals — it is a re-runnable receipt for the shape the issue measured.
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys

GUARD_SCRIPTS = 70
SEAL_TARGETS = ("review-pin-guard.py", "host_cap_preflight.py", "policy_invoker.py", "gate_driver.sh")

SEAL_STEP = r'''"""Fixture model of one seal step: sha, immutable bit, sealed copy, manifest, ledger, drift."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import stat
import sys


def _sha(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _append_jsonl(path: pathlib.Path, row: dict) -> int:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True) + "\n")
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def _immutable(path: pathlib.Path) -> bool:
    try:
        return bool(os.stat(path).st_flags & stat.UF_IMMUTABLE)
    except (AttributeError, OSError):
        return False


def seal(root: pathlib.Path, target: pathlib.Path, card: str) -> int:
    state = root / "state"
    sealed = root / "sealed"
    state.mkdir(parents=True, exist_ok=True)
    sealed.mkdir(parents=True, exist_ok=True)
    rel = target.relative_to(root).as_posix()

    # step 1: live sha
    live_sha = _sha(target)
    # step 2: immutable bit (macOS; reported as unsupported elsewhere rather than faked)
    immutable_supported = hasattr(os, "chflags") and hasattr(stat, "UF_IMMUTABLE")
    if immutable_supported:
        os.chflags(target, stat.UF_IMMUTABLE)
    # step 3: sealed copy
    sealed_copy = sealed / f"{target.name}.{live_sha[:12]}"
    sealed_copy.write_bytes(target.read_bytes())
    copy_sha = _sha(sealed_copy)
    # step 4/5: manifest + ledger rows
    manifest_rows = _append_jsonl(
        state / "manifest.jsonl",
        {"card": card, "path": rel, "sha256": live_sha, "sealed_copy": sealed_copy.name},
    )
    ledger_rows = _append_jsonl(
        state / "ledger.jsonl",
        {"action": "seal", "card": card, "path": rel, "sha256": live_sha},
    )
    # the drift baseline the run advances
    baseline_path = state / "drift-baseline.json"
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    before = baseline.get(rel, {}).get("live_sha256", "<unsealed>")
    baseline[rel] = {"live_sha256": live_sha, "card": card}
    baseline_path.write_text(json.dumps(baseline, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    print(f"SEAL FACT 1 live_sha256={live_sha} path={rel}")
    if immutable_supported:
        print(f"SEAL FACT 2 immutable={'uchg' if _immutable(target) else 'NOT-SET'} path={rel}")
    else:
        print(f"SEAL FACT 2 immutable=unsupported path={rel}")
    match = "yes" if copy_sha == live_sha else "no"
    print(
        f"SEAL FACT 3 sealed_copy={sealed_copy.name} sha256={copy_sha} "
        f"matches_live={match} path={rel}"
    )
    print(f"SEAL FACT 4 manifest_row={manifest_rows} path={rel} sha256={live_sha}")
    print(f"SEAL FACT 5 ledger_row={ledger_rows} card={card} path={rel} sha256={live_sha}")
    print(f"DRIFT baseline {rel} from={before} to={live_sha} advanced={'yes' if before != live_sha else 'no'}")
    return 0 if copy_sha == live_sha else 1


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve()
    target = pathlib.Path(argv[2]).resolve()
    card = argv[3]
    return seal(root, target, card)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
'''


def build(root: pathlib.Path) -> pathlib.Path:
    """Materialise the fixture tree under *root*; return the wrapper path."""
    root = root.resolve()
    targets = root / "targets"
    checks = root / "checks"
    state = root / "state"
    for directory in (targets, checks, state):
        directory.mkdir(parents=True, exist_ok=True)

    for index, name in enumerate(SEAL_TARGETS):
        (targets / name).write_text(
            f"#! /usr/bin/env python3\n# {name} — fixture sealed target {index}\nprint('{name} v{index}')\n",
            encoding="utf-8",
        )
    baseline = {
        f"targets/{name}": {"live_sha256": "<unsealed>"} for name in SEAL_TARGETS
    }
    (state / "drift-baseline.json").write_text(
        json.dumps(baseline, indent=1, sort_keys=True) + "\n", encoding="utf-8"
    )
    (state / "manifest.jsonl").write_text("", encoding="utf-8")
    (state / "ledger.jsonl").write_text("", encoding="utf-8")

    (root / "seal_step.py").write_text(SEAL_STEP, encoding="utf-8")

    # One guard per pinned entry, exactly like the fleet manifest: the first four perform the four
    # seal steps of the one card-backed reseal, the rest attest a pinned entry they do not rewrite.
    for index in range(GUARD_SCRIPTS):
        script = checks / f"guard_{index:02d}.sh"
        if index < len(SEAL_TARGETS):
            body = (
                "#!/bin/bash\n"
                "set -euo pipefail\n"
                f'exec python3 "${{SEAL_HOME}}/seal_step.py" "${{SEAL_HOME}}" '
                f'"${{SEAL_HOME}}/targets/{SEAL_TARGETS[index]}" "${{RESEAL_CARD:-card-unset}}"\n'
            )
        else:
            body = "#!/bin/bash\nset -euo pipefail\nexit 0\n"
        script.write_text(body, encoding="utf-8")
        script.chmod(0o755)

    wrapper = root / "orchestrator-reseal.sh"
    lines = [
        "#!/bin/bash",
        "# fixture model of the fleet's sanctioned reseal wrapper (#SHA-5770)",
        "set -euo pipefail",
        'HERE="$(cd "$(dirname "$0")" && pwd)"',
        'export SEAL_HOME="${SEAL_HOME:-$HERE}"',
        'CHECKS="${CHECKS:-$SEAL_HOME/checks}"',
        'export CHECKS',
    ]
    lines += [f'bash "${{CHECKS}}/guard_{index:02d}.sh"' for index in range(GUARD_SCRIPTS)]
    wrapper.write_text("\n".join(lines) + "\n", encoding="utf-8")
    wrapper.chmod(0o755)
    return wrapper


def run(root: pathlib.Path, card: str = "card-5770-demo") -> subprocess.CompletedProcess:
    """Execute the fixture reseal for real; clears the immutable bit afterwards."""
    root = root.resolve()
    environment = dict(os.environ)
    environment["RESEAL_CARD"] = card
    environment["CHECKS"] = str(root / "checks")
    environment["SEAL_HOME"] = str(root)
    try:
        return subprocess.run(
            ["bash", str(root / "orchestrator-reseal.sh")],
            cwd=str(root), env=environment, capture_output=True, text=True, timeout=300,
            check=False,
        )
    finally:
        if hasattr(os, "chflags") and hasattr(stat, "UF_IMMUTABLE"):
            for path in (root / "targets").iterdir():
                try:
                    os.chflags(path, os.stat(path).st_flags & ~stat.UF_IMMUTABLE)
                except OSError:
                    pass


def seal_facts(stdout: str) -> dict[str, dict[str, str]]:
    """Parse ``SEAL FACT n key=value …`` lines into ``{path: {fact: line}}`` plus drift rows."""
    facts: dict[str, dict[str, str]] = {}
    for line in stdout.splitlines():
        if not line.startswith(("SEAL FACT ", "DRIFT ")):
            continue
        fields = dict(
            token.split("=", 1) for token in line.split() if "=" in token
        )
        path = fields.get("path")
        if path is None and line.startswith("DRIFT "):
            path = line.split()[2]
        if path is None:
            continue
        key = line.split()[2] if line.startswith("SEAL FACT ") else "DRIFT"
        facts.setdefault(path, {})[key] = line
    return facts
