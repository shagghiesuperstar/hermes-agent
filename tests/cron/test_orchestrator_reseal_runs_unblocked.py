"""One card-backed reseal runs through the sanctioned wrapper shape, unblocked (#SHA-5770).

The real ``orchestrator-reseal.sh`` is not in this repository (it is a sealed fleet script on the
orchestrator host; see the PR body). This test ships the fixture harness that models the shape the
issue measured, so DONE-MEANS can be re-run by a reviewer:

* the guard entry point must ALLOW the wrapper and must not spawn a backend read for it;
* the wrapper then runs for real, and its own output carries the five seal facts per sealed file
  (live sha, immutable flag, sealed copy, manifest row, ledger row);
* that run advances the drift baseline.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from tests.cron.reseal_fixture import harness


@pytest.fixture()
def supervised(monkeypatch):
    import gateway.systemd_scope as scope

    monkeypatch.setattr(scope, "_is_supervised_gateway_process", lambda: True)


class _RecordingEnv:
    def __init__(self, cwd: str) -> None:
        self.cwd = cwd
        self.host_cwd = cwd
        self.commands: list[str] = []

    def execute(self, command: str, *_args, **_kwargs):
        self.commands.append(command)
        return {"returncode": 1, "output": ""}


def test_reseal_wrapper_is_allowed_and_prints_the_five_seal_facts(supervised, tmp_path):
    from tools.terminal_tool_guards import gateway_lifecycle_block

    wrapper = harness.build(tmp_path)
    env = _RecordingEnv(str(tmp_path))

    blocked = gateway_lifecycle_block(
        command=f"RESEAL_CARD=card-5770-demo bash {wrapper} review-pin-guard.py",
        env=env, env_type="local", cwd=str(tmp_path), workdir=None, session_key="sha-5770-reseal",
    )
    assert blocked is None
    assert env.commands == []

    baseline_path = tmp_path / "state" / "drift-baseline.json"
    baseline_before = json.loads(baseline_path.read_text(encoding="utf-8"))
    assert {row["live_sha256"] for row in baseline_before.values()} == {"<unsealed>"}

    result = harness.run(tmp_path, card="card-5770-demo")
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""

    facts = harness.seal_facts(result.stdout)
    for name in harness.SEAL_TARGETS:
        rel = f"targets/{name}"
        assert rel in facts, f"no seal facts for {rel}: {result.stdout}"
        rows = facts[rel]
        assert set(rows) >= {"1", "2", "3", "4", "5", "DRIFT"}, rows
        live_sha = hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
        assert f"live_sha256={live_sha}" in rows["1"]
        assert "immutable=uchg" in rows["2"] or "immutable=unsupported" in rows["2"]
        assert "matches_live=yes" in rows["3"]
        assert f"sha256={live_sha}" in rows["4"]
        assert f"sha256={live_sha}" in rows["5"]
        assert "advanced=yes" in rows["DRIFT"]

    baseline_after = json.loads(baseline_path.read_text(encoding="utf-8"))
    for name in harness.SEAL_TARGETS:
        rel = f"targets/{name}"
        live_sha = hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
        assert baseline_before[rel]["live_sha256"] != baseline_after[rel]["live_sha256"]
        assert baseline_after[rel] == {"live_sha256": live_sha, "card": "card-5770-demo"}
    assert len((tmp_path / "state" / "manifest.jsonl").read_text(encoding="utf-8").splitlines()) == len(
        harness.SEAL_TARGETS
    )
    assert len((tmp_path / "state" / "ledger.jsonl").read_text(encoding="utf-8").splitlines()) == len(
        harness.SEAL_TARGETS
    )


def test_the_same_wrapper_is_still_blocked_when_a_seal_step_carries_a_lifecycle_command(
    supervised, tmp_path
):
    """Allowing the reseal shape must not allow a reseal that restarts the gateway.

    The reference is a literal path so the walk can actually open the step. A step named through
    an unexpanded `${VAR}` was never readable by the old reader either — it quoted the path, so
    `${CHECKS}` never expanded and the read always missed; the only thing the old code did with
    those candidates was spend budget and refuse the whole wrapper (the defect this PR fixes).
    """
    from tools.terminal_tool_guards import gateway_lifecycle_block

    harness.build(tmp_path)
    evil_step = tmp_path / "checks" / "guard_00.sh"
    evil_step.write_text(
        "#!/bin/bash\nset -euo pipefail\nhermes gateway restart\n", encoding="utf-8"
    )
    (tmp_path / "literal-wrapper.sh").write_text(
        f"#!/bin/bash\nset -euo pipefail\nbash {evil_step}\n", encoding="utf-8"
    )

    blocked = gateway_lifecycle_block(
        command=f"RESEAL_CARD=card-5770-demo bash {tmp_path / 'literal-wrapper.sh'}",
        env=_RecordingEnv(str(tmp_path)), env_type="local", cwd=str(tmp_path), workdir=None,
        session_key="sha-5770-reseal-evil",
    )
    assert blocked is not None
    assert json.loads(blocked)["exit_code"] == 1
