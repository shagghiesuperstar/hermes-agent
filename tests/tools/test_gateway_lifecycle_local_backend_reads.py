"""The lifecycle guard must not re-ask a local backend about paths it already read (#SHA-5770).

`gateway_lifecycle_block` used to pass a backend reader on EVERY backend, including ``local``,
where the host read inside ``_read_script_for_guard`` has already covered the same filesystem.
Each unresolvable candidate token then cost one ``env.execute("head -c …")`` subprocess and one
"remote read" charge, so a reseal wrapper whose references are all ``"${CHECKS}/x.sh"`` exhausted
the 64-read cap and was refused — the sanctioned reseal path could not run from a Hermes session.
"""

from __future__ import annotations

import json

import pytest

from tools.terminal_tool_guards import gateway_lifecycle_block


class _RecordingEnv:
    """Local-backend stand-in that records every execute() the guard asks it to run."""

    def __init__(self, cwd: str) -> None:
        self.cwd = cwd
        self.host_cwd = cwd
        self.commands: list[str] = []

    def execute(self, command: str, *_args, **_kwargs):
        self.commands.append(command)
        return {"returncode": 1, "output": ""}


@pytest.fixture()
def supervised(monkeypatch):
    from tools import process_registry

    monkeypatch.setattr(process_registry, "_is_supervised_gateway_process", lambda: True)


def _wrapper(tmp_path, references: int = 70) -> str:
    script = tmp_path / "orchestrator-reseal.sh"
    lines = [
        f'bash "${{CHECKS}}/guard_{index:02d}.sh" --seal "$CHECK_TARGET"'
        for index in range(references)
    ]
    script.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(script)


def test_local_backend_is_never_asked_to_read_again(supervised, tmp_path):
    env = _RecordingEnv(str(tmp_path))
    blocked = gateway_lifecycle_block(
        command=f"RESEAL_CARD=card-1 bash {_wrapper(tmp_path)} review-pin-guard.py",
        env=env, env_type="local", cwd=str(tmp_path), workdir=None,
        session_key="sha-5770-local",
    )
    assert blocked is None
    assert env.commands == []


def test_remote_backend_still_reads_unresolved_paths(supervised, tmp_path):
    """A non-local backend keeps the reader: a literal path the host cannot see is still asked for."""
    env = _RecordingEnv(str(tmp_path))
    script = tmp_path / "wrapper.sh"
    script.write_text("bash /remote/only/there.sh\n", encoding="utf-8")

    blocked = gateway_lifecycle_block(
        command=f"bash {script}", env=env, env_type="ssh", cwd=str(tmp_path), workdir=None,
        session_key="sha-5770-remote",
    )
    assert blocked is None
    assert any("/remote/only/there.sh" in command for command in env.commands)


def test_local_backend_still_blocks_a_lifecycle_command_in_a_referenced_script(supervised, tmp_path):
    """Dropping the redundant reader must not weaken the verdict it exists to produce."""
    env = _RecordingEnv(str(tmp_path))
    script = tmp_path / "wrapper.sh"
    script.write_text('bash "$CHECK_HOME/evil.sh"\nhermes gateway restart\n', encoding="utf-8")

    blocked = gateway_lifecycle_block(
        command=f"bash {script}", env=env, env_type="local", cwd=str(tmp_path), workdir=None,
        session_key="sha-5770-local-verdict",
    )
    assert blocked is not None
    assert json.loads(blocked)["exit_code"] == 1
