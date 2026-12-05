"""The lifecycle guard must not re-ask a local backend about paths it already read (#SHA-5770).

`gateway_lifecycle_block` used to pass a backend reader on EVERY backend, including ``local``,
where the host read inside ``_read_script_for_guard`` has already covered the same filesystem.
Each unresolvable candidate token then cost one ``env.execute("head -c …")`` subprocess and one
"remote read" charge, so a reseal wrapper whose references are all ``"${CHECKS}/x.sh"`` — or that
simply names 70 steps that are not on disk — exhausted the 64-read cap and was refused. The
sanctioned reseal path could not run from a Hermes session.

The reader still exists for backends that are NOT this host, and dropping it on ``local`` must not
weaken the verdict: a lifecycle command inside a referenced script still blocks.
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
    import gateway.systemd_scope as scope

    monkeypatch.setattr(scope, "_is_supervised_gateway_process", lambda: True)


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


def test_local_backend_does_not_subprocess_paths_that_are_not_on_disk(supervised, tmp_path):
    """No metacharacters here: 70 plain relative references that do not exist.

    The host read is the whole answer on a local backend, so the walk must not spawn one
    ``head -c`` subprocess per missing path and spend the 64-read cap on them.
    """
    env = _RecordingEnv(str(tmp_path))
    script = tmp_path / "wrapper.sh"
    script.write_text(
        "".join(f"bash ./absent_step_{index:02d}.sh\n" for index in range(70)),
        encoding="utf-8",
    )

    blocked = gateway_lifecycle_block(
        command=f"bash {script}", env=env, env_type="local", cwd=str(tmp_path), workdir=None,
        session_key="sha-5770-local-absent",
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


def test_local_backend_blocks_a_real_file_whose_name_carries_shell_metacharacters(supervised, tmp_path):
    """`bash './weird$name.sh'` runs that literal file, so it is still a referenced script.

    Skipping every metacharacter-bearing candidate (an earlier shape of this fix) let a real file
    escape the scan; skipping only candidates whose literal path is missing does not.
    """
    for name in ("weird$name.sh", "weird?name.sh", "weird*name.sh"):
        (tmp_path / name).write_text("hermes gateway restart\n", encoding="utf-8")
        blocked = gateway_lifecycle_block(
            command=f"bash './{name}'", env=_RecordingEnv(str(tmp_path)), env_type="local",
            cwd=str(tmp_path), workdir=None, session_key=f"sha-5770-metachar-{name}",
        )
        assert blocked is not None, name
        assert json.loads(blocked)["exit_code"] == 1


class _RemoteEnv:
    """Non-local backend stand-in: ``execute()`` is a remote host that really has *files*."""

    def __init__(self, cwd: str, files: dict[str, str]) -> None:
        self.cwd = cwd
        self.host_cwd = cwd
        self.files = files
        self.commands: list[str] = []

    def execute(self, command: str, *_args, **_kwargs):
        self.commands.append(command)
        for path, body in self.files.items():
            if f"< '{path}'" in command or command.endswith(f"< {path}"):
                return {"returncode": 0, "output": body}
        return {"returncode": 1, "output": ""}


def test_remote_backend_reads_a_real_file_whose_name_carries_a_literal_metacharacter(supervised):
    """`bash /remote/weird$name.sh` names a real file ON THE BACKEND: only the backend can say so.

    The exists-aware skip is a LOCAL fact. A literal `$`/`?`/`*` in a filename cannot be resolved
    from this filesystem, so the candidate must still be handed to the reader — otherwise a remote
    script escapes the scan entirely (#SHA-5770).
    """
    env = _RemoteEnv("/remote", {"/remote/weird$name.sh": "hermes gateway restart\n"})
    blocked = gateway_lifecycle_block(
        command="bash /remote/weird$name.sh", env=env, env_type="ssh", cwd="/remote",
        workdir=None, session_key="sha-5770-remote-metachar",
    )
    assert blocked is not None
    assert json.loads(blocked)["exit_code"] == 1
    assert any("/remote/weird$name.sh" in command for command in env.commands)


def test_remote_backend_does_not_spend_reads_on_shell_substitution_candidates(supervised, tmp_path):
    """`"${CHECKS}/guard_NN.sh"` is substituted at run time, so no backend can open it.

    A wrapper of 70 such references must not cost 70 remote reads — that shape exhausted the 64-read
    cap and refused the sanctioned reseal. The fix removes the reader from the LOCAL backend and
    skips the substitution class everywhere; it does not drop the reader for anything a backend
    could actually hold.
    """
    env = _RemoteEnv("/remote", {})
    script = tmp_path / "reseal-wrapper.sh"
    script.write_text(
        "".join(f'bash "${{CHECKS}}/guard_{i:02d}.sh" --seal "$TARGET"\n' for i in range(70)),
        encoding="utf-8",
    )
    blocked = gateway_lifecycle_block(
        command=f"bash {script}", env=env, env_type="ssh", cwd=str(tmp_path), workdir=None,
        session_key="sha-5770-remote-substitution",
    )
    assert blocked is None
    assert env.commands == []
