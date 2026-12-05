"""Print the fixture reseal receipt: guard verdict, backend reads, five seal facts, drift advance.

Run from the repository root: ``python3 -m tests.cron.reseal_fixture.receipt``
"""
from __future__ import annotations

import pathlib
import sys
import tempfile

import gateway.systemd_scope as scope

from tests.cron.reseal_fixture import harness
from tools.terminal_tool_guards import gateway_lifecycle_block


class _Env:
    def __init__(self, cwd: str) -> None:
        self.cwd = cwd
        self.host_cwd = cwd
        self.commands: list[str] = []

    def execute(self, command: str, *_args, **_kwargs):
        self.commands.append(command)
        return {"returncode": 1, "output": ""}


def main() -> int:
    scope._is_supervised_gateway_process = lambda: True
    with tempfile.TemporaryDirectory() as td:
        tree = pathlib.Path(td)
        wrapper = harness.build(tree)
        env = _Env(td)
        blocked = gateway_lifecycle_block(
            command=f"RESEAL_CARD=card-5770-demo bash {wrapper} review-pin-guard.py",
            env=env, env_type="local", cwd=td, workdir=None, session_key="sha-5770-receipt",
        )
        print(f"guard blocked={'yes' if blocked else 'no'} backend_reads={len(env.commands)}")
        result = harness.run(tree, card="card-5770-demo")
        print(f"reseal rc={result.returncode}")
        print(result.stdout, end="")
        if result.stderr:
            print(f"stderr={result.stderr}", file=sys.stderr)
        return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
