"""SHA-5777 forward port: the install step must EDIT the sealed gate, never replace it.

The AR on head a7650d34f blocked the earlier packet because its README told the operator to
replace ``~/.hermes/scripts/review_independence.py`` with the packet's own 205 KB copy -- a
different program that lacks ``builder_token_unparsed``, ``is_standalone_review_card`` and
``_merge_check_core``, so installing it would have deleted the sealed merge-path stops.

These tests pin the replacement contract:

* a file whose sha256 is not the sealed revision (or an explicit test sha) is refused and
  left byte-identical;
* an accepted file is backed up, patched in place, compiled, and read back;
* every top-level function the input defined still exists after the port (so sealed-only
  code cannot be dropped);
* a missing or ambiguous anchor is a refusal, not a guess;
* applying twice is a no-op;
* ``--check`` writes nothing.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent
PORT = PKG / "forward_port_sha5777.py"
FIXTURE = PKG / "fixtures" / "gate_r8.py"


def sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_port(path: Path, *args: str, allow_sha: str | None = None) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(PORT), "--file", str(path), *args]
    if allow_sha:
        cmd += ["--allow-sha", allow_sha]
    return subprocess.run(cmd, capture_output=True, text=True)


class ForwardPort(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.gate = self.dir / "review_independence.py"
        self.gate.write_bytes(FIXTURE.read_bytes())
        self.original = sha(self.gate)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unaccepted_sha_is_refused_and_nothing_is_written(self):
        before = self.gate.read_bytes()
        proc = run_port(self.gate, "--apply")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("is not the sealed revision", proc.stderr)
        self.assertEqual(self.gate.read_bytes(), before)
        self.assertEqual(sha(self.gate), self.original)
        self.assertEqual(list(self.dir.glob("*bak-sha5777*")), [])

    def test_apply_backs_up_patches_and_reads_back(self):
        proc = run_port(self.gate, "--apply", allow_sha=self.original)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        patched = sha(self.gate)
        self.assertNotEqual(patched, self.original)
        self.assertIn(patched, proc.stdout)  # read-back printed
        backups = list(self.dir.glob("review_independence.py.bak-sha5777-*"))
        self.assertEqual(len(backups), 1, backups)
        self.assertEqual(sha(backups[0]), self.original)
        text = self.gate.read_text()
        self.assertIn('("default", str(Path.home() / ".hermes" / "kanban.db"))', text)
        self.assertIn("def not_on_allowlisted_board(", text)
        self.assertIn("not_on_allowlisted_board(card_id)", text)
        compile(text, str(self.gate), "exec")

    def test_apply_is_idempotent(self):
        first = run_port(self.gate, "--apply", allow_sha=self.original)
        self.assertEqual(first.returncode, 0, first.stderr)
        once = sha(self.gate)
        second = run_port(self.gate, "--apply", allow_sha=self.original)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("already patched", second.stdout)
        self.assertEqual(sha(self.gate), once)
        self.assertEqual(len(list(self.dir.glob("*bak-sha5777*"))), 1)

    def test_check_writes_nothing(self):
        before = self.gate.read_bytes()
        proc = run_port(self.gate, "--check", allow_sha=self.original)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("check only", proc.stdout)
        self.assertEqual(self.gate.read_bytes(), before)
        self.assertEqual(list(self.dir.glob("*bak-sha5777*")), [])

    def test_missing_anchor_is_refused(self):
        text = self.gate.read_text().replace("def board_dbs() -> list[Path]:", "def board_dbs_renamed():")
        self.gate.write_text(text)
        changed_sha = sha(self.gate)
        proc = run_port(self.gate, "--apply", allow_sha=changed_sha)
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        self.assertIn("anchor matched 0 times", proc.stderr)
        self.assertEqual(sha(self.gate), changed_sha)
        self.assertEqual(list(self.dir.glob("*bak-sha5777*")), [])

    def test_ambiguous_refusal_anchor_is_refused(self):
        text = self.gate.read_text().replace(
            "        card = load_card(card_id)\n",
            "        card = load_card(card_id)\n"
            "        if card is None:\n"
            '            return EXIT_CANNOT_LOAD, "not on an allowlisted board elsewhere"\n',
            1,
        )
        self.gate.write_text(text)
        changed_sha = sha(self.gate)
        proc = run_port(self.gate, "--apply", allow_sha=changed_sha)
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        self.assertIn("matched 2 times", proc.stderr)
        self.assertEqual(sha(self.gate), changed_sha)

    def test_sealed_only_functions_survive_the_port(self):
        # Stand-ins for the sealed file's later additions.  The port must keep them; this is
        # the assertion the AR's finding 1 asked for, expressed without pretending this host
        # has the sealed artifact.
        text = self.gate.read_text()
        text += (
            "\n\ndef builder_token_unparsed(card):\n"
            "    return None\n"
            "\n\ndef is_standalone_review_card(card):\n"
            "    return False\n"
            "\n\ndef _merge_check_core(card_id):\n"
            "    return None\n"
        )
        self.gate.write_text(text)
        changed_sha = sha(self.gate)
        proc = run_port(self.gate, "--apply", allow_sha=changed_sha)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        after = self.gate.read_text()
        for name in ("builder_token_unparsed", "is_standalone_review_card", "_merge_check_core"):
            self.assertIn("def %s(" % name, after)

    @unittest.skipUnless(hasattr(os, "chflags"), "chflags is macOS-only")
    def test_immutable_target_is_refused_without_unchg(self):
        os.chflags(self.gate, 0x2)  # UF_IMMUTABLE
        try:
            before = self.gate.read_bytes()
            proc = run_port(self.gate, "--apply", allow_sha=self.original)
            self.assertEqual(proc.returncode, 6, proc.stdout + proc.stderr)
            self.assertIn("uchg", proc.stderr)
            self.assertEqual(self.gate.read_bytes(), before)
        finally:
            os.chflags(self.gate, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
