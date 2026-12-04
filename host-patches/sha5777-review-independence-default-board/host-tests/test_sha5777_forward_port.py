"""SHA-5777 forward port: the install step must EDIT the sealed gate, never replace it.

The AR on head a7650d34f blocked the earlier packet because its README told the operator to
replace ``~/.hermes/scripts/review_independence.py`` with the packet's own 205 KB copy -- a
different program that lacks ``builder_token_unparsed``, ``is_standalone_review_card`` and
``_merge_check_core``, so installing it would have deleted the sealed merge-path stops.

The AR on head 84fa91aa then blocked the in-place port itself on six findings.  Every one of
them has a test here:

* F1 the "already patched" path bypassed the sha gate, so the r1 replacement copy (which carries
  every patch string) was blessed as "nothing to do" -- closed by the provenance marker, and by
  requiring the sealed-only symbols whenever the recorded source sha is the sealed revision;
* F2 the rc-15 call site hardcoded ``card_id``, so a site inside a function whose parameter is
  named differently died with NameError -- closed by resolving the identifier from the source
  and verifying it is bound in the enclosing scope;
* F3 a folded-away ``names``/``tail`` local was deleted even when the same function still read
  it -- closed by a use check, and by a post-condition that refuses a dangling deletion;
* F4 the F8 sentence "a card that resolves anywhere else is never read" survived next to the
  locator that reads it -- closed by rewriting the paragraph, and refusing when it has moved;
* F5 the allowlist slug and the locator's label were both ``default`` for two DIFFERENT dbs --
  closed by naming the root db ``root`` (the label the gate's own ``board_label()`` records)
  and reusing ``builder_lookup_dbs()``/``board_label()`` instead of a second locator;
* F6 the preservation census was a column-0 regex that could not see methods -- closed by an
  AST census.

Plus the original contract: unaccepted sha refused with the file byte-identical; apply backs
up, patches and reads back; missing or ambiguous anchors refuse; ``--check`` writes nothing.
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PKG = Path(__file__).resolve().parent.parent
PORT = PKG / "forward_port_sha5777.py"
FIXTURE = PKG / "fixtures" / "gate_r8.py"
SIBLINGS = ("family_guard.py", "fleet_family.py", "remote_build_ledger.py")
FIXTURE_SHA = "c042dfaddab4387492985e5b0440fa22160c0d18e50552b3f3d81df52e5ecfdb"
SEALED_SHA = "d953f70a9cdeebce19b96f63727cbc17a659c18222e2364b3036dbd5f4474d3d"
ROOT_ENTRY = '("root", str(Path.home() / ".hermes" / "kanban.db"))'
MARKER_PREFIX = "# --- SHA-5777 forward port: applied in place to the gate whose sha256 was "


def sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_port(path: Path, *args: str, allow_sha: str | None = None) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(PORT), "--file", str(path), *args]
    if allow_sha:
        cmd += ["--allow-sha", allow_sha]
    return subprocess.run(cmd, capture_output=True, text=True)


def import_port():
    spec = importlib.util.spec_from_file_location("forward_port_under_test", PORT)
    if spec is None or spec.loader is None:
        raise AssertionError("port missing: %s" % PORT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_gate(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError("gate missing: %s" % path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _rc15_block(lines: list[str]) -> tuple[int, str]:
    """(index, text) of the 7-line rc-15 block in the fixture."""
    idx = next(i for i, ln in enumerate(lines) if ln == "        card = load_card(card_id)\n")
    block = "".join(lines[idx : idx + 7])
    assert "not on an allowlisted board" in block, block
    return idx, block


def variant_renamed_param() -> str:
    """AR finding 2: the same rc-15 site inside a function whose parameter is ``task_ref``."""
    text = FIXTURE.read_text()
    sig = "def _merge_check(card_id: str) -> tuple[int, str]:"
    i = text.index(sig)
    j = text.index("\ndef ", i + 10)
    block = text[i:j].replace("card_id", "task_ref").replace(
        "def _merge_check(", "def _merge_check_core(")
    return text[:i] + block + text[j:]


def variant_local_read_later() -> str:
    """AR finding 3: a ``finally`` reads the ``names`` local that sits above the return."""
    lines = FIXTURE.read_text().splitlines(keepends=True)
    idx, block = _rc15_block(lines)
    body = "".join("    " + ln if ln.strip() else ln for ln in block.splitlines(keepends=True))
    new_block = (
        "        try:\n"
        + body
        + "        finally:\n            _RC15_SEEN.append(len(names))\n"
    )
    return "".join(lines[:idx]) + new_block + "".join(lines[idx + 7 :]) + \
        "\n\n_RC15_SEEN: list[int] = []\n"


def variant_no_interpolation() -> str:
    """AR finding 2 (refusal half): a message with no f-string, so no id can be resolved."""
    lines = FIXTURE.read_text().splitlines(keepends=True)
    idx, _ = _rc15_block(lines)
    replacement = (
        "        card = load_card(card_id)\n"
        "        if card is None:\n"
        "            names = non_allowlisted_slugs()\n"
        '            tail = " (see the board list)" if names else ""\n'
        "            return EXIT_CANNOT_LOAD, (\n"
        '                "REFUSED: cannot load the card: not on an allowlisted board"\n'
        "            )\n"
    )
    return "".join(lines[:idx]) + replacement + "".join(lines[idx + 7 :])


class ForwardPort(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "gate"
        self.dir.mkdir()
        for sibling in SIBLINGS:
            (self.dir / sibling).write_bytes((PKG / sibling).read_bytes())
        self.gate = self.dir / "review_independence.py"
        self.gate.write_bytes(FIXTURE.read_bytes())
        self.original = sha(self.gate)

    def tearDown(self):
        self.tmp.cleanup()

    # -- the install contract -----------------------------------------------------------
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
        self.assertIn(ROOT_ENTRY, text)
        self.assertIn(MARKER_PREFIX + self.original, text)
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
        self.assertIn("provenance marker present and verified", second.stdout)
        self.assertEqual(sha(self.gate), once)
        self.assertEqual(len(list(self.dir.glob("*bak-sha5777*"))), 1)

    def test_rerun_without_the_recorded_sha_is_refused(self):
        # The marker records the sha the port was applied TO; a run that does not accept that
        # sha is not allowed to certify the file as this port's output.
        self.assertEqual(run_port(self.gate, "--apply", allow_sha=self.original).returncode, 0)
        proc = run_port(self.gate, "--apply")
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("port marker", proc.stderr)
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

    # -- AR F1: "already patched" may not bless a different program ----------------------
    def test_patch_text_without_provenance_marker_is_refused(self):
        """The r1 replacement copy shape: every patch string, no marker.

        At head 84fa91aa this returned rc 0 "already patched" (measured on the real r1 copy,
        sha 437c3a61, which defines none of the sealed-only symbols).
        """
        self.assertEqual(run_port(self.gate, "--apply", allow_sha=self.original).returncode, 0)
        text = self.gate.read_text()
        stripped = "".join(
            line for line in text.splitlines(keepends=True)
            if not line.startswith(MARKER_PREFIX)
        )
        self.assertNotEqual(stripped, text)
        for marker in ("def gate_board_slugs(", "def card_board_on_disk(",
                       "def not_on_allowlisted_board(", "not_on_allowlisted_board(card_id)",
                       '("root", str(Path.home()'):
            self.assertIn(marker, stripped)
        self.gate.write_text(stripped)
        before = self.gate.read_bytes()
        proc = run_port(self.gate, "--apply", allow_sha=self.original)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("NOT the provenance marker", proc.stderr)
        self.assertEqual(self.gate.read_bytes(), before)

    def test_forged_sealed_marker_cannot_bless_a_file_without_the_sealed_stops(self):
        """Even a marker naming the SEALED sha cannot certify a file lacking its functions."""
        self.assertEqual(run_port(self.gate, "--apply", allow_sha=self.original).returncode, 0)
        text = self.gate.read_text().replace(
            MARKER_PREFIX + self.original, MARKER_PREFIX + SEALED_SHA, 1
        )
        self.assertNotIn("def builder_token_unparsed(", text)
        self.gate.write_text(text)
        proc = run_port(self.gate, "--apply")
        self.assertEqual(proc.returncode, 5, proc.stdout + proc.stderr)
        self.assertIn("builder_token_unparsed", proc.stderr)
        self.assertIn("is not that revision's program", proc.stderr)

    # -- AR F2: the rc-15 identifier is the one that is in scope -------------------------
    def test_scope_is_derived_from_the_enclosing_signature(self):
        self.gate.write_text(variant_renamed_param())
        changed = sha(self.gate)
        proc = run_port(self.gate, "--apply", allow_sha=changed)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.gate.read_text()
        self.assertIn("not_on_allowlisted_board(task_ref)", text)
        self.assertNotIn("not_on_allowlisted_board(card_id)", text)
        home = Path(self.tmp.name) / "home2"
        (home / ".hermes").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
            for var in ("RI_BOARD_DBS", "HERMES_KANBAN_DB"):
                os.environ.pop(var, None)
            mod = load_gate(self.gate, "sha5777_scope_gate")
            rc, msg = mod._merge_check_core("t_x")
        self.assertEqual(rc, 15, msg)
        self.assertIn("not on an allowlisted gate board", msg)

    def test_undeterminable_scope_is_refused(self):
        self.gate.write_text(variant_no_interpolation())
        changed = sha(self.gate)
        before = self.gate.read_bytes()
        proc = run_port(self.gate, "--apply", allow_sha=changed)
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        self.assertIn("cannot determine the card id in scope", proc.stderr)
        self.assertEqual(self.gate.read_bytes(), before)

    # -- AR F3: a live local is never deleted -------------------------------------------
    def test_local_read_by_the_enclosing_function_is_kept(self):
        self.gate.write_text(variant_local_read_later())
        changed = sha(self.gate)
        proc = run_port(self.gate, "--apply", allow_sha=changed)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("kept local assignment(s)", proc.stdout)
        text = self.gate.read_text()
        self.assertIn("names = non_allowlisted_slugs()", text)
        home = Path(self.tmp.name) / "home3"
        (home / ".hermes").mkdir(parents=True)
        with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
            for var in ("RI_BOARD_DBS", "HERMES_KANBAN_DB"):
                os.environ.pop(var, None)
            mod = load_gate(self.gate, "sha5777_names_gate")
            rc, msg = mod._merge_check("t_absent")
        self.assertEqual(rc, 15, msg)
        self.assertIn("not on an allowlisted gate board", msg)

    # -- AR F4: no false trust-anchor sentence next to the fix ---------------------------
    def test_f8_sentence_is_corrected(self):
        proc = run_port(self.gate, "--apply", allow_sha=self.original)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.gate.read_text()
        self.assertNotIn("anywhere else is never read", text)
        self.assertIn("No read outside this constant can produce a verdict", text)
        self.assertIn("The decision `--merge-check` makes", text)

    def test_f8_claim_outside_the_named_block_is_refused(self):
        text = self.gate.read_text().replace(
            "# --- F8 trust anchor: the board allowlist is a CODE CONSTANT",
            "# --- board allowlist: a CODE CONSTANT",
            1,
        )
        self.gate.write_text(text)
        changed = sha(self.gate)
        before = self.gate.read_bytes()
        proc = run_port(self.gate, "--apply", allow_sha=changed)
        self.assertEqual(proc.returncode, 4, proc.stdout + proc.stderr)
        self.assertIn("trust-anchor sentence has moved", proc.stderr)
        self.assertEqual(self.gate.read_bytes(), before)

    # -- AR F5 / F6 ---------------------------------------------------------------------
    def test_allowlist_slug_names_the_root_db_root(self):
        proc = run_port(self.gate, "--apply", allow_sha=self.original)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        text = self.gate.read_text()
        self.assertIn(ROOT_ENTRY, text)
        self.assertNotIn('("default", str(Path.home() / ".hermes" / "kanban.db"))', text)

    def test_defined_functions_sees_methods(self):
        mod = import_port()
        names = mod.defined_functions(
            "class A:\n    def method_name(self):\n        pass\n\ndef top():\n    pass\n"
        )
        self.assertIn("method_name", names)
        self.assertIn("top", names)


if __name__ == "__main__":
    unittest.main(verbosity=2)
