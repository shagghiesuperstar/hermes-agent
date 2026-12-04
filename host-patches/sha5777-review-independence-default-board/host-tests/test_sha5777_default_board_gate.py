"""SHA-5777: the default board is an ALLOWLISTED merge-check board.

Defect: ``GATE_BOARD_ALLOWLIST`` named only board directories
(``~/.hermes/kanban/boards/<slug>/kanban.db``), but the default board is the home-root db
``~/.hermes/kanban.db`` (hermes_cli/kanban_db_workspace.py:128).  ``--merge-check`` therefore
answered rc 15 ``not on an allowlisted board`` for every card on the default board -- a
bookkeeping refusal, not an evidence one (measured on scooby 2026-12-02, t_9f97aa4c /
t_ef2244d1; reproduced on pi 2026-12-04, root-db card t_0fd4ed7f).

The suite does NOT test a replacement copy of the sealed program.  It applies the shipped
forward port (``forward_port_sha5777.py``) to the r8 sealed-lineage artifact in
``fixtures/gate_r8.py`` -- the same edits, with the same anchors the port applies to the
sealed file -- and drives the resulting gate under a private HOME.  When ``RI_MODULE_PATH``
is set (post-install verification), that file is used as-is.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PKG = Path(__file__).resolve().parent.parent
FIXTURE = PKG / "fixtures" / "gate_r8.py"
PORT = PKG / "forward_port_sha5777.py"
FIXTURE_SHA = "c042dfaddab4387492985e5b0440fa22160c0d18e50552b3f3d81df52e5ecfdb"


def _load_gate(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"gate missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _db(path, cards, runs=(), comments=()):
    """Create the minimal kanban schema the gate reads, at ``path``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE tasks (
          id TEXT PRIMARY KEY, title TEXT, body TEXT, assignee TEXT, status TEXT
        );
        CREATE TABLE task_runs (
          id INTEGER PRIMARY KEY, task_id TEXT, profile TEXT,
          metadata TEXT, ended_at INTEGER, outcome TEXT
        );
        CREATE TABLE task_links (parent_id TEXT, child_id TEXT);
        CREATE TABLE task_events (
          id INTEGER PRIMARY KEY, task_id TEXT, run_id INTEGER,
          kind TEXT, payload TEXT, created_at INTEGER
        );
        CREATE TABLE task_comments (
          id INTEGER PRIMARY KEY, task_id TEXT, author TEXT, body TEXT, created_at INTEGER
        );
        """
    )
    for card in cards:
        cid, title, body, assignee = card[:4]
        status = card[4] if len(card) > 4 else ""
        con.execute(
            "INSERT INTO tasks (id, title, body, assignee, status) VALUES (?,?,?,?,?)",
            (cid, title, body, assignee, status),
        )
    for rid, tid, profile, meta, ended, outcome in runs:
        con.execute(
            "INSERT INTO task_runs (id, task_id, profile, metadata, ended_at, outcome) VALUES (?,?,?,?,?,?)",
            (rid, tid, profile, meta, ended, outcome),
        )
    for tid, author, body in comments:
        con.execute(
            "INSERT INTO task_comments (task_id, author, body, created_at) VALUES (?,?,?,0)",
            (tid, author, body),
        )
    con.commit()
    con.close()


def build_patched_gate(dest: Path) -> Path:
    """Apply the shipped forward port to a copy of the r8 fixture and return the gate path."""
    dest.mkdir(parents=True, exist_ok=True)
    gate = dest / "review_independence.py"
    gate.write_bytes(FIXTURE.read_bytes())
    for sibling in ("family_guard.py", "fleet_family.py", "remote_build_ledger.py"):
        (dest / sibling).write_bytes((PKG / sibling).read_bytes())
    proc = subprocess.run(
        [sys.executable, str(PORT), "--file", str(gate), "--apply", "--allow-sha", FIXTURE_SHA],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"forward port failed rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}"
        )
    return gate


# One review card the gate can VERDIATE (rc 0) once it can read the card at all: AR-shaped
# title, durable builder comment, reviewer run whose served engine is another family.
_PASSING_CARD = ("t_root", "[AR] grade the packet", "Grade the attached packet.", "redcell")
_PASSING_RUNS = [
    (1, "t_root", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 9, "completed"),
]
_PASSING_COMMENTS = [("t_root", "orchestrator", "BUILDER: deepseek")]


class _GateHarness(unittest.TestCase):
    gate_path: Path

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.home = root / "home"
        cls.hermes = cls.home / ".hermes"
        cls.boards = cls.hermes / "kanban" / "boards"
        cls.default_db = cls.hermes / "kanban.db"
        cls.allowlisted_db = cls.boards / "bank-readiness" / "kanban.db"
        cls.other_board_db = cls.boards / "growth" / "kanban.db"
        cls.scratch_db = root / "scratch" / "kanban.db"
        cls.state = root / "state"
        for d in (cls.hermes, cls.boards / "bank-readiness", cls.boards / "growth", cls.state):
            d.mkdir(parents=True, exist_ok=True)
        # The allowlist is computed at import time from Path.home(); import the REAL gate
        # under a temp HOME so the assertions exercise the real constant.
        cls._env = mock.patch.dict(
            os.environ, {"HOME": str(cls.home), "RI_STATE_DIR": str(cls.state)}, clear=False
        )
        cls._env.start()
        for var in ("RI_BOARD_DBS", "HERMES_KANBAN_DB"):
            os.environ.pop(var, None)
        cls.ri = _load_gate(cls.gate_path, "review_independence_under_test")

    @classmethod
    def tearDownClass(cls):
        cls._env.stop()
        cls.tmp.cleanup()

    def setUp(self):
        # Every test builds the board set it needs; nothing leaks between tests.
        for db in (self.default_db, self.allowlisted_db, self.other_board_db, self.scratch_db):
            if db.exists():
                db.unlink()
        for var in ("RI_BOARD_DBS", "HERMES_KANBAN_DB"):
            os.environ.pop(var, None)

    def _serve(self, mapping):
        return mock.patch.object(
            self.ri, "lookup_served_pairs", lambda profile, sid: mapping.get(sid, set())
        )

    def _default_board_pass_card(self):
        _db(self.default_db, [_PASSING_CARD], runs=_PASSING_RUNS, comments=_PASSING_COMMENTS)


class Sha5777DefaultBoardGate(_GateHarness):
    @classmethod
    def setUpClass(cls):
        cls._gate_tmp = tempfile.TemporaryDirectory()
        env_gate = os.environ.get("RI_MODULE_PATH")
        cls.gate_path = (
            Path(env_gate)
            if env_gate
            else build_patched_gate(Path(cls._gate_tmp.name) / "gate")
        )
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        cls._gate_tmp.cleanup()

    # DONE-MEANS 1: a card on the DEFAULT board reaches a decision (here, PASS) -- it is no
    # longer refused for where it lives.
    def test_default_board_card_reaches_a_decision(self):
        self._default_board_pass_card()
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            rc, msg = self.ri.merge_check("t_root")
        self.assertEqual(rc, 0, msg)
        self.assertNotIn("not on an allowlisted gate board", msg)

    # DONE-MEANS 1 (second half): the same call against a scratch db that is NOT on the
    # allowlist still refuses -- the fix opened the default board, not the filesystem.
    def test_scratch_db_outside_the_allowlist_still_refuses(self):
        _db(self.scratch_db, [_PASSING_CARD], runs=_PASSING_RUNS, comments=_PASSING_COMMENTS)
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            rc, msg = self.ri.merge_check("t_root")
        self.assertEqual(rc, 15, msg)
        self.assertIn("not on an allowlisted gate board", msg)

    # DONE-MEANS 2: the rc-15 message names the board the card lives on and the remedy.
    def test_refusal_names_the_board_and_the_remedy(self):
        _db(self.other_board_db, [_PASSING_CARD], runs=_PASSING_RUNS, comments=_PASSING_COMMENTS)
        rc, msg = self.ri.merge_check("t_root")
        self.assertEqual(rc, 15, msg)
        self.assertIn("'growth'", msg)
        self.assertIn(str(self.other_board_db), msg)
        self.assertIn("re-home", msg)
        self.assertIn("GATE_BOARD_ALLOWLIST", msg)
        self.assertIn("operator action", msg)
        self.assertNotIn("(non-allowlisted board", msg)

    # DONE-MEANS 3 (F8 unchanged): a card that resolves nowhere else is still refused.
    def test_unresolvable_card_is_still_refused(self):
        self._default_board_pass_card()
        rc, msg = self.ri.merge_check("t_nowhere")
        self.assertEqual(rc, 15, msg)
        self.assertIn("resolves on no live local board db", msg)
        self.assertIn("GATE_BOARD_ALLOWLIST", msg)

    # DONE-MEANS 4: no env var can add a board.  Both env routes the script names are ignored
    # while the gate decides.
    def test_env_vars_cannot_add_a_board(self):
        _db(self.scratch_db, [_PASSING_CARD], runs=_PASSING_RUNS, comments=_PASSING_COMMENTS)
        with mock.patch.dict(
            os.environ,
            {"RI_BOARD_DBS": str(self.scratch_db), "HERMES_KANBAN_DB": str(self.scratch_db)},
            clear=False,
        ):
            with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
                rc, msg = self.ri.merge_check("t_root")
        self.assertEqual(rc, 15, msg)
        self.assertIn("not on an allowlisted gate board", msg)

    # DONE-MEANS 4 (the constant half): the allowlist is a code constant whose first entry is
    # the default board, and it is exactly the tuple the module ships -- no file, glob or env
    # var is consulted to build it.
    def test_allowlist_is_the_code_constant_named_root_first(self):
        _db(self.default_db, [])
        _db(self.allowlisted_db, [])
        allowed = self.ri.GATE_BOARD_ALLOWLIST
        self.assertIsInstance(allowed, tuple)
        slugs = [item[0] for item in allowed]
        self.assertEqual(slugs[0], "root", slugs)
        self.assertIn("bank-readiness", slugs)
        # The entries the gate actually opens under the temp HOME are exactly the constant.
        self.assertEqual(self.ri.gate_board_slugs(), slugs)

    # AR finding 5: the root db and a board DIRECTORY may both be called `default`; the
    # allowlist slug and the locator label must not collide, or the refusal tells the operator
    # to re-home the card onto the board it is already on.
    def test_a_board_directory_named_default_is_not_the_allowlisted_board(self):
        board_default_db = self.boards / "default" / "kanban.db"
        _db(board_default_db, [_PASSING_CARD], runs=_PASSING_RUNS, comments=_PASSING_COMMENTS)
        try:
            rc, msg = self.ri.merge_check("t_root")
            self.assertEqual(rc, 15, msg)
            self.assertIn("lives on board 'default'", msg)
            self.assertIn("onto the allowlisted board 'root'", msg)
            self.assertIn(str(self.default_db), msg)
            # The board it is told to move to is NOT the board it is already on.
            self.assertNotIn("onto the allowlisted board 'default'", msg)
            self.assertEqual(
                self.ri.card_board_on_disk("t_root"),
                ("default", board_default_db),
            )
        finally:
            if board_default_db.exists():
                board_default_db.unlink()

    # The named board must be reachable WITHOUT the fix's report helper changing any
    # decision: inside the gate, load_card() still reads only the allowlist.
    def test_load_card_does_not_widen(self):
        _db(self.other_board_db, [_PASSING_CARD], runs=_PASSING_RUNS, comments=_PASSING_COMMENTS)
        prior = getattr(self.ri, "_GATE_MODE", False)
        setattr(self.ri, "_GATE_MODE", True)
        try:
            self.assertIsNone(self.ri.load_card("t_root"))
        finally:
            setattr(self.ri, "_GATE_MODE", prior)
        self.assertEqual(self.ri.card_board_on_disk("t_root")[0], "growth")

    # AR finding 2: the sentence that said a root-db card can never receive a verdict is no
    # longer true once the default board is allowlisted, so it must not survive the change.
    def test_the_stale_root_db_comment_is_gone(self):
        source = self.gate_path.read_text()
        self.assertNotIn("A root-DB card can never receive a verdict", source)
        self.assertNotIn("which is not a\n# board directory at all", source)
        self.assertIn("SHA-5777 adds the default board", source)


class Sha5777PreFixIsRed(_GateHarness):
    """The unpatched r8 gate still refuses the default board -- the receipt the fix is for."""

    @classmethod
    def setUpClass(cls):
        cls._gate_tmp = tempfile.TemporaryDirectory()
        bare = Path(cls._gate_tmp.name) / "gate"
        bare.mkdir(parents=True)
        gate = bare / "review_independence.py"
        gate.write_bytes(FIXTURE.read_bytes())
        for sibling in ("family_guard.py", "fleet_family.py", "remote_build_ledger.py"):
            (bare / sibling).write_bytes((PKG / sibling).read_bytes())
        cls.gate_path = gate
        super().setUpClass()

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        cls._gate_tmp.cleanup()

    def test_pre_fix_default_board_card_is_refused_rc15(self):
        self._default_board_pass_card()
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            rc, msg = self.ri.merge_check("t_root")
        self.assertEqual(rc, 15, msg)
        self.assertIn("not on an allowlisted board", msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
