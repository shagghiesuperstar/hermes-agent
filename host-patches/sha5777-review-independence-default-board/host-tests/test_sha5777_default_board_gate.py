"""SHA-5777 fixtures: a default-board card must reach a merge-check DECISION, not rc 15.

The defect (measured on scooby 2026-12-02, t_9f97aa4c / t_ef2244d1; reproduced on pi
2026-12-04, root-db card t_0fd4ed7f): GATE_BOARD_ALLOWLIST named only board DIRECTORIES, but
the default board is the home-root db ``~/.hermes/kanban.db``. Every card that lived there
therefore resolved to no board at all and ``--merge-check`` answered rc 15
``not on an allowlisted board`` on every call -- a bookkeeping refusal, not an evidence one.

Run GREEN (this PR's copy):
    python3 -m unittest test_sha5777_default_board_gate -v

Run RED (the pre-fix copy -- the default-board test fails with rc 15):
    RI_MODULE_PATH=/Users/pi/.hermes/profiles/pi/cache/scratch/sha5777-src/review_independence.py \
      python3 -m unittest test_sha5777_default_board_gate -v

The suite is hermetic: it builds its own HOME (the default board, an allowlisted named board,
a NON-allowlisted named board and a scratch db outside the scan root), so it never reads or
writes the operator's real kanban db. ``GATE_BOARD_ALLOWLIST`` is NOT monkeypatched here --
that is the point of the card -- so a real import under a temp HOME is what the assertions
see.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PKG = Path(__file__).resolve().parent.parent


def _load_gate(path: Path):
    spec = importlib.util.spec_from_file_location("review_independence", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"gate missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["review_independence"] = mod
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


# One review card that the gate can VERDIATE (rc 0) when it can read the card at all: an
# AR-shaped title, a durable builder comment, and a reviewer run whose served engine is a
# different family. Identical shape to the SHA-5749 fixtures, so a failure here is about
# WHERE the card lives, not about builder provenance.
_PASSING_CARD = (
    "t_root",
    "[AR] grade the packet",
    "Grade the attached packet.",
    "redcell",
)
_PASSING_RUNS = [
    (1, "t_root", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 9, "completed"),
]
_PASSING_COMMENTS = [("t_root", "orchestrator", "BUILDER: deepseek")]


class Sha5777DefaultBoardGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.home = Path(cls.tmp.name) / "home"
        cls.hermes = cls.home / ".hermes"
        cls.boards = cls.hermes / "kanban" / "boards"
        cls.default_db = cls.hermes / "kanban.db"
        cls.allowlisted_db = cls.boards / "bank-readiness" / "kanban.db"
        cls.other_board_db = cls.boards / "growth" / "kanban.db"
        cls.scratch_db = Path(cls.tmp.name) / "scratch" / "kanban.db"
        cls.state = Path(cls.tmp.name) / "state"
        for d in (
            cls.hermes,
            cls.boards / "bank-readiness",
            cls.boards / "growth",
            cls.state,
        ):
            d.mkdir(parents=True, exist_ok=True)
        # The allowlist is computed at import time from Path.home(); import the REAL gate
        # under a temp HOME so the assertions exercise the real constant.
        cls._env = mock.patch.dict(
            os.environ,
            {"HOME": str(cls.home), "RI_STATE_DIR": str(cls.state)},
            clear=False,
        )
        cls._env.start()
        for var in ("RI_BOARD_DBS", "HERMES_KANBAN_DB"):
            os.environ.pop(var, None)
        cls.ri = _load_gate(Path(os.environ.get("RI_MODULE_PATH") or PKG / "review_independence.py"))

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
        _db(
            self.default_db,
            [_PASSING_CARD],
            runs=_PASSING_RUNS,
            comments=_PASSING_COMMENTS,
        )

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
        _db(
            self.scratch_db,
            [_PASSING_CARD],
            runs=_PASSING_RUNS,
            comments=_PASSING_COMMENTS,
        )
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

    # DONE-MEANS 4: no env var can add a board. RI_BOARD_DBS and HERMES_KANBAN_DB are the
    # two env routes the script itself names, and both are ignored while the gate decides.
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
    def test_allowlist_is_the_code_constant_named_default_first(self):
        _db(self.default_db, [])
        _db(self.allowlisted_db, [])
        allowed = self.ri.GATE_BOARD_ALLOWLIST
        self.assertIsInstance(allowed, tuple)
        slugs = [item[0] for item in allowed]
        self.assertEqual(slugs[0], "default", slugs)
        self.assertIn("bank-readiness", slugs)
        # The entries the gate actually opens under the temp HOME are exactly the constant.
        self.assertEqual(self.ri.gate_board_slugs(), slugs)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
