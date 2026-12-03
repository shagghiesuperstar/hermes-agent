"""SHA-5749 red-first fixtures for dispatch admission.

RED (today's live dispatcher): the refusal function does not exist -> AttributeError.
GREEN (candidate): a same-family pin and an unnamed builder are both refused with a
named reason before the card is spawned; a cross-family pin proceeds.

Run:
    KANBAN_DISPATCH_PATH=<candidate|live> RI_GATE_PATH=<candidate|live> \
      ~/.hermes/hermes-agent/venv/bin/python -m unittest test_sha5749_dispatch_admission -v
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

PKG = Path(__file__).resolve().parent
REPO = Path.home() / ".hermes" / "hermes-agent"
SCRIPTS = Path.home() / ".hermes" / "scripts"
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(SCRIPTS))


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"module missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _db(path, cards, runs=(), comments=()):
    path = Path(path)
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE tasks (
          id TEXT PRIMARY KEY, title TEXT, body TEXT, assignee TEXT, status TEXT,
          model_override TEXT, provider_override TEXT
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
        cid, title, body, assignee, model, provider = card
        con.execute(
            "INSERT INTO tasks (id,title,body,assignee,status,model_override,provider_override) "
            "VALUES (?,?,?,?,'review',?,?)",
            (cid, title, body, assignee, model, provider),
        )
    for rid, tid, profile, meta, ended, outcome in runs:
        con.execute(
            "INSERT INTO task_runs (id,task_id,profile,metadata,ended_at,outcome) VALUES (?,?,?,?,?,?)",
            (rid, tid, profile, meta, ended, outcome),
        )
    for tid, author, body in comments:
        con.execute(
            "INSERT INTO task_comments (task_id,author,body,created_at) VALUES (?,?,?,0)",
            (tid, author, body),
        )
    con.commit()
    con.close()


class Sha5749DispatchAdmission(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "kanban.db"
        os.environ.setdefault("RI_GATE_PATH",
                            str(PKG / "candidate" / "review_independence.py"))
        os.environ["RI_BOARD_DBS"] = str(self.db)
        os.environ["RI_STATE_DIR"] = str(self.root / "state")
        (self.root / "state").mkdir()
        dispatch_path = Path(
            os.environ.get("KANBAN_DISPATCH_PATH")
            or (PKG / "candidate" / "kanban_db_dispatch.py")  # bare run = candidate (GREEN)
        )
        _root = dispatch_path.resolve().parent.parent
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        self.mod = _load(dispatch_path, "sha5749_dispatch_under_test")
        # The gate reads its board file from RI_BOARD_DBS; the dispatcher asks kanban_db
        # for the board path, which the test pins to the fixture file.
        self._kb_patch = mock.patch.object(self.mod._kb, "kanban_db_path", lambda board=None: self.db)
        self._kb_patch.start()

    def tearDown(self):
        self._kb_patch.stop()
        self.tmp.cleanup()

    def _refusal(self, conn, task_id, assignee="redcell"):
        return self.mod._review_admission_refusal(conn, task_id, assignee, board=None)

    def test_same_family_pin_refused(self):
        _db(
            self.db,
            [("t_pin", "[AR] grade the packet", "Grade the packet.", "redcell",
              "deepseek/deepseek-v4.1-flash-1017", "nous")],
            comments=[("t_pin", "orchestrator", "BUILDER: deepseek")],
        )
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        reason = self._refusal(con, "t_pin")
        con.close()
        self.assertIsNotNone(reason)
        self.assertIn("deepseek/deepseek-v4.1-flash-1017", reason)
        self.assertIn("builder family", reason)

    def test_cross_family_pin_proceeds(self):
        _db(
            self.db,
            [("t_ok", "[AR] grade the packet", "Grade the packet.", "redcell",
              "grok-4.7", "xai-oauth")],
            comments=[("t_ok", "orchestrator", "BUILDER: deepseek")],
        )
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        self.assertIsNone(self._refusal(con, "t_ok"))
        con.close()

    def test_unnamed_builder_refused_at_claim(self):
        _db(
            self.db,
            [("t_none", "[AR] grade the packet", "Grade the packet.", "redcell", None, None)],
        )
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        reason = self._refusal(con, "t_none")
        con.close()
        self.assertIsNotNone(reason)
        self.assertIn("no durable builder identifier", reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
