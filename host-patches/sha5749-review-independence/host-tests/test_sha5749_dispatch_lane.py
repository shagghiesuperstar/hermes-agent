"""SHA-5749 r2, AR finding 1: the admission gate must run on the lane that SPAWNS.

t_b07760c3 was created `status=ready` and pinned to the builder's own family. r1's
guard lived inside `if lane == "review":`, and `_lane_rows` selects by status, so the
ready loop spawned it. These tests drive the REAL `_dispatch_lane_task`, not the helper.

RED  (today's live dispatch):  KANBAN_DISPATCH_PATH=~/.hermes/hermes-agent/hermes_cli/kanban_db_dispatch.py
GREEN(candidate):              KANBAN_DISPATCH_PATH=<pkg>/candidate/kanban_db_dispatch.py
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path.home() / ".hermes" / "scripts"
REPO = Path.home() / ".hermes" / "hermes-agent"
PKG = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))  # family_guard / fleet_family for the gate
sys.path.insert(0, str(REPO))     # hermes_cli.kanban_db (the dispatcher's late-bound _kb)


def _load_dispatch(path: Path):
    spec = importlib.util.spec_from_file_location("sha5749_dispatch_under_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"dispatch missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclasses resolve __module__ through sys.modules
    spec.loader.exec_module(mod)
    return mod


def _db(path: Path, rows):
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
    for r in rows:
        con.execute(
            "INSERT INTO tasks (id, title, body, assignee, status, model_override, provider_override) "
            "VALUES (?,?,?,?,?,?,?)",
            r[:7] + (None,) * (7 - len(r[:7])),
        )
    con.commit()
    return con


@contextlib.contextmanager
def _plain_txn(conn, **_kw):
    yield conn


class Sha5749DispatchLane(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "kanban.db"
        self.dispatch_path = Path(
            os.environ.get("KANBAN_DISPATCH_PATH")
            or (PKG / "candidate" / "kanban_db_dispatch.py")
        )
        # Import the dispatcher's OWN hermes_cli package (a replayed worktree and the live
        # install can be on different revisions; the first hermes_cli import wins).
        _root = self.dispatch_path.resolve().parent.parent
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        self.gate_path = Path(
            os.environ.get("RI_GATE_PATH") or (PKG / "candidate" / "review_independence.py")
        )
        os.environ["RI_GATE_PATH"] = str(self.gate_path)
        self.mod = _load_dispatch(self.dispatch_path)
        self.spawns = []
        self.claims = []
        self._patches = [
            mock.patch.object(self.mod._kb, "kanban_db_path", lambda board=None: self.db),
            mock.patch.object(self.mod, "_profile_exists_fn", lambda: (lambda name: True)),
            mock.patch.object(
                self.mod, "check_respawn_guard", lambda conn, tid, *, lane="ready": None
            ),
            mock.patch.object(self.mod._kb, "write_txn", _plain_txn),
            mock.patch.object(
                self.mod._kb, "claim_task",
                lambda conn, tid, *a, **k: (self.claims.append(tid), None)[1],
            ),
            mock.patch.object(
                self.mod._kb, "claim_review_task",
                lambda conn, tid, *a, **k: (self.claims.append(tid), None)[1],
            ),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        self.tmp.cleanup()

    def _run(self, task_id, lane="ready", assignee=None):
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        conn = con
        row = conn.execute("SELECT id, assignee FROM tasks WHERE id=?", (task_id,)).fetchone()
        result = self.mod.DispatchResult()
        stats = self.mod._dispatch_lane_task(
            conn,
            row,
            assignee or row["assignee"],
            result,
            lane=lane,
            dry_run=False,
            ttl_seconds=None,
            board=None,
            failure_limit=2,
            spawn_fn=lambda *a, **k: (self.spawns.append(a), 1)[1],
            per_profile_cap=None,
            per_profile_running={},
        )
        events = conn.execute(
            "SELECT kind, payload FROM task_events WHERE task_id=? ORDER BY id", (task_id,)
        ).fetchall()
        conn.close()
        return result, stats, [dict(e) for e in events]

    # AR finding 1: a review card created `ready` (the t_b07760c3 shape) is not spawned.
    def test_ready_lane_same_family_pin_is_refused(self):
        _db(self.db, [(
            "t_ready", "[AR] grade the packet", "Grade the packet.", "redcell",
            "ready", "deepseek/deepseek-v4.1-flash-1017", "nous",
        )])
        con = sqlite3.connect(self.db)
        con.execute("INSERT INTO task_comments (task_id, author, body, created_at) "
                    "VALUES ('t_ready','orchestrator','BUILDER: deepseek',0)")
        con.commit()
        con.close()
        result, spawned, events = self._run("t_ready")
        self.assertEqual(spawned, False)
        self.assertEqual(self.spawns, [])
        self.assertEqual(self.claims, [])
        self.assertEqual(len(result.review_admission_refused), 1)
        self.assertIn("deepseek", result.review_admission_refused[0][1])
        self.assertEqual([e["kind"] for e in events], ["review_admission_refused"])
        self.assertIn("same-family", json.loads(events[0]["payload"])["reason"])

    # DONE-MEANS 2 on the ready lane: no identifier -> refused BEFORE any review work.
    def test_ready_lane_unnamed_builder_is_refused_at_claim(self):
        _db(self.db, [(
            "t_blank", "[AR] grade the packet", "Grade the packet.", "redcell", "ready",
        )])
        result, spawned, events = self._run("t_blank")
        self.assertFalse(spawned)
        self.assertEqual(self.spawns, [])
        self.assertEqual(len(result.review_admission_refused), 1)
        self.assertIn("no durable builder identifier", result.review_admission_refused[0][1])
        self.assertEqual(len(events), 1)

    # A cross-family pin proceeds to the claim (claim_task stub returns None -> claim_lost).
    def test_ready_lane_cross_family_pin_proceeds(self):
        _db(self.db, [(
            "t_ok", "[AR] grade the packet", "Grade the packet.", "redcell",
            "ready", "grok-4.7", "xai-oauth",
        )])
        con = sqlite3.connect(self.db)
        con.execute("INSERT INTO task_comments (task_id, author, body, created_at) "
                    "VALUES ('t_ok','orchestrator','BUILDER: deepseek',0)")
        con.commit()
        con.close()
        result, spawned, events = self._run("t_ok")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(events, [])
        self.assertEqual(self.claims, ["t_ok"])  # reached the claim, then lost the race

    # No regression: an ordinary ready card is not gated even with a same-family pin.
    def test_non_review_ready_card_is_not_gated(self):
        _db(self.db, [(
            "t_work", "Fix the widget", "Implement it.", "cc",
            "ready", "deepseek/deepseek-v4.1-flash-1017", "nous",
        )])
        result, spawned, events = self._run("t_work")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(events, [])
        self.assertEqual(self.claims, ["t_work"])

    # The refusal event is written ONCE per (task, reason), not every tick.
    def test_refusal_event_is_not_repeated(self):
        _db(self.db, [(
            "t_twice", "[AR] grade the packet", "Grade the packet.", "redcell", "ready",
        )])
        self._run("t_twice")
        _result, _spawned, events = self._run("t_twice")
        self.assertEqual([e["kind"] for e in events], ["review_admission_refused"])

    # AR finding 4 (fail-closed): a board read that raises must refuse, not spawn.
    def test_unreadable_task_row_is_refused(self):
        class _Boom:
            def execute(self, *a, **k):
                raise sqlite3.OperationalError("no such table: tasks")

        class _Gate:
            _REVIEWER_PROFILES = frozenset({"redcell"})  # the real gate's own set

            @staticmethod
            def review_claim_refusal(*a, **k):
                return None

        with mock.patch.object(self.mod, "_review_gate_module", lambda: _Gate):
            reason = self.mod._review_admission_refusal(_Boom(), "t_x", "redcell")
        self.assertIsNotNone(reason)
        self.assertIn("could not read the task row", reason)
        self.assertIn("no such table: tasks", reason)

    def test_review_lane_is_still_gated(self):
        _db(self.db, [(
            "t_revlane", "[AR] grade the packet", "Grade the packet.", "redcell",
            "review", "deepseek/deepseek-v4.1-flash-1017", "nous",
        )])
        con = sqlite3.connect(self.db)
        con.execute("INSERT INTO task_comments (task_id, author, body, created_at) "
                    "VALUES ('t_revlane','orchestrator','BUILDER: deepseek',0)")
        con.commit()
        con.close()
        result, spawned, _events = self._run("t_revlane", lane="review")
        self.assertFalse(spawned)
        self.assertEqual(len(result.review_admission_refused), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
