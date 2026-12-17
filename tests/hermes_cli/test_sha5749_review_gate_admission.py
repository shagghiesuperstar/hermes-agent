"""SHA-5749: dispatch admission must refuse a review card that cannot record a verdict.

The measured contract (board ``bank-readiness``, card ``t_b07760c3``): a review card whose
builder lives only in immutable body prose cannot be verdicted at all, because no worker can
edit ``tasks.body``; and the same card was dispatched onto the builder's own family. Both
failures are decided BEFORE any review work, at admission.

These fixtures run the REAL dispatcher against the REAL gate that ships beside this test
(``host-patches/sha5749-review-independence/review_independence.py``), with a temp board and
a temp gate state dir. They are hermetic: no host board, profile or state is read or written.

RED on main: ``_review_admission_refusal`` does not exist -> AttributeError.

Run:
    python -m pytest tests/hermes_cli/test_sha5749_review_gate_admission.py -q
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

REPO = Path(__file__).resolve().parents[2]
GATE = REPO / "host-patches" / "sha5749-review-independence" / "review_independence.py"
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def _load_dispatch(path: Path):
    spec = importlib.util.spec_from_file_location("sha5749_dispatch_admission_under_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"dispatch missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_gate(path: Path):
    spec = importlib.util.spec_from_file_location("sha5749_gate_under_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"gate missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _db(path: Path, cards, runs=(), comments=()):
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
    for cid, title, body, assignee, model, provider in cards:
        con.execute(
            "INSERT INTO tasks (id,title,body,assignee,status,model_override,provider_override) "
            "VALUES (?,?,?,?,'review',?,?)",
            (cid, title, body, assignee, model, provider),
        )
    for rid, tid, profile, meta, ended, outcome in runs:
        con.execute(
            "INSERT INTO task_runs (id,task_id,profile,metadata,ended_at,outcome) "
            "VALUES (?,?,?,?,?,?)",
            (rid, tid, profile, meta, ended, outcome),
        )
    for tid, author, body in comments:
        con.execute(
            "INSERT INTO task_comments (task_id,author,body,created_at) VALUES (?,?,?,0)",
            (tid, author, body),
        )
    con.commit()
    con.close()


@contextlib.contextmanager
def _plain_txn(conn, **_kw):
    yield conn


class ReviewGateAdmission(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "kanban.db"
        state = self.root / "state"
        state.mkdir()
        os.environ["RI_STATE_DIR"] = str(state)
        os.environ["RI_BOARD_DBS"] = str(self.db)
        os.environ["RI_GATE_PATH"] = str(GATE)
        self.dispatch_path = Path(
            os.environ.get("KANBAN_DISPATCH_PATH")
            or (REPO / "hermes_cli" / "kanban_db_dispatch.py")
        )
        dispatch_root = self.dispatch_path.resolve().parent.parent
        if str(dispatch_root) not in sys.path:
            sys.path.insert(0, str(dispatch_root))
        self.mod = _load_dispatch(self.dispatch_path)
        self.mod._REVIEW_GATE = self.mod._UNSET
        self.gate = _load_gate(GATE)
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
                self.mod._kb,
                "claim_task",
                lambda conn, tid, *a, **k: (self.claims.append(tid), None)[1],
            ),
            mock.patch.object(
                self.mod._kb,
                "claim_review_task",
                lambda conn, tid, *a, **k: (self.claims.append(tid), None)[1],
            ),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        self.tmp.cleanup()

    def _refusal(self, task_id, assignee):
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        try:
            return self.mod._review_admission_refusal(con, task_id, assignee, board=None)
        finally:
            con.close()

    def _run(self, task_id, assignee="adversary"):
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT id, assignee FROM tasks WHERE id=?", (task_id,)).fetchone()
        result = self.mod.DispatchResult()
        self.mod._dispatch_lane_task(
            con,
            row,
            row["assignee"],
            result,
            lane="review",
            dry_run=False,
            ttl_seconds=None,
            board=None,
            failure_limit=2,
            spawn_fn=lambda *a, **k: (self.spawns.append(a), 1)[1],
            per_profile_cap=None,
            per_profile_running={},
        )
        events = con.execute(
            "SELECT kind, payload FROM task_events WHERE task_id=? ORDER BY id", (task_id,)
        ).fetchall()
        con.close()
        return result, [dict(e) for e in events]

    def test_builder_comment_admits_and_the_gate_records_the_family(self):
        """DONE-MEANS 1: a durable comment is enough; no body prose is required."""
        _db(
            self.db,
            [("t_comment", "[AR] grade the packet", "Grade the packet.", "adversary",
              "grok-4.7", "xai-oauth")],
            comments=[("t_comment", "cc", "BUILDER: deepseek")],
        )
        self.assertIsNone(self._refusal("t_comment", "adversary"))
        # The same family map the verdict side reads: the builder is now named.
        self.assertIn("deepseek", self.gate.forbidden_families("t_comment"))

    def test_builder_run_metadata_field_admits(self):
        """DONE-MEANS 1 (field variant): a machine-written run field is durable too."""
        _db(
            self.db,
            [("t_field", "[AR] grade the packet", "Grade the packet.", "adversary",
              "gpt-6.1-sol", "openai-codex")],
            runs=[(1, "t_field", "cc", json.dumps({"builder_family": "deepseek"}), 100, "success")],
        )
        self.assertIsNone(self._refusal("t_field", "adversary"))

    def test_unnamed_builder_blocks_at_claim_with_a_named_reason(self):
        """DONE-MEANS 2: refused before any review work, not after it."""
        _db(
            self.db,
            [("t_none", "[AR] grade the packet", "Grade the packet.", "adversary", None, None)],
        )
        reason = self._refusal("t_none", "adversary")
        self.assertIsNotNone(reason)
        self.assertIn("no durable builder identifier", reason)
        self.assertIn("BUILDER: <family>", reason)
        result, events = self._run("t_none")
        self.assertEqual(self.spawns, [])
        self.assertEqual(self.claims, [])
        self.assertEqual(len(result.review_admission_refused), 1)
        self.assertEqual([e["kind"] for e in events], ["review_admission_refused"])

    def test_same_family_pin_refused_naming_pin_and_builder(self):
        """DONE-MEANS 3: the builder's own family cannot review its artifact."""
        _db(
            self.db,
            [("t_pin", "[AR] grade the packet", "Grade the packet.", "adversary",
              "deepseek/deepseek-v4.1-flash-1017", "nous")],
            comments=[("t_pin", "cc", "BUILDER: deepseek")],
        )
        reason = self._refusal("t_pin", "adversary")
        self.assertIsNotNone(reason)
        self.assertIn("deepseek/deepseek-v4.1-flash-1017", reason)
        self.assertIn("builder family", reason)

    def test_cross_family_pin_proceeds(self):
        """DONE-MEANS 3 (control): a different family is admitted."""
        _db(
            self.db,
            [("t_ok", "[AR] grade the packet", "Grade the packet.", "adversary",
              "grok-4.7", "xai-oauth")],
            comments=[("t_ok", "cc", "BUILDER: deepseek")],
        )
        self.assertIsNone(self._refusal("t_ok", "adversary"))

    def test_ordinary_work_is_never_refused(self):
        """DONE-MEANS 4: this hook cannot stop a non-review card, same pin or not."""
        _db(
            self.db,
            [("t_work", "Fix the Zoho negative stock", "Implement it.", "cc",
              "deepseek/deepseek-v4.1-flash-1017", "nous")],
        )
        self.assertIsNone(self._refusal("t_work", "cc"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
