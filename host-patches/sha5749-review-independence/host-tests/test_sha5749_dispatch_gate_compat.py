"""SHA-5749 r3, AR finding 2: a gate that cannot answer must not stop ordinary work.

Measured on r2: `_review_admission_refusal` loaded the LIVE gate, called
`gate.review_claim_refusal`, the live gate does not export that name, the AttributeError
was caught, and the helper returned a refusal string BEFORE looking at the card. The
caller treats any string as "do not spawn" on every lane, so installing the dispatcher
unit alone stopped dispatch for ordinary ready cards.

These fixtures drive the REAL `_dispatch_lane_task` with:
  * the candidate dispatcher (the artifact under test), and
  * the LIVE gate (no `review_claim_refusal`) -- the exact pair that broke.

RED  (r2 dispatcher): every test here fails; the ordinary card is refused, spawns == [].
GREEN(r3 dispatcher): the ordinary card spawns; only a review card is refused, and the
reason names the gate path and the reapply entry that installs the gate half.

Run:
    KANBAN_DISPATCH_PATH=<candidate> ~/.hermes/hermes-agent/venv/bin/python \\
      -m unittest test_sha5749_dispatch_gate_compat -v
"""
from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path.home() / ".hermes" / "scripts"
REPO = Path.home() / ".hermes" / "hermes-agent"
PKG = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(REPO))

LIVE_GATE = SCRIPTS / "review_independence.py"


def _load_dispatch(path: Path):
    spec = importlib.util.spec_from_file_location("sha5749_dispatch_compat_under_test", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"dispatch missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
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


OLD_GATE_SRC = textwrap.dedent(
    '''
    """Stand-in for the pre-SHA-5749 gate: predicates only, no review_claim_refusal."""
    _REVIEWER_PROFILES = frozenset({"redcell", "adversary", "reviewer", "critic"})


    def is_review_title(title):
        return bool(title) and ("[ar]" in title.lower() or "review" in title.lower())
    '''
)


class Sha5749GateCompat(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "kanban.db"
        self.dispatch_path = Path(
            os.environ.get("KANBAN_DISPATCH_PATH")
            or (PKG / "candidate" / "kanban_db_dispatch.py")
        )
        dispatch_root = self.dispatch_path.resolve().parent.parent
        if str(dispatch_root) not in sys.path:
            sys.path.insert(0, str(dispatch_root))
        self.old_gate = self.root / "old_review_independence.py"
        self.old_gate.write_text(OLD_GATE_SRC)
        self._set_gate(self.old_gate)
        # The dispatcher under test must import ITS OWN hermes_cli package: the live install
        # and a replayed worktree can be on different revisions (a module the worktree has
        # and the live tree does not is exactly the drift this suite exists to catch).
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

    def _set_gate(self, path: Path):
        os.environ["RI_GATE_PATH"] = str(path)
        if hasattr(self, "mod"):
            self.mod._REVIEW_GATE = self.mod._UNSET

    def _run(self, task_id, lane="ready"):
        con = sqlite3.connect(self.db)
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT id, assignee FROM tasks WHERE id=?", (task_id,)).fetchone()
        result = self.mod.DispatchResult()
        stats = self.mod._dispatch_lane_task(
            con,
            row,
            row["assignee"],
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
        events = con.execute(
            "SELECT kind, payload FROM task_events WHERE task_id=? ORDER BY id", (task_id,)
        ).fetchall()
        con.close()
        return result, stats, [dict(e) for e in events]

    # AR finding 2, the exact pair: candidate dispatcher + gate with no review_claim_refusal.
    def test_old_gate_does_not_refuse_an_ordinary_ready_card(self):
        _db(self.db, [(
            "t_work", "Fix the widget", "Implement it.", "cc",
            "ready", "deepseek/deepseek-v4.1-flash-1017", "nous",
        )])
        result, spawned, events = self._run("t_work")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(events, [])
        self.assertEqual(self.claims, ["t_work"])
        self.assertEqual(self.spawns, [])

    def test_old_gate_refuses_a_review_card_and_names_the_gate_path(self):
        _db(self.db, [(
            "t_rev", "[AR] grade the packet", "Grade the packet.", "redcell",
            "ready", "grok-4.7", "xai-oauth",
        )])
        result, spawned, events = self._run("t_rev")
        self.assertFalse(spawned)
        self.assertEqual(self.claims, [])
        self.assertEqual(len(result.review_admission_refused), 1)
        reason = result.review_admission_refused[0][1]
        self.assertIn("predates SHA-5749", reason)
        self.assertIn(str(self.old_gate), reason)
        self.assertIn("sha5749-dispatch-review-admission", reason)
        self.assertEqual([e["kind"] for e in events], ["review_admission_refused"])

    def test_raising_gate_does_not_refuse_an_ordinary_card(self):
        boom = self.root / "boom_gate.py"
        boom.write_text(
            "def review_claim_refusal(*a, **k):\n"
            "    raise RuntimeError('gate bug')\n"
            "\n\n"
            "def is_review_title(title):\n"
            "    return False\n"
        )
        self._set_gate(boom)
        _db(self.db, [("t_work2", "Fix the widget", "Implement it.", "cc", "ready")])
        result, _spawned, _events = self._run("t_work2")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(self.claims, ["t_work2"])

    # The measured regression itself: the LIVE gate on this host has no
    # review_claim_refusal. Ordinary work must still dispatch.
    @unittest.skipUnless(LIVE_GATE.exists(), "no live gate on this host")
    def test_live_gate_does_not_stop_ordinary_dispatch(self):
        self._set_gate(LIVE_GATE)
        _db(self.db, [("t_work3", "Fix the widget", "Implement it.", "cc", "ready")])
        result, _spawned, _events = self._run("t_work3")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(self.claims, ["t_work3"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
