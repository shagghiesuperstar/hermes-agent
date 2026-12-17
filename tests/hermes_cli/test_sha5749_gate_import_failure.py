"""SHA-5749 AR finding F5: a PRESENT but unimportable review gate must not permit a review.

The dispatcher's gate loader (``hermes_cli/kanban_db_dispatch.py``) used to cache a bare
``None`` both when the gate file was ABSENT and when it failed to import. ``None`` means
"this host ships no gate" and admission then returns early, so a gate that exists but is
broken PERMITTED every review card -- the one case where failing open is not allowed.

These fixtures drive the real ``_dispatch_lane_task`` with:
  * a gate file that raises at import time  -> ordinary work spawns, review refused;
  * no gate file at all                     -> stock behaviour, nothing is refused.

RED on main: the two ``broken gate`` cells fail (the review card is claimed).
Run:
    python -m pytest tests/hermes_cli/test_sha5749_gate_import_failure.py -q
    # or point at another dispatcher build for the RED proof:
    KANBAN_DISPATCH_PATH=/tmp/main_dispatch.py python -m pytest ...
"""
from __future__ import annotations

import contextlib
import importlib.util
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))


def _load_dispatch(path: Path):
    spec = importlib.util.spec_from_file_location("sha5749_dispatch_f5_under_test", path)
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


class GateImportFailure(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = self.root / "kanban.db"
        self.dispatch_path = Path(
            os.environ.get("KANBAN_DISPATCH_PATH")
            or (REPO / "hermes_cli" / "kanban_db_dispatch.py")
        )
        dispatch_root = self.dispatch_path.resolve().parent.parent
        if str(dispatch_root) not in sys.path:
            sys.path.insert(0, str(dispatch_root))
        self.mod = _load_dispatch(self.dispatch_path)
        self.broken_gate = self.root / "broken_review_independence.py"
        self.broken_gate.write_text(
            '"""A gate file that exists and cannot be imported."""\n'
            "raise ImportError('family_guard is missing on this host')\n"
        )
        self.missing_gate = self.root / "no_such_gate.py"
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

    def _set_gate(self, path: Path):
        os.environ["RI_GATE_PATH"] = str(path)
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

    def test_broken_gate_does_not_stop_ordinary_work(self):
        self._set_gate(self.broken_gate)
        _db(self.db, [("t_work", "Fix the widget", "Implement it.", "cc", "ready")])
        result, _spawned, events = self._run("t_work")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(events, [])
        self.assertEqual(self.claims, ["t_work"])

    def test_broken_gate_refuses_a_review_card_and_names_the_import_error(self):
        self._set_gate(self.broken_gate)
        _db(
            self.db,
            [
                (
                    "t_rev",
                    "[AR] grade the packet",
                    "Grade the packet.",
                    "adversary",
                    "ready",
                    "grok-4.7",
                    "xai-oauth",
                )
            ],
        )
        result, spawned, events = self._run("t_rev")
        self.assertFalse(spawned)
        self.assertEqual(self.claims, [])
        self.assertEqual(len(result.review_admission_refused), 1)
        reason = result.review_admission_refused[0][1]
        self.assertIn(str(self.broken_gate), reason)
        self.assertIn("failed to import", reason)
        self.assertIn("ImportError", reason)
        self.assertEqual([e["kind"] for e in events], ["review_admission_refused"])

    def test_broken_gate_refuses_a_review_titled_card_on_a_worker_profile(self):
        self._set_gate(self.broken_gate)
        _db(self.db, [("t_rev2", "[AR] second-opinion on the patch", "Grade it.", "cc", "ready")])
        result, _spawned, _events = self._run("t_rev2")
        self.assertEqual(self.claims, [])
        self.assertEqual(len(result.review_admission_refused), 1)

    def test_broken_gate_refuses_every_reviewer_profile_the_gate_knows(self):
        """AR r8 finding 1: the fallback must not fork the gate's 8-profile set."""
        self._set_gate(self.broken_gate)
        profiles = (
            "redcell", "adversary", "reviewer", "critic",
            "verifier", "reverser", "slophammer", "meridian-warden",
        )
        _db(
            self.db,
            [(f"t_prof{i}", "Grade the packet", "Grade it.", p, "ready")
             for i, p in enumerate(profiles)],
        )
        for i, profile in enumerate(profiles):
            result, spawned, events = self._run(f"t_prof{i}")
            self.assertFalse(spawned, profile)
            self.assertEqual(self.claims, [], profile)
            self.assertEqual(len(result.review_admission_refused), 1, profile)
            self.assertEqual([e["kind"] for e in events], ["review_admission_refused"])

    def test_broken_gate_refuses_the_gates_review_title_shapes(self):
        """AR r8 finding 2a: AR: / RE-AR / AR-MM are review titles the r7 fallback admitted."""
        self._set_gate(self.broken_gate)
        titles = (
            "AR: grade the packet",
            "AR grade the packet",
            "RE-AR grade the packet",
            "AR-MM grade the packet",
            "AR-VERIFY the packet",
        )
        _db(
            self.db,
            [(f"t_title{i}", t, "Grade it.", "cc", "ready") for i, t in enumerate(titles)],
        )
        for i, title in enumerate(titles):
            result, spawned, events = self._run(f"t_title{i}")
            self.assertFalse(spawned, title)
            self.assertEqual(self.claims, [], title)
            self.assertEqual(len(result.review_admission_refused), 1, title)

    def test_broken_gate_does_not_refuse_ordinary_titles_mentioning_review(self):
        """AR r8 finding 2b: 'review' in an ordinary title is not a review card."""
        self._set_gate(self.broken_gate)
        titles = (
            "Fix the review widget",
            "[FIX] A review card can be grilled to a dead end: review-independence needs a BUILDER token",
            "Reviewed the Zoho stock sync",
        )
        _db(
            self.db,
            [(f"t_ordinary{i}", t, "Implement it.", "cc", "ready") for i, t in enumerate(titles)],
        )
        for i, title in enumerate(titles):
            result, spawned, events = self._run(f"t_ordinary{i}")
            self.assertEqual(result.review_admission_refused, [], title)
            self.assertEqual(events, [], title)
        self.assertEqual(len(self.claims), len(titles))

    def test_absent_gate_keeps_stock_behaviour_for_both_shapes(self):
        self._set_gate(self.missing_gate)
        _db(
            self.db,
            [
                ("t_work2", "Fix the widget", "Implement it.", "cc", "ready"),
                ("t_rev3", "[AR] grade the packet", "Grade it.", "adversary", "ready"),
            ],
        )
        result, _spawned, _events = self._run("t_work2")
        self.assertEqual(result.review_admission_refused, [])
        result, _spawned, _events = self._run("t_rev3")
        self.assertEqual(result.review_admission_refused, [])
        self.assertEqual(self.claims, ["t_work2", "t_rev3"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
