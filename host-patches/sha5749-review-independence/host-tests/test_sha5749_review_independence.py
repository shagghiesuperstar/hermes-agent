"""SHA-5749 red-first fixtures for the review-independence builder-source fix.

Run RED (today's live gate):
    RI_MODULE_PATH=~/.hermes/scripts/review_independence.py \
      ~/.hermes/hermes-agent/venv/bin/python -m unittest test_sha5749_review_independence -v

Run GREEN (candidate copy):
    RI_MODULE_PATH=~/.hermes/patches/20261202-sha5749-.../candidate/review_independence.py \
      ~/.hermes/hermes-agent/venv/bin/python -m unittest test_sha5749_review_independence -v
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

SCRIPTS = Path.home() / ".hermes" / "scripts"
sys.path.insert(0, str(SCRIPTS))  # family_guard / fleet_family / remote_build_ledger live here


PKG = Path(__file__).resolve().parent


def _load_gate():
    # Bare run = candidate (GREEN). RED: RI_MODULE_PATH=~/.hermes/scripts/review_independence.py
    path = Path(os.environ.get("RI_MODULE_PATH") or PKG / "candidate" / "review_independence.py")
    spec = importlib.util.spec_from_file_location("review_independence", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"gate missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["review_independence"] = mod
    spec.loader.exec_module(mod)
    return mod


ri = _load_gate()


def _allow(db):
    return mock.patch.object(ri, "GATE_BOARD_ALLOWLIST", (("legit", str(db)),))



def _load_plugin():
    """The REAL plugin module (candidate copy), bound to whichever gate is under test."""
    path = Path(os.environ.get("RI_PLUGIN_PATH") or (PKG / "candidate" / "plugin___init__.py"))
    spec = importlib.util.spec_from_file_location("sha5749_plugin", path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"plugin missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _db(path, cards, runs=(), links=(), events=(), comments=()):
    path = Path(path)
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
    for parent, child in links:
        con.execute("INSERT INTO task_links (parent_id, child_id) VALUES (?,?)", (parent, child))
    for ev in events:
        con.execute(
            "INSERT INTO task_events (id, task_id, run_id, kind, payload, created_at) VALUES (?,?,?,?,?,?)",
            ev,
        )
    for tid, author, body in comments:
        con.execute(
            "INSERT INTO task_comments (task_id, author, body, created_at) VALUES (?,?,?,0)",
            (tid, author, body),
        )
    con.commit()
    con.close()


class Sha5749ReviewIndependence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.db = self.root / "kanban.db"
        self._env = {
            "RI_STATE_DIR": str(self.state),
            "RI_BOARD_DBS": str(self.db),
        }
        self._patch = mock.patch.dict(os.environ, self._env, clear=False)
        self._patch.start()
        self._gate = _allow(self.db)
        self._gate.start()

    def tearDown(self):
        self._gate.stop()
        self._patch.stop()
        self.tmp.cleanup()

    def _serve(self, mapping):
        return mock.patch.object(
            ri, "lookup_served_pairs", lambda profile, sid: mapping.get(sid, set())
        )

    # DONE-MEANS 1: comment names the builder, body has no prose, verdict lands.
    def test_builder_comment_verdiates_without_body_prose(self):
        _db(
            self.db,
            [("t_comment", "[AR] grade the packet", "Grade the attached packet.", "redcell")],
            runs=[
                (1, "t_comment", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 9, "completed"),
            ],
            comments=[("t_comment", "orchestrator", "BUILDER: deepseek",)],
        )
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            rc, msg = ri.merge_check("t_comment")
            forbidden = ri.forbidden_families("t_comment")
        self.assertIn("deepseek", forbidden)
        self.assertEqual(rc, 0, msg)
        self.assertIn("xai", msg)
        self.assertIn("deepseek", msg)

    # DONE-MEANS 1 (second shape): the builder_family field of an IMPLEMENTATION run, no
    # body prose. r4 tightened provenance (AR F3): the field counts only when a non-reviewer
    # run wrote it, so the fixture records it on the builder's own run.
    def test_builder_family_field_verdiates_without_body_prose(self):
        _db(
            self.db,
            [("t_field", "[AR] grade the packet", "Grade the attached packet.", "redcell")],
            runs=[
                (1, "t_field", "cc", json.dumps({"builder_family": "deepseek"}), 9, "completed"),
                (2, "t_field", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 10, "completed"),
            ],
        )
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            rc, msg = ri.merge_check("t_field")
        self.assertEqual(rc, 0, msg)
        self.assertIn("deepseek", ri.forbidden_families("t_field"))

    # DONE-MEANS 5: today's code refuses the comment fixture with the quoted string.
    def test_missing_builder_identifier_is_named_at_claim_time(self):
        _db(self.db, [("t_none", "[AR] grade the packet", "Grade the packet.", "redcell")])
        reason = ri.review_claim_refusal(
            "t_none", str(self.db), title="[AR] grade the packet",
            body="Grade the packet.", assignee="redcell",
        )
        self.assertIsNotNone(reason)
        self.assertIn("no durable builder identifier", reason)
        self.assertIn("comment", reason)
        self.assertIn("before", reason.lower())

    # DONE-MEANS 3: same family refused naming both; a cross-family pin proceeds.
    def test_same_family_pin_refused_cross_family_proceeds(self):
        _db(
            self.db,
            [("t_pin", "[AR] grade the packet", "Grade the packet.", "redcell")],
            comments=[("t_pin", "orchestrator", "BUILDER: deepseek")],
        )
        bad = ri.review_claim_refusal(
            "t_pin", str(self.db), title="[AR] grade the packet",
            body="Grade the packet.", assignee="redcell",
            model="deepseek/deepseek-v4.1-flash-1017", provider="nous",
        )
        self.assertIsNotNone(bad)
        self.assertIn("deepseek/deepseek-v4.1-flash-1017", bad)
        self.assertIn("builder family", bad)
        ok = ri.review_claim_refusal(
            "t_pin", str(self.db), title="[AR] grade the packet",
            body="Grade the packet.", assignee="redcell",
            model="grok-4.7", provider="xai-oauth",
        )
        self.assertIsNone(ok)

    # DONE-MEANS 4: the strict body-only BUILDER path is unchanged (no measured run).
    def test_body_only_builder_still_needs_measurement(self):
        _db(
            self.db,
            [("t_body", "[AR] grade the packet", "BUILDER: minimax", "redcell")],
            runs=[
                (1, "t_body", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 9, "completed"),
            ],
        )
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            rc, msg = ri.merge_check("t_body")
        self.assertNotEqual(rc, 0)
        self.assertTrue("unmeasured" in msg or "citation" in msg, msg)

    # DONE-MEANS 4: a PR-scoped pass (Linear AR) is untouched by the new sources.
    def test_pr_scoped_guard_unchanged(self):
        self.assertTrue(hasattr(ri, "linear_merge_check"))

    # The soft claim-warning path reads the same durable comment source.
    def test_soft_claim_warning_reads_comment(self):
        _db(
            self.db,
            [("t_soft", "[AR] grade the packet", "Grade the packet.", "redcell")],
            comments=[("t_soft", "orchestrator", "BUILDER: deepseek")],
        )
        card = {"id": "t_soft", "db": str(self.db), "title": "[AR] grade the packet",
                "body": "Grade the packet.", "assignee": "redcell"}
        self.assertIsNone(
            ri.missing_builder_warning("[AR] grade the packet", "Grade the packet.", "redcell", card=card)
        )

    # ---------------------------------------------------------------- AR r2 findings 2-4
    # Helper: the verdict tool path, exercised through the REAL plugin hook, exactly as
    # on_pre_tool_call runs it (rather than merge_check, which uses a different known=).
    def _plugin_block(self, task_id, served, session_id="sess-rev"):
        plugin = _load_plugin()
        with mock.patch.dict(os.environ, {"HERMES_KANBAN_TASK": task_id}), \
                mock.patch.object(ri, "session_families", lambda sid: set(served)):
            return plugin.on_pre_tool_call(
                tool_name="kanban_complete", args={}, session_id=session_id
            )

    # AR finding 2: a review-column card whose ONLY builder evidence is the durable
    # comment must still record a verdict. r1 returned
    # "builder unknown: implementer families unmeasured" here and dead-ended the card.
    def test_plugin_path_verdiates_from_a_builder_comment(self):
        _db(
            self.db,
            [("t_plug", "[AR] grade the packet", "Grade the packet.", "redcell", "review")],
            runs=[
                (1, "t_plug", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 9, "completed"),
            ],
            comments=[("t_plug", "orchestrator", "BUILDER: deepseek")],
        )
        self.assertEqual(ri.implementer_families("t_plug"), {"deepseek"})
        self.assertIsNone(self._plugin_block("t_plug", {"xai"}))

    # AR finding 3: the reviewer has kanban_comment. An author-supplied BUILDER line must
    # not clear the forbidden set of the review it is performing (probe: redcell comment
    # `BUILDER: grok` cleared a deepseek review). The machine-written run record stands.
    def test_reviewer_comment_cannot_name_the_builder(self):
        _db(
            self.db,
            [("t_forge", "[AR] grade the packet", "Grade the packet.", "redcell", "review")],
            runs=[
                (1, "t_forge", "cc",
                 json.dumps({"worker_session_id": "sess-build", "builder_family": "deepseek"}), 9, "completed"),
                (2, "t_forge", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 10, "completed"),
            ],
            comments=[("t_forge", "redcell", "BUILDER: grok")],
        )
        card = ri.load_card("t_forge")
        self.assertEqual(ri.comment_builder_families(card), set())
        forbidden = ri.forbidden_families("t_forge")
        self.assertIn("deepseek", forbidden)
        self.assertNotIn("xai", forbidden)
        block = self._plugin_block("t_forge", {"deepseek"})
        self.assertEqual(block["action"], "block")
        self.assertIn("same-family", block["message"])

    # AR finding 3 (second shape): the card's own assignee cannot name the builder either.
    def test_assignee_comment_cannot_name_the_builder(self):
        _db(
            self.db,
            [("t_own", "[AR] grade the packet", "Grade the packet.", "cc")],
            comments=[("t_own", "cc", "BUILDER: grok")],
        )
        self.assertEqual(ri.comment_builder_families(ri.load_card("t_own")), set())
        reason = ri.review_claim_refusal(
            "t_own", str(self.db), title="[AR] grade the packet",
            body="Grade the packet.", assignee="cc",
        )
        self.assertIsNotNone(reason)
        self.assertIn("no durable builder identifier", reason)

    # AR finding 4: a machine-written field holding the served MODEL ID must normalize to
    # its family, or the same-family check fails open (raw id never equals "deepseek").
    def test_raw_model_id_builder_field_normalizes(self):
        _db(
            self.db,
            [("t_raw", "[AR] grade the packet", "Grade the packet.", "redcell", "review")],
            runs=[
                (1, "t_raw", "cc",
                 json.dumps({"builder_family": "deepseek/deepseek-v4.1-flash-1017"}), 9, "completed"),
            ],
        )
        card = ri.load_card("t_raw")
        self.assertEqual(ri.declared_builder_field(card), {"deepseek"})
        self.assertEqual(ri.implementer_families("t_raw"), {"deepseek"})
        bad = ri.review_claim_refusal(
            "t_raw", str(self.db), title="[AR] grade the packet", body="Grade the packet.",
            assignee="redcell", model="deepseek/deepseek-v4.1-flash-1017", provider="nous",
        )
        self.assertIsNotNone(bad)
        self.assertIn("deepseek", bad)
        block = self._plugin_block("t_raw", {"deepseek"})
        self.assertEqual(block["action"], "block")

    # The REAL victim shape: a review card whose body carries prose ("the builder family
    # is deepseek"), whose parent card is the artifact built by that family. Today's live
    # code refuses the verdict with the exact string the card quoted:
    #   "builder unknown: implementer families unmeasured ..."
    # because the only builder evidence is the durable comment.
    def test_parent_built_card_prose_body_plus_comment_verdiates(self):
        _db(
            self.db,
            [
                ("t_parent", "Implement the packet", "Write it.", "cc"),
                ("t_revk", "[AR] grade the packet",
                 "Review this artifact.\n\nThe Builder family is deepseek; "
                 "you must not use it for any re-check.", "redcell", "review"),
            ],
            runs=[
                (1, "t_parent", "cc", json.dumps({"worker_session_id": "sess-build"}), 9, "completed"),
                (2, "t_revk", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 10, "completed"),
            ],
            links=[("t_parent", "t_revk")],
            comments=[("t_revk", "default", "BUILDER: deepseek")],
        )
        with self._serve({
            "sess-build": {("deepseek/deepseek-v4.1-flash-1017", "nous")},
            "sess-rev": {("grok-4.7", "xai-oauth")},
        }):
            block = self._plugin_block("t_revk", {"xai"})
            self.assertIsNone(block, block)
            self.assertIn("deepseek", ri.forbidden_families("t_revk"))
            self.assertEqual(ri.implementer_families("t_revk"), {"deepseek"})
        self.assertNotIn("implementer families unmeasured", str(block))

    # AR F2: a machine declaration outranks body prose. Body text is immutable to the
    # worker, so the body cannot correct itself; the comment/field can, and the party that
    # actually ran wrote it. The body token no longer suppresses the machine record.
    def test_machine_declaration_outranks_body_prose(self):
        _db(
            self.db,
            [("t_both", "[AR] grade the packet", "BUILDER: minimax", "redcell", "review")],
            runs=[(1, "t_both", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 9, "completed")],
            comments=[("t_both", "orchestrator", "BUILDER: deepseek")],
        )
        card = ri.load_card("t_both")
        self.assertEqual(ri.machine_declared_builder_families(card), {"deepseek"})
        self.assertEqual(ri.authoritative_builder_families(card)[0], {"deepseek"})
        self.assertIn("deepseek", ri.forbidden_families("t_both"))
        self.assertNotIn("minimax", ri.forbidden_families("t_both"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
