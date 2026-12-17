"""SHA-5749 r6: admission and the verdict plugin share ONE refusal set, and a bound measured
parent counts as a known implementer.

F1  admission refuses every family the verdict refuses on (card_text_forbidden included), so a
    text-forbidden pin is never admitted and then blocked by the plugin.
F2  a legal cross-family review of a bound, measured parent can file: the plugin treats a
    measured, gap-free lineage as a known implementer. A body `BUILDER:` line alone does not.

The REAL plugin (RI_PLUGIN_PATH, default candidate/plugin___init__.py) is loaded against the
gate under test (RI_MODULE_PATH, default candidate/review_independence.py).

GREEN: run bare (candidate).  RED: point both env vars at the r5 candidate, or the gate at live.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path.home() / ".hermes" / "scripts"))

from test_sha5749_review_independence import _allow, _db, _load_plugin, ri  # noqa: E402

TITLE = "[AR] grade the packet"
DEEPSEEK = ("deepseek/deepseek-v4.1-flash-1017", "nous")
OPENAI = ("gpt-6.1-sol", "openai-codex")
ANTHROPIC = ("claude-sonnet-5-5", "anthropic")
FORBID_BODY = "Grade the packet. PR #4242\nFORBIDDEN FAMILIES: deepseek, anthropic\n"
NEITHER_BODY = "Grade the packet. PR #4242\nThe reviewer must be neither deepseek nor anthropic.\n"
PLAIN_BODY = "Grade the packet. PR #4242\n"
SERVED = {"sess-build": {("grok-4.7", "xai-oauth")}}


class SharedRefusal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "state").mkdir()
        (self.root / "profiles").mkdir()
        self.db = self.root / "kanban.db"
        self._env = mock.patch.dict(
            os.environ,
            {
                "RI_STATE_DIR": str(self.root / "state"),
                "RI_BOARD_DBS": str(self.db),
                "RI_PROFILE_ROOT": str(self.root / "profiles"),
            },
            clear=False,
        )
        self._env.start()
        self._gate = _allow(self.db)
        self._gate.start()
        self._srv = mock.patch.object(
            ri, "lookup_served_pairs", lambda profile, sid: SERVED.get(sid, set())
        )
        self._srv.start()

    def tearDown(self):
        self._srv.stop()
        self._gate.stop()
        self._env.stop()
        self.tmp.cleanup()

    # --- fixtures --------------------------------------------------------------------
    def _bound(self, body, comments=(), status="review"):
        _db(
            self.db,
            [
                ("t_build", "Implement the packet", "Write it. PR #4242", "cc", "done"),
                ("t_rev", TITLE, body, "redcell", status),
            ],
            runs=[(1, "t_build", "cc", json.dumps({"worker_session_id": "sess-build"}), 9, "completed")],
            links=[("t_build", "t_rev")],
            comments=list(comments),
        )

    def _claim(self, body, pin, task_id="t_rev", title=TITLE, assignee="redcell"):
        return ri.review_claim_refusal(
            task_id, str(self.db), title=title, body=body, assignee=assignee,
            model=pin[0], provider=pin[1],
        )

    def _plugin(self, pin, task_id="t_rev"):
        """The real plugin on_pre_tool_call for a reviewer session served `pin`."""
        fam = {ri.provider_family(*pin)} - {None}
        plugin = _load_plugin()
        with mock.patch.dict(os.environ, {"HERMES_KANBAN_TASK": task_id}), \
                mock.patch.object(ri, "session_families", lambda sid: set(fam)):
            return plugin.on_pre_tool_call(
                tool_name="kanban_complete", args={}, session_id="sess-reviewer"
            )

    def _assert_sets_equal(self, task_id="t_rev"):
        admitted, _gap = ri.admission_builder_families(task_id)
        forbidden = ri.forbidden_families(task_id)
        self.assertEqual(set(admitted), set(forbidden), "admission set != verdict set")
        return set(forbidden)

    # --- Finding 1: text-forbidden family ---------------------------------------------
    def test_f1_text_forbid_pin_deepseek_refused_by_admission_and_plugin(self):
        self._bound(FORBID_BODY, comments=[("t_rev", "cc", "BUILDER: xai\n")])
        with self.subTest("sets"):
            fams = self._assert_sets_equal()
            self.assertTrue({"xai", "deepseek", "anthropic"} <= fams, fams)
        adm = self._claim(FORBID_BODY, DEEPSEEK)
        self.assertIsNotNone(adm, "text-forbidden deepseek pin was admitted")
        self.assertIn("deepseek", adm)
        block = self._plugin(DEEPSEEK)
        self.assertIsNotNone(block)
        self.assertIn("same-family", block["message"])

    def test_f1_text_forbid_pin_openai_admitted_and_plugin_files(self):
        self._bound(FORBID_BODY, comments=[("t_rev", "cc", "BUILDER: xai\n")])
        self.assertIsNone(self._claim(FORBID_BODY, OPENAI))
        self.assertIsNone(self._plugin(OPENAI), "admit-then-block: plugin refused an admitted pin")

    def test_f1_neither_line_pin_anthropic_refused_by_admission_and_plugin(self):
        self._bound(NEITHER_BODY, comments=[("t_rev", "cc", "BUILDER: xai\n")])
        fams = self._assert_sets_equal()
        self.assertIn("anthropic", fams)
        adm = self._claim(NEITHER_BODY, ANTHROPIC)
        self.assertIsNotNone(adm, "neither-line anthropic pin was admitted")
        self.assertIn("anthropic", adm)
        block = self._plugin(ANTHROPIC)
        self.assertIsNotNone(block)
        self.assertIn("same-family", block["message"])

    def test_f1_ordinary_card_with_forbid_line_is_not_stopped(self):
        _db(
            self.db,
            [("t_ord", "Ship the packet", "Do the work.\nFORBIDDEN FAMILIES: deepseek\n", "cc", "ready")],
        )
        self.assertIsNone(
            self._claim("Do the work.\nFORBIDDEN FAMILIES: deepseek\n", DEEPSEEK,
                        task_id="t_ord", title="Ship the packet", assignee="cc")
        )

    def test_f1_card_with_no_builder_signal_still_has_no_durable_builder(self):
        # Empty-identity refusal is unchanged: no parent, no declaration, no body signal.
        _db(self.db, [("t_lone", TITLE, "Grade.", "redcell", "ready")])
        adm = self._claim("Grade.", OPENAI, task_id="t_lone")
        self.assertIsNotNone(adm)
        self.assertIn("no durable builder identifier", adm)

    # --- Finding 2: bound measured parent is a known implementer ------------------------
    def test_f2_bound_parent_no_declaration_pin_openai_admitted_and_files(self):
        self._bound(PLAIN_BODY)
        self.assertIsNone(self._claim(PLAIN_BODY, OPENAI))
        self.assertIsNone(self._plugin(OPENAI), "legal cross-family review cannot file")

    def test_f2_bound_parent_no_declaration_pin_deepseek_not_overrefused(self):
        self._bound(PLAIN_BODY)
        self.assertIsNone(self._claim(PLAIN_BODY, DEEPSEEK))
        self.assertIsNone(self._plugin(DEEPSEEK), "cross-family deepseek over-refused")

    def test_f2_bound_parent_plus_body_builder_line_pin_openai_admitted_and_files(self):
        body = PLAIN_BODY + "BUILDER: xai\n"
        self._bound(body)
        self.assertIsNone(self._claim(body, OPENAI))
        self.assertIsNone(self._plugin(OPENAI))

    def test_f2_body_builder_line_alone_does_not_clear_unmeasured_implementer(self):
        body = "Grade the packet.\nBUILDER: xai\nPR #4242\n"
        _db(self.db, [("t_rev", TITLE, body, "redcell", "review")])
        block = self._plugin(OPENAI)
        self.assertIsNotNone(block, "a body line cleared implementer_known")
        self.assertIn("implementer families unmeasured", block["message"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
