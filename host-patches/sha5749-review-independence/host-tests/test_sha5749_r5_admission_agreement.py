"""SHA-5749 r5: admission and verdict must agree, and a fallback chain must not be skipped.

D1  admission's builder set is the set the verdict refuses on, and a non-empty lineage gap
    is itself an admission refusal (unbound measured parent + a declared body token).
D2  a profile whose config exists but declares no default model still has its
    `fallback_providers` chain resolved against an explicit pin.

Run GREEN (r5 candidate):
    RI_MODULE_PATH=<r5>/candidate/review_independence.py \
      ~/.hermes/hermes-agent/venv/bin/python -m unittest test_sha5749_r5_admission_agreement -v

Run RED (r4 candidate or the live gate): the two RED cells fail; the controls pass on r4.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path.home() / ".hermes" / "scripts"))

from test_sha5749_review_independence import _allow, _db, ri  # noqa: E402

TITLE = "[AR] grade the packet"


class AdmissionAgreement(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.db = self.root / "kanban.db"
        self.profiles = self.root / "profiles"
        self.profiles.mkdir()
        self._patch = mock.patch.dict(
            os.environ,
            {
                "RI_STATE_DIR": str(self.state),
                "RI_BOARD_DBS": str(self.db),
                "RI_PROFILE_ROOT": str(self.profiles),
            },
            clear=False,
        )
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

    def _profile(self, name: str, body: str) -> None:
        path = self.profiles / name
        path.mkdir(parents=True, exist_ok=True)
        (path / "config.yaml").write_text(textwrap.dedent(body))

    def _claim(self, task_id, **kw):
        kw.setdefault("title", TITLE)
        kw.setdefault("body", "Grade the packet.")
        kw.setdefault("assignee", "redcell")
        return ri.review_claim_refusal(task_id, str(self.db), **kw)

    def _lineage(self, parent_body, child_body):
        _db(
            self.db,
            [
                ("t_build", "Implement the packet", parent_body, "cc"),
                ("t_rev", TITLE, child_body, "redcell", "ready"),
            ],
            runs=[
                (1, "t_build", "cc", json.dumps({"worker_session_id": "sess-build"}), 9, "completed"),
            ],
            links=[("t_build", "t_rev")],
        )

    _SERVED = {"sess-build": {("deepseek/deepseek-v4.1-flash-1017", "nous")}}

    # --- D1 ------------------------------------------------------------------------------
    def test_unbound_measured_parent_plus_body_token_is_refused(self):
        body = "Grade the packet.\nBUILDER: xai\nPR #4242"
        self._lineage("Write it. PR #9999", body)
        with self._serve(self._SERVED):
            fams, source, gap = ri.authoritative_builder_families("t_rev")
            same_family = self._claim(
                "t_rev", body=body,
                model="deepseek/deepseek-v4.1-flash-1017", provider="nous",
            )
            declared_pin = self._claim(
                "t_rev", body=body, model="grok-4.7", provider="xai-oauth",
            )
            forbidden = ri.forbidden_families("t_rev")
        # The shape the reviewer reproduced: declared fallback, non-empty gap.
        self.assertEqual((fams, source), ({"xai"}, "declared"))
        self.assertIn("does not name this artifact", gap)
        self.assertIsNotNone(same_family, "same-family pin on an unbound parent was admitted")
        self.assertIn("deepseek", same_family)
        self.assertIsNotNone(declared_pin, "a lineage gap must refuse regardless of the declared set")
        self.assertIn("does not name this artifact", declared_pin)
        # The verdict resolver is unchanged and already refuses both.
        self.assertTrue({"deepseek", "xai"} <= forbidden, forbidden)

    def test_bound_parent_still_refuses_same_family_and_admits_cross_family(self):
        body = "Grade the packet. PR #4242"
        self._lineage("Write it. PR #4242", body)
        with self._serve(self._SERVED):
            same_family = self._claim(
                "t_rev", body=body,
                model="deepseek/deepseek-v4.1-flash-1017", provider="nous",
            )
            cross_family = self._claim(
                "t_rev", body=body, model="grok-4.7", provider="xai-oauth",
            )
        self.assertIsNotNone(same_family)
        self.assertIn("deepseek", same_family)
        self.assertIsNone(cross_family, cross_family)

    def test_declaration_only_review_still_admits_cross_family(self):
        _db(
            self.db,
            [("t_decl", TITLE, "Grade.", "redcell")],
            comments=[("t_decl", "orchestrator", "BUILDER: deepseek")],
        )
        self.assertIsNone(
            self._claim("t_decl", body="Grade.", model="grok-4.7", provider="xai-oauth")
        )

    # --- D2 ------------------------------------------------------------------------------
    def _fb_card(self, task_id, assignee):
        _db(
            self.db,
            [(task_id, TITLE, "Grade.", assignee)],
            comments=[(task_id, "orchestrator", "BUILDER: deepseek")],
        )

    def test_fallback_chain_without_default_model_is_refused(self):
        self._profile(
            "revfbnone",
            """
            fallback_providers:
              - model: deepseek/deepseek-v4.1-flash-1017
                provider: nous
            """,
        )
        self._fb_card("t_fbn", "revfbnone")
        reason = self._claim(
            "t_fbn", body="Grade.", assignee="revfbnone",
            model="grok-4.7", provider="xai-oauth",
        )
        self.assertIsNotNone(reason, "a deepseek fallback was skipped for lack of a default model")
        self.assertIn("deepseek", reason)

    def test_unresolvable_fallback_without_default_model_is_refused(self):
        self._profile(
            "revfbjunk",
            """
            fallback_providers:
              - model: opaque-alias
                provider: nous
            """,
        )
        self._fb_card("t_fbj", "revfbjunk")
        reason = self._claim(
            "t_fbj", body="Grade.", assignee="revfbjunk",
            model="grok-4.7", provider="xai-oauth",
        )
        self.assertIsNotNone(reason)
        self.assertIn("fallback engine", reason)

    def test_fallback_chain_clear_of_builder_still_admits(self):
        self._profile(
            "revfbok",
            """
            fallback_providers:
              - model: gpt-6.1-sol
                provider: openai-codex
            """,
        )
        self._fb_card("t_fbo", "revfbok")
        self.assertIsNone(
            self._claim(
                "t_fbo", body="Grade.", assignee="revfbok",
                model="grok-4.7", provider="xai-oauth",
            )
        )

    def test_no_profile_config_with_explicit_pin_still_admits(self):
        self._fb_card("t_nocfg", "redcell")  # RI_PROFILE_ROOT holds no `redcell` profile
        self.assertIsNone(
            self._claim("t_nocfg", body="Grade.", model="grok-4.7", provider="xai-oauth")
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
