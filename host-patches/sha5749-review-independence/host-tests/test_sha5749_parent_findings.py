"""SHA-5749 r4: one regression per finding in the parent AR verdict (t_da6916e8).

Each test reproduces a probe from `probes.txt` / `probes.py` and asserts the r4 answer.
The parent's probes are reproduced in order, plus the controls the card requires
(a legal cross-family review and ordinary work must still proceed).

Run GREEN (candidate gate):
    RI_MODULE_PATH=<candidate>/review_independence.py \
      ~/.hermes/hermes-agent/venv/bin/python -m unittest test_sha5749_parent_findings -v

Run RED (live gate): every assertion that expects a refusal fails, because the live gate
has no `review_claim_refusal` and no authoritative resolver.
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


class ParentFindingProbes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.state.mkdir()
        self.db = self.root / "kanban.db"
        self.profiles = self.root / "profiles"
        self.profiles.mkdir()
        self._env = {
            "RI_STATE_DIR": str(self.state),
            "RI_BOARD_DBS": str(self.db),
            "RI_PROFILE_ROOT": str(self.profiles),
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

    def _profile(self, name: str, body: str) -> Path:
        path = self.profiles / name
        path.mkdir(parents=True, exist_ok=True)
        (path / "config.yaml").write_text(textwrap.dedent(body))
        return path

    def _claim(self, task_id, **kw):
        kw.setdefault("title", "[AR] grade the packet")
        kw.setdefault("body", "Grade the packet.")
        kw.setdefault("assignee", "redcell")
        return ri.review_claim_refusal(task_id, str(self.db), **kw)

    def _measured_parent_fixture(self, child_body="Grade the packet. PR #4242"):
        """AR probe 1/2: the builder is measured on a bound parent, not declared.

        The parent must POSITIVELY name the review card's artifact (names_same_artifact),
        so both cards carry the same PR number -- that is the live shape (t_3fc5ca10).
        """
        _db(
            self.db,
            [
                ("t_build", "Implement the packet", "Write it. PR #4242", "cc"),
                ("t_rev", "[AR] grade the packet", child_body, "redcell", "ready"),
            ],
            runs=[
                (1, "t_build", "cc", json.dumps({"worker_session_id": "sess-build"}), 9, "completed"),
                (2, "t_rev", "redcell", json.dumps({"worker_session_id": "sess-rev"}), 10, "completed"),
            ],
            links=[("t_build", "t_rev")],
        )

    # --- F2: measured parent ignored / body overrides ----------------------------------
    def test_measured_parent_builder_is_authoritative_at_admission(self):
        self._measured_parent_fixture()
        with self._serve({
            "sess-build": {("deepseek/deepseek-v4.1-flash-1017", "nous")},
            "sess-rev": {("grok-4.7", "xai-oauth")},
        }):
            fams, source, gap = ri.authoritative_builder_families("t_rev")
            reason = self._claim("t_rev", model="grok-4.7", provider="xai-oauth")
        self.assertEqual(fams, {"deepseek"})
        self.assertEqual(source, "measured")
        self.assertEqual(gap, "")
        self.assertIsNone(reason, reason)

    def test_body_spoof_cannot_clear_a_measured_builder(self):
        self._measured_parent_fixture(
            child_body="BUILDER: xai\n\nGrade the packet. PR #4242"
        )
        with self._serve({
            "sess-build": {("deepseek/deepseek-v4.1-flash-1017", "nous")},
            "sess-rev": {("grok-4.7", "xai-oauth")},
        }):
            fams, source, _gap = ri.authoritative_builder_families("t_rev")
            spoofed_pin = self._claim(
                "t_rev", body="BUILDER: xai\n\nGrade the packet. PR #4242",
                model="deepseek/deepseek-v4.1-flash-1017", provider="nous",
            )
            honest_pin = self._claim(
                "t_rev", body="BUILDER: xai\n\nGrade the packet. PR #4242",
                model="grok-4.7", provider="xai-oauth",
            )
        self.assertEqual(fams, {"deepseek"}, "body text must not replace measured lineage")
        self.assertEqual(source, "measured")
        self.assertIsNotNone(spoofed_pin)
        self.assertIn("deepseek", spoofed_pin)
        self.assertIsNone(honest_pin, honest_pin)

    def test_body_prose_does_not_suppress_the_builder_family_field(self):
        _db(
            self.db,
            [("t_bfield", "[AR] grade the packet", "BUILDER: xai", "redcell", "review")],
            runs=[(1, "t_bfield", "cc", json.dumps({"builder_family": "deepseek"}), 9, "completed")],
        )
        fams, source, _gap = ri.authoritative_builder_families("t_bfield")
        self.assertEqual(fams, {"deepseek"})
        # The field is an authorized implementation declaration, so the resolver may report
        # it as fully known; what matters is that the body token cannot enter the set.
        self.assertIn(source, {"declared", "measured"})
        self.assertNotIn("xai", fams)

    # --- F3: invalid or reviewer-owned metadata promoted to implementation proof --------
    def test_unsupported_builder_family_is_not_implementation_proof(self):
        _db(
            self.db,
            [("t_junk", "[AR] grade the packet", "Grade.", "redcell", "review")],
            runs=[(1, "t_junk", "cc", json.dumps({"builder_family": "not-a-real-family"}), 9, "completed")],
        )
        self.assertEqual(ri.invalid_builder_declarations("t_junk"), ["not-a-real-family"])
        self.assertEqual(ri.declared_builder_field(ri.load_card("t_junk")), set())
        self.assertEqual(ri.implementer_families("t_junk"), set())
        reason = self._claim("t_junk", body="Grade.")
        self.assertIsNotNone(reason)
        self.assertIn("not-a-real-family", reason)
        self.assertIn("not a supported family", reason)
        with mock.patch.object(ri, "lookup_served_pairs", lambda profile, sid: set()):
            rc, msg = ri.merge_check("t_junk")
        self.assertEqual(rc, 17, msg)  # builder unknown -> verdict gate refuses

    def test_reviewer_owned_run_field_is_not_implementation_proof(self):
        _db(
            self.db,
            [("t_self", "[AR] grade the packet", "Grade.", "redcell", "review")],
            runs=[
                (
                    1,
                    "t_self",
                    "redcell",
                    json.dumps({"worker_session_id": "sess-rev", "builder_family": "deepseek"}),
                    9,
                    "completed",
                ),
            ],
        )
        card = ri.load_card("t_self")
        self.assertEqual(ri.declared_builder_field(card), set())
        with self._serve({"sess-rev": {("grok-4.7", "xai-oauth")}}):
            self.assertEqual(ri.implementer_families("t_self"), set())
            reason = self._claim("t_self", body="Grade.", model="grok-4.7", provider="xai-oauth")
        self.assertIsNotNone(reason)
        self.assertIn("no durable builder identifier", reason)

    # --- F4: unknown/default reviewer family failed open --------------------------------
    def test_unresolvable_pin_is_refused_not_permitted(self):
        _db(
            self.db,
            [("t_pin", "[AR] grade the packet", "Grade.", "redcell")],
            comments=[("t_pin", "orchestrator", "BUILDER: deepseek")],
        )
        for model, provider in (
            ("opaque-alias", "nous"),
            ("deepseek/deepseek-v4.1-flash-1017", "xai-oauth"),
            ("", "nous"),
        ):
            with self.subTest(model=model, provider=provider):
                reason = self._claim("t_pin", body="Grade.", model=model, provider=provider)
                self.assertIsNotNone(reason)
                self.assertIn("cannot prove the reviewer engine", reason)

    def test_profile_default_in_the_builder_family_is_refused(self):
        self._profile(
            "revdefault",
            """
            model:
              default: deepseek/deepseek-v4.1-flash-1017
              provider: nous
            """,
        )
        _db(
            self.db,
            [("t_dflt", "[AR] grade the packet", "Grade.", "revdefault")],
            comments=[("t_dflt", "orchestrator", "BUILDER: deepseek")],
        )
        reason = self._claim("t_dflt", body="Grade.", assignee="revdefault")
        self.assertIsNotNone(reason)
        self.assertIn("same-family", reason)
        self.assertIn("deepseek", reason)

    def test_fallback_chain_that_reaches_the_builder_family_is_refused(self):
        self._profile(
            "revfb",
            """
            model:
              default: grok-4.7
              provider: xai-oauth
            fallback_providers:
              - model: deepseek/deepseek-v4.1-flash-1017
                provider: nous
            """,
        )
        _db(
            self.db,
            [("t_fb", "[AR] grade the packet", "Grade.", "revfb")],
            comments=[("t_fb", "orchestrator", "BUILDER: deepseek")],
        )
        reason = self._claim("t_fb", body="Grade.", assignee="revfb")
        self.assertIsNotNone(reason)
        self.assertIn("deepseek", reason)

    def test_absent_profile_default_is_refused_not_permitted(self):
        _db(
            self.db,
            [("t_ghost", "[AR] grade the packet", "Grade.", "ghostprofile")],
            comments=[("t_ghost", "orchestrator", "BUILDER: deepseek")],
        )
        reason = self._claim("t_ghost", body="Grade.", assignee="ghostprofile")
        self.assertIsNotNone(reason)
        self.assertIn("cannot prove the reviewer engine", reason)

    # --- Controls: valid cross-family and ordinary work still proceed -------------------
    def test_valid_cross_family_pins_still_proceed(self):
        _db(
            self.db,
            [("t_ok", "[AR] grade the packet", "Grade.", "redcell")],
            comments=[("t_ok", "orchestrator", "BUILDER: deepseek")],
        )
        for model, provider in (
            ("grok-4.7", "xai-oauth"),
            ("gpt-6.1-sol", "openai-codex"),
            ("MiniMax-M3", "minimax"),
            ("claude-haiku-5-5", "opencode-go"),
        ):
            with self.subTest(model=model):
                self.assertIsNone(
                    self._claim("t_ok", body="Grade.", model=model, provider=provider)
                )

    def test_ordinary_work_is_never_refused_even_with_unresolvable_engine(self):
        _db(self.db, [("t_work", "Fix the widget", "Implement it.", "ghostprofile")])
        reason = ri.review_claim_refusal(
            "t_work", str(self.db), title="Fix the widget", body="Implement it.",
            assignee="ghostprofile", model="opaque-alias", provider="nous",
        )
        self.assertIsNone(reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
