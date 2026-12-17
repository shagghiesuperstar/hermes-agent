"""SHA-5749 AR r8: one review-card contract, and the operator can see a refusal.

Finding 1 (HIGH): the dispatcher's broken-gate fallback hand-copied 4 of the gate's 8
reviewer profiles, so a present-but-broken gate still admitted review cards for
``verifier`` / ``meridian-warden`` / ``reverser`` / ``slophammer``.
Finding 2 (HIGH): its title predicate was ``\\breview\\b`` -- it admitted ``AR:`` / ``RE-AR`` /
``AR-MM`` review cards and refused ordinary work whose title merely said "review",
including SHA-5749's own card.
Finding 3 (MEDIUM): ``review_admission_refused`` was invisible to operators.

These tests lock the contract to the SHIPPED gate (parity, not prose) and check the
reporting surfaces. They are hermetic.
"""
from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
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

from hermes_cli import kanban_review_contract as contract  # noqa: E402


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise AssertionError(f"missing: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# The gate's recognised shapes, the fleet idioms, and the false positives the r7 regex
# produced (ordinary titles that merely contain the word "review").
TITLES = (
    "[AR] grade the packet",
    "AR: grade the packet",
    "AR grade the packet",
    "RE-AR grade the packet",
    "AR-MM grade the packet",
    "AR-VERIFY the packet",
    "ar-verify the packet",
    "Fix the review widget",
    "Reviewed the Zoho stock sync",
    "[FIX] A review card can be grilled to a dead end: review-independence needs a BUILDER token",
    "Fix the Zoho negative stock",
    "",
)


class ReviewContractParity(unittest.TestCase):
    def setUp(self):
        self.gate = _load(GATE, "sha5749_parity_gate")
        self.dispatch = _load(
            REPO / "hermes_cli" / "kanban_db_dispatch.py", "sha5749_parity_dispatch"
        )

    def test_reviewer_profiles_match_the_shipped_gate(self):
        """A copy that drifts from the gate is the r7 defect; this fails the suite instead."""
        self.assertEqual(
            contract.REVIEWER_PROFILES, frozenset(self.gate._REVIEWER_PROFILES)
        )
        for profile in ("verifier", "meridian-warden", "reverser", "slophammer"):
            self.assertIn(profile, contract.REVIEWER_PROFILES)

    def test_title_predicate_matches_the_shipped_gate(self):
        for title in TITLES:
            self.assertEqual(
                contract.is_review_title(title),
                bool(self.gate.is_review_title(title)),
                msg=f"contract/gate disagree on {title!r}",
            )

    def test_dispatcher_fallback_is_the_contract(self):
        for title in TITLES:
            for assignee in ("cc", "adversary", "verifier", "meridian-warden"):
                self.assertEqual(
                    self.dispatch._looks_like_review_row(title, assignee),
                    contract.looks_like_review(title, assignee),
                    msg=f"dispatcher fallback drifted on {title!r}/{assignee!r}",
                )

    def test_review_shapes_are_reviews_and_ordinary_titles_are_not(self):
        for title in ("AR: x", "RE-AR x", "AR-MM x", "AR-VERIFY x", "[AR] x", "AR x"):
            self.assertTrue(contract.is_review_title(title), title)
        for title in ("Fix the review widget", "Reviewed the widgets", TITLES[-3]):
            self.assertFalse(contract.is_review_title(title), title)


class RefusalIsObservable(unittest.TestCase):
    def test_tick_activity_counts_a_refusal(self):
        from hermes_cli import kanban_db

        self.assertIn("review_admission_refused", kanban_db._TICK_ACTIVITY_FIELDS)

    def test_describe_suppression_names_the_refusal(self):
        from hermes_cli import kanban_db_dispatch as kbd

        res = kbd.DispatchResult()
        res.review_admission_refused.append(("t_rev", "REVIEW-INDEPENDENCE: no builder"))
        self.assertIn("review_admission_refused=1", kbd.describe_suppression([res]))

    def test_cli_json_reports_the_refusal(self):
        from hermes_cli import kanban_ops

        res = kanban_ops.kbd.DispatchResult()
        res.review_admission_refused.append(("t_rev", "REVIEW-INDEPENDENCE: no builder"))
        args = argparse.Namespace(dry_run=False, max=None, failure_limit=2, json=True)

        @contextlib.contextmanager
        def _conn():
            yield None

        buf = io.StringIO()
        with mock.patch.object(kanban_ops.kbc, "connect_closing", _conn), \
                mock.patch.object(kanban_ops.kbd, "dispatch_once", lambda *a, **k: res), \
                mock.patch.object(kanban_ops, "_kanban_config", lambda: {}), \
                contextlib.redirect_stdout(buf):
            self.assertEqual(kanban_ops._cmd_dispatch(args), 0)
        out = buf.getvalue()
        self.assertIn('"review_admission_refused"', out)
        self.assertIn("t_rev", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
