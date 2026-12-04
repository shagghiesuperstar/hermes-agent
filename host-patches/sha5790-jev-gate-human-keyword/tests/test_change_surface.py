"""No silent behaviour change: every legacy-vs-candidate difference is documented.

Runs offline against the measured live model, so it works on any host.
"""

from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from fixtures import DOCUMENTED_DIVERGENCE, FIXTURES  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords, live_reference_hit  # noqa: E402


def decision(hit) -> str:
    return "DENY" if hit else "ALLOW"


class TestChangeSurface(unittest.TestCase):
    def setUp(self):
        self.keywords = live_keywords()
        self.pairs = {
            f["name"]: (
                decision(live_reference_hit(f["text"], self.keywords)),
                decision(human_keyword_hit(f["text"], self.keywords)),
            )
            for f in FIXTURES
        }

    def test_changed_rows_are_documented(self):
        undocumented = [
            name for name, (old, new) in self.pairs.items() if old != new and name not in DOCUMENTED_DIVERGENCE
        ]
        self.assertEqual(undocumented, [], msg=f"undocumented behaviour change: {undocumented}")

    def test_documented_rows_really_change(self):
        stale = [name for name in DOCUMENTED_DIVERGENCE if name not in self.pairs]
        self.assertEqual(stale, [], msg=f"documented but no such fixture: {stale}")
        no_change = [
            name
            for name in DOCUMENTED_DIVERGENCE
            if name in self.pairs and self.pairs[name][0] == self.pairs[name][1]
        ]
        self.assertEqual(no_change, [], msg=f"documented but unchanged: {no_change}")

    def test_the_three_card_defects_are_the_change(self):
        for name in (
            "T1-comma-prohibition-list",
            "T2-bare-ci-job-name",
            "T2-prefixed-ci-job-name",
            "T3-cost-clause",
        ):
            with self.subTest(name=name):
                old, new = self.pairs[name]
                self.assertEqual((old, new), ("DENY", "ALLOW"))

    def test_no_fixture_is_denied_by_the_candidate_without_a_hit(self):
        # sanity: a DENY verdict always carries a matched term, and the contract is
        # the live one (str | None), never a dict (AR round-5 finding 1)
        for fixture in FIXTURES:
            hit = human_keyword_hit(fixture["text"], self.keywords)
            if hit:
                self.assertIsInstance(hit, str, msg=fixture["name"])
                self.assertTrue(hit.strip(), msg=fixture["name"])


if __name__ == "__main__":
    unittest.main()
