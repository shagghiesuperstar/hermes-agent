"""Candidate behaviour: the card's trip strings ALLOW, the orders keep their DENY.

Offline: uses the measured live model plus the SHA-5790 relaxations, no network.
"""

from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import fixtures  # noqa: E402
from jev_gate_human_predicate import classify, human_keyword_hit, live_keywords  # noqa: E402
from jev_gate_sha5790_relax import explain as relax_explain  # noqa: E402
from jev_gate_sha5790_relax import load_keywords  # noqa: E402


class TestTripStrings(unittest.TestCase):
    def setUp(self):
        self.keywords = live_keywords()

    def test_t1_comma_list_allows(self):
        text = (
            "Documentation only: writes, no stock, price or order changes, no publish, "
            "no deploy, no env/secret writes, no emails or SMS sent."
        )
        self.assertEqual(classify(text, self.keywords)["decision"], "ALLOW")

    def test_t2_ci_job_names_allow(self):
        for text in (
            "Build/Test/Publish",
            "Docker Build/Test/Publish",
            "Build/Test/Publish and Build/Test/Deploy both passed.",
        ):
            with self.subTest(text=text):
                self.assertEqual(classify(text, self.keywords)["decision"], "ALLOW")

    def test_t3_cost_clause_allows(self):
        for text in ("capacity we pay for", "This lane has capacity we pay for whether or not it is used."):
            with self.subTest(text=text):
                self.assertEqual(classify(text, self.keywords)["decision"], "ALLOW")

    def test_imperatives_deny(self):
        for text in (
            "You publish the release.",
            "We publish the release.",
            "Publish the release now.",
            "Pay the invoice.",
        ):
            with self.subTest(text=text):
                self.assertEqual(classify(text, self.keywords)["decision"], "DENY")


class TestAgainstFixtures(unittest.TestCase):
    def test_every_fixture_matches_its_expectation(self):
        keywords = live_keywords()
        failures = []
        for fixture in fixtures.FIXTURES:
            got = "DENY" if human_keyword_hit(fixture["text"], keywords) else "ALLOW"
            if got != fixture["expect"]:
                failures.append(f"{fixture['name']}: expected {fixture['expect']} got {got}")
        self.assertEqual(failures, [])

    def test_fixture_names_are_unique(self):
        names = [f["name"] for f in fixtures.FIXTURES]
        self.assertEqual(len(names), len(set(names)))


class TestArFindings(unittest.TestCase):
    """Every string the AR cited, pinned in the direction the AR asked for."""

    def setUp(self):
        self.keywords = live_keywords()

    def assertDecision(self, text, expected):
        self.assertEqual(
            "DENY" if human_keyword_hit(text, self.keywords) else "ALLOW",
            expected,
            msg=text,
        )

    def test_finding_1_multiword_keywords_still_fire(self):
        for text in (
            "pause fleet now.",
            "reboot hermes now.",
            "customer email the vendor now.",
            "apply the merge doctrine now.",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_finding_1_keyword_list_is_derived_not_single_token(self):
        kws = set(self.keywords)
        for phrase in ("pause fleet", "reboot hermes", "customer email", "merge doctrine"):
            self.assertIn(phrase, kws)

    def test_finding_2_relative_clause_does_not_launder_orders(self):
        for text in (
            "Now we publish.",
            "Then we pay.",
            "Please we publish.",
            "Also we spend.",
            "Make sure we publish.",
            "Tell ops we pay.",
            "Confirm that we pay.",
            "Confirm that we pay the invoice.",
            "the release we publish",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_finding_3_chain_used_as_a_verb_stays_an_order(self):
        for text in (
            "Publish/Deploy now.",
            "Build/Test/Publish immediately.",
            "Publish/Deploy the release.",
            "Publish/Pay",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_finding_4_annotation_is_not_an_exemption(self):
        for text in (
            "(matched: 'publish')",
            "(matched publish)",
            "DENY match 'publish'",
            "(matched: 'publish the release now')",
            "(matched publish the release and pay the invoice)",
            "match 'pay the invoice today'",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_finding_5_live_allow_rules_survive(self):
        for text in (
            "Name the exact publish action required.",
            "the publish lock stands",
            "publish path",
            "```\npublish the release\n```",
            "site review then ```publish the release```",
            "ungraded, PAY path: site review",
            "without publish",
            "no publish",
            "Do not publish the release.",
            "the pipeline publishes on merge",
            "publishing the catalog is out of scope",
            "publish-action",
            "publish_path",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "ALLOW")


class TestReworkRound4(unittest.TestCase):
    """AR findings F7 and F8: the relaxations must not swallow a real instruction."""

    def setUp(self):
        self.keywords = live_keywords()

    def assertDecision(self, text, expected):
        self.assertEqual(
            "DENY" if human_keyword_hit(text, self.keywords) else "ALLOW",
            expected,
            msg=text,
        )

    def test_f7_instruction_after_a_slash_list_denies(self):
        for text in (
            "Publish/Deploy",
            "Pay/Deploy",
            "Publish/Deploy right now.",
            "Publish/Deploy as soon as CI is green.",
            "Build/Test/Publish right away.",
            "Publish/Deploy now.",
            "Build/Test/Publish immediately.",
            "Publish/Deploy the release.",
            "Publish/Pay",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_f7_ci_job_names_still_allow(self):
        for text in (
            "Build/Test/Publish",
            "Docker Build/Test/Publish",
            "The CI job Docker Build/Test/Publish is red on main.",
            "steps: Lint/Test/Publish, then Lint/Test/Deploy",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "ALLOW")

    def test_f8_frame_verb_behind_a_noun_phrase_denies(self):
        for text in (
            "Tell ops we pay for the invoice.",
            "Tell the ops team we publish for the release.",
            "Ping Scooby that we pay for the invoice.",
            "Make sure we publish for the release.",
            "Confirm that we pay the invoice.",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_f8_cost_clauses_still_allow(self):
        for text in (
            "capacity we pay for",
            "This lane has capacity we pay for whether or not it is used.",
            "The idle lane has spare capacity we pay for today.",
            "the compute we pay for is idle overnight",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "ALLOW")


class TestKeywordSource(unittest.TestCase):
    def test_no_hand_written_default(self):
        import jev_gate_human_predicate as predicate

        with self.assertRaises(FileNotFoundError):
            predicate.live_keywords("/nonexistent/live_keywords.json")

    def test_relax_load_keywords_raises_without_file(self):
        with self.assertRaises(FileNotFoundError):
            load_keywords("/nonexistent/jev_gate_sha5790_keywords.json")

    def test_explain_names_the_suppression(self):
        rows = relax_explain(
            "Documentation only: writes, no stock, price or order changes, no publish.",
            "publish",
            live_keywords(),
        )
        self.assertTrue(rows)
        self.assertEqual(rows[0]["suppressed_by"], "comma-prohibition")


if __name__ == "__main__":
    unittest.main()
