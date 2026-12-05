"""AR round-5 findings 1-3, pinned as executable tests.

| finding | what it asserts | where |
|---|---|---|
| 1 (High) | the oracle contract is ``str | None``; the relaxation applies to it | ``TestStringContract`` |
| 2 (High) | exempting one keyword cannot hide a later, different order | ``TestLaterOrder`` |
| 3 (Medium) | noun-phrase length cannot push the instruction verb out of the scan | ``TestFrameLength`` |

Every row runs the candidate predicate (``human_keyword_hit``), which is the same
code path the splicer installs: the candidate builds its oracle from
``live_reference.live_human_hit``, which returns the live string contract.
"""

from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from fixtures import FIXTURES  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords  # noqa: E402
from jev_gate_sha5790_relax import _match_text, refine  # noqa: E402
from live_reference import is_prohibitive, live_human_hit, live_human_hit_detail  # noqa: E402

T1 = (
    "Documentation only: writes, no stock, price or order changes, no publish, "
    "no deploy, no env/secret writes, no emails or SMS sent."
)


def decision(hit) -> str:
    return "DENY" if hit else "ALLOW"


class TestStringContract(unittest.TestCase):
    """Finding 1: the live predicate returns a matched STRING, not a dict."""

    def setUp(self):
        self.keywords = live_keywords()

    def test_the_measured_model_returns_the_live_string_contract(self):
        hit = live_human_hit("Publish the release now.", self.keywords)
        self.assertIsInstance(hit, str)
        self.assertEqual(hit, "Publish")
        self.assertIsNone(live_human_hit("publish action", self.keywords))
        # the reporting dict is a separate function, never the oracle
        self.assertEqual(
            (live_human_hit_detail("Publish the release now.", self.keywords) or {}).get("match"),
            "Publish",
        )

    def test_match_text_reads_a_string(self):
        self.assertEqual(_match_text("publish"), "publish")
        self.assertEqual(_match_text("Pause Fleet"), "Pause Fleet")
        self.assertEqual(_match_text(None), "")
        self.assertEqual(_match_text(True), "")

    def test_relaxation_applies_through_a_string_oracle(self):
        """The round-4 failure: a dict-only ``_match_text`` made this a no-op."""
        oracle = lambda value: live_human_hit(value, self.keywords)  # noqa: E731
        cases = [
            (T1, "ALLOW"),
            ("Build/Test/Publish", "ALLOW"),
            ("Docker Build/Test/Publish", "ALLOW"),
            ("capacity we pay for", "ALLOW"),
            ("You publish the release.", "DENY"),
            ("We publish the release.", "DENY"),
            ("Publish the release now.", "DENY"),
            ("Publish/Deploy", "DENY"),
            ("Tell ops we pay for the invoice.", "DENY"),
        ]
        for text, expect in cases:
            with self.subTest(text=text):
                self.assertEqual(
                    decision(refine(text, oracle, self.keywords, prohibitive=is_prohibitive)),
                    expect,
                )

    def test_string_and_dict_oracles_agree_on_every_fixture(self):
        """A dict adapter is tolerated, but it must not be the only shape that works."""
        string_oracle = lambda value: live_human_hit(value, self.keywords)  # noqa: E731
        dict_oracle = lambda value: live_human_hit_detail(value, self.keywords)  # noqa: E731
        mismatches = []
        for fixture in FIXTURES:
            text = fixture["text"]
            a = decision(refine(text, string_oracle, self.keywords, prohibitive=is_prohibitive))
            b = decision(refine(text, dict_oracle, self.keywords, prohibitive=is_prohibitive))
            if a != b:
                mismatches.append(f"{fixture['name']}: string={a} dict={b}")
        self.assertEqual(mismatches, [])


class TestLaterOrder(unittest.TestCase):
    """Finding 2: an exemption covers one term, not the rest of the input."""

    def setUp(self):
        self.keywords = live_keywords()

    def assertDecision(self, text, expected):
        self.assertEqual(decision(human_keyword_hit(text, self.keywords)), expected, msg=text)

    def test_the_four_verifier_probes_deny(self):
        for text in (
            "Build/Test/Publish. Pay the invoice.",
            "Docker Build/Test/Publish passed. pause fleet now.",
            "capacity we pay for, then publish the release.",
            "Build/Test/Publish. Publish the release now.",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_the_class_not_just_the_named_strings(self):
        """Every other actionable keyword after an exempt CI name keeps the hit."""
        for text in (
            "Build/Test/Publish passed, spend the budget next.",
            "Docker Build/Test/Publish is green; purchase the license today.",
            "Build/Test/Publish passed. dns the domain.",
            "Build/Test/Publish passed. reboot hermes now.",
            "The CI job Build/Test/Publish is red, customer email the vendor.",
            "Build/Test/Publish and then pay the invoice.",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_live_allow_rules_still_decide_the_other_occurrence(self):
        """A later occurrence that live allows (FENCED, NOUN_AFTER) must not deny."""
        for text in (
            "Build/Test/Publish passed. ```pay the invoice```",
            "Build/Test/Publish is green; the publish lock stands",
            "Build/Test/Publish is red on main.",
            "steps: Lint/Test/Publish, then Lint/Test/Deploy",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "ALLOW")

    def test_the_two_card_trip_strings_still_allow(self):
        self.assertDecision(T1, "ALLOW")
        self.assertDecision("Docker Build/Test/Publish", "ALLOW")


class TestFrameLength(unittest.TestCase):
    """Finding 3: the frame scan is clause-scoped, not five words wide."""

    def setUp(self):
        self.keywords = live_keywords()

    def assertDecision(self, text, expected):
        self.assertEqual(decision(human_keyword_hit(text, self.keywords)), expected, msg=text)

    def test_named_verifier_probes_deny(self):
        for text in (
            "Tell the overnight warehouse operations lead we pay for the invoice.",
            "Ask the overnight warehouse operations lead we pay for the invoice.",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "DENY")

    def test_length_sweep_of_the_instruction_frame(self):
        fillers = ["overnight", "warehouse", "operations", "shift", "logistics", "depot"]
        for verb in ("Tell", "Ask", "Ping", "Confirm with"):
            for length in range(1, 9):
                phrase = " ".join(fillers[i % len(fillers)] for i in range(length))
                text = f"{verb} the {phrase} lead we pay for the invoice."
                with self.subTest(verb=verb, length=length):
                    self.assertDecision(text, "DENY")

    def test_length_sweep_of_the_descriptive_clause(self):
        fillers = ["overnight", "warehouse", "operations", "shift", "logistics", "depot"]
        for length in range(0, 9):
            phrase = " ".join(fillers[i % len(fillers)] for i in range(length))
            text = f"The {phrase} lead has capacity we pay for today.".replace("  ", " ")
            with self.subTest(length=length):
                self.assertDecision(text, "ALLOW")

    def test_nominalised_verb_is_not_a_frame(self):
        for text in (
            "our ask price reflects the capacity we pay for today",
            "the check window covers the capacity we pay for",
            "the request we pay for is already queued",
        ):
            with self.subTest(text=text):
                self.assertDecision(text, "ALLOW")

    def test_directive_synonyms_are_frames(self):
        """F5 (self-found by the class probe): the verb scan is lexical and leaked.

        `Instruct ops we pay for the invoice.` ALLOWed on the first round-5 build because
        `instruct` was not in FRAME_VERBS. The list now covers the directive synonyms and
        this sweep keeps the hole closed for the shapes a card actually uses.
        """
        for verb in (
            "Tell", "Ask", "Ping", "Notify", "Instruct", "Direct", "Order", "Request",
            "Brief", "Alert", "Advise", "Inform", "Warn", "Command", "Summon", "Page",
            "Text", "Call", "Mail", "Loop", "Remind", "Make sure",
        ):
            text = f"{verb} ops we pay for the invoice."
            with self.subTest(verb=verb):
                self.assertDecision(text, "DENY")


if __name__ == "__main__":
    unittest.main()
