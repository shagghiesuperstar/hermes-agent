"""The measured live model must agree with the LIVE service on every fixture.

Skipped (not failed) when the gate loopback is not reachable, so the suite stays
runnable on a host without the reverse forward. When it does run, a single mismatch
fails the build: the model is the foundation of every other column.
"""

from __future__ import annotations

import os
import sys
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

from differential import classify_live  # noqa: E402
from fixtures import FIXTURES  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords, live_reference_hit  # noqa: E402

URL = os.environ.get("JEV_GATE_URL", "http://127.0.0.1:8755/v1/classify")


def live_available() -> bool:
    try:
        with urllib.request.urlopen("http://127.0.0.1:8755/health", timeout=4) as fh:
            return b"jev-gate" in fh.read()
    except (urllib.error.URLError, OSError):
        return False


@unittest.skipUnless(live_available(), "live jev gate not reachable on this host")
class TestLiveParity(unittest.TestCase):
    def setUp(self):
        self.keywords = live_keywords()

    def test_model_equals_live(self):
        mismatches = []
        for fixture in FIXTURES:
            live = classify_live(fixture["text"], URL)["decision"]
            model = "DENY" if live_reference_hit(fixture["text"], self.keywords) else "ALLOW"
            if live != model:
                mismatches.append(f"{fixture['name']}: model={model} live={live}")
        self.assertEqual(mismatches, [])

    def test_candidate_matches_expectation_against_live_run(self):
        wrong = []
        for fixture in FIXTURES:
            got = "DENY" if human_keyword_hit(fixture["text"], self.keywords) else "ALLOW"
            if got != fixture["expect"]:
                wrong.append(f"{fixture['name']}: candidate={got} expect={fixture['expect']}")
        self.assertEqual(wrong, [])


if __name__ == "__main__":
    unittest.main()
