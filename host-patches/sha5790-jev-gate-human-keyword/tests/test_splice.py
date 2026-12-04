"""The splicer's output must behave exactly like the candidate predicate.

Builds a synthetic ``jev_gate.py`` whose ``_human_hit`` is the *measured live model*
(``live_reference.live_human_hit``), runs ``patch/apply_sha5790.py --apply`` on a copy,
then compares every fixture through the spliced module against the candidate.

Also pins the refusal paths: no function, duplicate function, already spliced, and a
predicate that does not answer the measured fingerprint (in which case the file must
be left byte-identical).
"""

from __future__ import annotations

import hashlib
import importlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import fixtures  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords  # noqa: E402

SPLICER = os.path.join(HERE, "patch", "apply_sha5790.py")
REFERENCE = os.path.join(HERE, "live_reference.py")

ADAPTER = '''

def _human_hit(text):
    """Stand-in for the live gate's predicate (measured live model)."""
    import os as _os

    return live_human_hit(
        text, live_keywords(_os.path.join(_HERE, "jev_gate_sha5790_keywords.json"))
    )
'''


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def synthetic_gate_source() -> str:
    with open(REFERENCE) as fh:
        return fh.read() + ADAPTER


def run_splicer(path: str, *extra: str) -> subprocess.CompletedProcess:
    cmd = [sys.executable, SPLICER, "--file", path, *extra]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180)


class SpliceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sha5790-splice-test-")
        self.gate = os.path.join(self.tmp, "jev_gate.py")
        with open(self.gate, "w") as fh:
            fh.write(synthetic_gate_source())
        self.keywords = live_keywords()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dry_run_touches_nothing(self):
        before = sha256(self.gate)
        proc = run_splicer(self.gate)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertEqual(sha256(self.gate), before)
        self.assertIn("DRY RUN", proc.stdout)

    def test_apply_then_predicate_matches_candidate(self):
        proc = run_splicer(self.gate, "--apply")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("post-splice", proc.stdout)
        self.assertTrue(any(name.startswith("jev_gate.py.bak-") for name in os.listdir(self.tmp)))

        sys.path.insert(0, self.tmp)
        try:
            module = importlib.import_module("jev_gate")
        finally:
            sys.path.remove(self.tmp)
        self.assertTrue(hasattr(module, "_human_hit_pre_sha5790"))
        self.assertTrue(hasattr(module, "_human_hit"))

        mismatches = []
        for fixture in fixtures.FIXTURES:
            spliced = "DENY" if module._human_hit(fixture["text"]) else "ALLOW"
            candidate = "DENY" if human_keyword_hit(fixture["text"], self.keywords) else "ALLOW"
            if spliced != candidate:
                mismatches.append(f"{fixture['name']}: spliced={spliced} candidate={candidate}")
        self.assertEqual(mismatches, [])
        for name in ("jev_gate_sha5790_relax.py", "jev_gate_sha5790_keywords.json"):
            self.assertTrue(os.path.exists(os.path.join(self.tmp, name)), msg=name)

    def test_refuses_a_second_splice(self):
        self.assertEqual(run_splicer(self.gate, "--apply").returncode, 0)
        second = run_splicer(self.gate, "--apply")
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("already spliced", second.stdout + second.stderr)

    def test_refuses_when_function_missing(self):
        with open(self.gate, "w") as fh:
            fh.write("def other(text):\n    return None\n")
        before = sha256(self.gate)
        proc = run_splicer(self.gate, "--apply")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("exactly one", proc.stdout + proc.stderr)
        self.assertEqual(sha256(self.gate), before)

    def test_refuses_duplicate_functions(self):
        with open(self.gate, "a") as fh:
            fh.write("\n\ndef _human_hit(text):\n    return None\n")
        proc = run_splicer(self.gate, "--apply")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("exactly one", proc.stdout + proc.stderr)

    def test_refuses_unknown_predicate_and_leaves_file_untouched(self):
        with open(self.gate, "w") as fh:
            fh.write("def _human_hit(text):\n    return None\n")
        before = sha256(self.gate)
        proc = run_splicer(self.gate, "--apply")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("FINGERPRINT MISMATCH", proc.stdout + proc.stderr)
        self.assertEqual(sha256(self.gate), before)


if __name__ == "__main__":
    unittest.main()
