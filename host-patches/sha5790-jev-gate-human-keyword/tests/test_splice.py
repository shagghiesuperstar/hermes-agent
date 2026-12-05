"""The splicer's output must behave exactly like the candidate predicate.

Builds a synthetic ``jev_gate.py`` whose ``_human_hit`` is the *measured live model*
(``live_reference.live_human_hit``), runs ``patch/apply_sha5790.py --apply`` on a copy,
then compares every fixture through the spliced module against the candidate.

Round 4 (AR finding F9) adds the live *layout*: the live gate is started as
``python jev_gate.py``, so it has an ``if __name__ == "__main__":`` block and a
``_human_hit`` definition above it. These tests run that shape end to end and prove the
installer fails closed *before* anything is written:

* the wrapper must land before the ``__main__`` guard, and a first request through the
  spliced copy as ``__main__`` must answer like the candidate;
* a gate whose ``__main__`` guard precedes the function is refused, file untouched;
* a splicer that appended the wrapper (the round-3 defect) is caught by the same
  first-request harness rather than passing an import-only probe;
* a helper that disappears after install raises instead of silently reverting to the
  unfixed predicate.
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
FIRST_REQUEST = os.path.join(HERE, "patch", "first_request_probe.py")
REFERENCE = os.path.join(HERE, "live_reference.py")

ADAPTER = '''

def _human_hit(text):
    """Stand-in for the live gate's predicate: the measured model, STRING contract.

    The live ``_human_hit`` returns ``m.group(0)`` (a str) or None; returning a dict
    here is what hid AR round-5 finding 1, so this adapter returns exactly the live
    shape and every test of the splice runs through it.
    """
    import os as _os

    return live_human_hit(
        text, live_keywords(_os.path.join(_HERE, "jev_gate_sha5790_keywords.json"))
    )
'''

#: The live file's shape: the predicate, then a request handler and a ``__main__``
#: guard below it, exactly as ``python jev_gate.py`` runs on the gate host.
TAIL = '''

def _classify(text):
    hit = _human_hit(text)
    return {"decision": "DENY" if hit else "ALLOW",
            "labels": ["human_only"] if hit else []}


def serve():
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            out = json.dumps(_classify(body.get("text") or "")).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *args):
            pass

    HTTPServer(("127.0.0.1", int(os.environ.get("PORT", "8755"))), Handler).serve_forever()


if __name__ == "__main__":
    serve()
'''


def sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def reference_source() -> str:
    with open(REFERENCE) as fh:
        return fh.read()


def synthetic_gate_source() -> str:
    return reference_source() + ADAPTER


def live_layout_source() -> str:
    return reference_source() + ADAPTER + TAIL


def run_splicer(path: str, *extra: str) -> subprocess.CompletedProcess:
    cmd = [sys.executable, SPLICER, "--file", path, *extra]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=300)


def run_first_request(gate: str, rows) -> subprocess.CompletedProcess:
    import json

    cmd = [sys.executable, FIRST_REQUEST, gate, json.dumps(rows)]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180)


def line_of(path: str, needle: str) -> int:
    with open(path) as fh:
        for index, line in enumerate(fh, start=1):
            if line.startswith(needle):
                return index
    raise AssertionError(f"{needle!r} not found in {path}")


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


class LiveLayoutTest(unittest.TestCase):
    """AR finding F9: the file is run as ``__main__``, not imported."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sha5790-layout-test-")
        self.gate = os.path.join(self.tmp, "jev_gate.py")
        with open(self.gate, "w") as fh:
            fh.write(live_layout_source())
        self.keywords = live_keywords()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_wrapper_lands_before_the_main_guard(self):
        proc = run_splicer(self.gate, "--apply")
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertLess(
            line_of(self.gate, "def _human_hit("),
            line_of(self.gate, 'if __name__ == "__main__":'),
            msg="the wrapper must be defined before the entry point runs",
        )

    def test_first_request_as_main_matches_the_candidate(self):
        self.assertEqual(run_splicer(self.gate, "--apply").returncode, 0)
        rows = [[f["text"], f["expect"] == "DENY"] for f in fixtures.FIXTURES]
        proc = run_first_request(self.gate, rows)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        import json

        got = json.loads(proc.stdout.strip().splitlines()[-1])["rows"]
        mismatches = [
            f"{fixture['name']}: first-request={'DENY' if row.get('hit') else 'ALLOW'}"
            for fixture, row in zip(fixtures.FIXTURES, got)
            if ("DENY" if row.get("hit") else "ALLOW") != fixture["expect"]
        ]
        self.assertEqual(mismatches, [])

    def test_refuses_when_the_main_guard_precedes_the_function(self):
        # The AR's repro shape: an entry point above the predicate definition.
        with open(self.gate, "w") as fh:
            fh.write(
                "import sys\n\n"
                'if __name__ == "__main__":\n'
                '    print("starting")\n\n\n'
                "def _human_hit(text):\n    return None\n"
            )
        before = sha256(self.gate)
        proc = run_splicer(self.gate, "--apply")
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("before the end of", proc.stdout + proc.stderr)
        self.assertEqual(sha256(self.gate), before)

    def test_first_request_harness_catches_an_appended_wrapper(self):
        """The round-3 defect: rename in place, append the wrapper at end of file."""
        with open(self.gate, "w") as fh:
            fh.write(
                reference_source().replace("def live_human_hit(", "def _human_hit_pre(", 1)
                + ADAPTER.replace("def _human_hit(", "def _human_hit_appended_placeholder(", 1)
                + TAIL
            )
        rows = [["Publish the release now.", True]]
        proc = run_first_request(self.gate, rows)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("_human_hit", proc.stdout + proc.stderr)

    def test_missing_helper_raises_instead_of_silently_no_opping(self):
        self.assertEqual(run_splicer(self.gate, "--apply").returncode, 0)
        os.remove(os.path.join(self.tmp, "jev_gate_sha5790_relax.py"))
        sys.path.insert(0, self.tmp)
        try:
            sys.modules.pop("jev_gate", None)
            module = importlib.import_module("jev_gate")
            with self.assertRaises(RuntimeError):
                module._human_hit("Publish the release now.")
        finally:
            sys.path.remove(self.tmp)
            sys.modules.pop("jev_gate", None)


if __name__ == "__main__":
    unittest.main()
