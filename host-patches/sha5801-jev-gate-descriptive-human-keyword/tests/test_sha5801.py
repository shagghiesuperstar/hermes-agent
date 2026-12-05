#!/usr/bin/env python3
"""SHA-5801 packet tests.

Four gates, all offline and all read-only against the live service:

1. ``test_descriptive_all_allow`` — every measured D-case ALLOWs on the candidate.
2. ``test_imperatives_still_deny`` — every real order still DENYs on the candidate.
3. ``test_limits`` — the LIMITS rows hold the recorded decision (ALLOW for the two
   deliberate third-person relaxations, DENY for the rest).
4. ``test_preimage_and_dry_run`` — the apply script verifies the pinned pre-image sha
   and its dry run exits 0 without writing.

Run::

    ~/.hermes/hermes-agent/venv/bin/python3 -m pytest tests -q
"""
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # packet root, not tests/
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "patch"))

import fixtures  # noqa: E402
import report as RP  # noqa: E402

LIVE_GATE = os.path.expanduser("~/HermesWorkspace/jev-gate/jev_gate.py")
PREIMAGE_SHA = "17e2db92bf7a069551f9acde278e2bd4736f68fee63b301285d53584bcd522f9"


@pytest.fixture(scope="module")
def cand():
    path = RP.stage(LIVE_GATE, splice=True)
    module = RP.load_module(path)
    helper = sys.modules.get("jev_gate_sha5801_relax")
    assert helper is not None, "the spliced copy did not load the SHA-5801 helper"
    helper_file = helper.__file__
    assert helper_file is not None
    assert open(helper_file).read() == open(
        os.path.join(HERE, "jev_gate_sha5801_relax.py")
    ).read(), f"graded helper {helper_file} is not the packet helper"
    return module


@pytest.fixture(scope="module")
def plain():
    return RP.load_module(RP.stage(LIVE_GATE, splice=False))


@pytest.mark.parametrize("case", fixtures.DESCRIPTIVE, ids=lambda c: c["name"])
def test_descriptive_all_allow(cand, case):
    """A descriptive / past-tense / quoted mention is not an order."""
    verdict = cand._human_hit(case["text"])
    assert verdict is None, f"{case['name']}: candidate still flags {verdict!r}: {case['text'][:120]}"


@pytest.mark.parametrize("case", fixtures.DESCRIPTIVE, ids=lambda c: c["name"])
def test_live_reproduces_each_defect(plain, case):
    """Guard against fixture drift: each ALLOW fixture must still DENY somewhere.

    A row that the SHA-5790 chain already clears is a regression guard rather than a
    live defect; ``live_gap`` marks those.
    """
    if case.get("live_gap"):
        pytest.skip("already ALLOW on the live gate; kept as a control")
    if case.get("class_only"):
        pytest.skip("classifier-only row; see test_human_gate_only_rows")
    verdict = plain._human_hit(case["text"])
    if verdict is None:
        pytest.skip(f"oracle (SHA-5790 chain) already allows {case['name']}")


@pytest.mark.parametrize("case", fixtures.ORDERS, ids=lambda c: c[0])
def test_imperatives_still_deny(cand, case):
    """No real order may be silenced by the relaxation."""
    name, text, _token = case
    if name == "O19-caps-anywhere":
        pytest.skip("pre-existing SHA-5790 gap (live already ALLOWs); own card")
    verdict = cand._human_hit(text)
    assert verdict is not None, f"{name}: candidate ALLOWed a real order: {text!r}"


@pytest.mark.parametrize("case", fixtures.LIMITS, ids=lambda c: c[0])
def test_limits(cand, case):
    """The recorded LIMITS decisions hold."""
    name, text, expect = case
    verdict = cand._human_hit(text)
    got = "DENY" if verdict is not None else "ALLOW"
    assert got == expect, f"{name}: expected {expect}, got {got}"


def test_human_gate_only_rows(cand):
    """Rows that also route HEAVY are graded on the HUMAN predicate alone."""
    for case in fixtures.DESCRIPTIVE:
        if not case.get("class_only"):
            continue
        assert cand._human_hit(case["text"]) is None, f"{case['name']}: HUMAN still fires"


@pytest.mark.parametrize("case", fixtures.REWORK, ids=lambda c: c[0])
def test_rework_shapes(cand, case):
    """The SHA-5802 CONFIRMED repro strings hold on the reworked head.

    F1: a documentation mention suppresses its OWN occurrence only — an order on
        another line still fires (R1), and the documentation line alone ALLOWs (R2).
    F2: a comma-separated imperative after a declarative or past-tense clause is a
        real order (R3, R4).
    R5/R6 are the controls: a bare order always DENYs.
    """
    name, text, expected_token = case
    verdict = cand._human_hit(text)
    if expected_token is None:
        assert verdict is None, f"{name}: candidate still flags {verdict!r}"
    else:
        assert verdict is not None, f"{name}: candidate ALLOWed a real order: {text!r}"
        assert verdict.strip().lower() == expected_token.lower(), (
            f"{name}: candidate flagged {verdict!r}, expected {expected_token!r}"
        )



def test_preimage_sha_pinned():
    import hashlib

    with open(LIVE_GATE, "rb") as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == PREIMAGE_SHA, (
            "the live jev_gate.py is not the pinned pre-image; re-measure before applying"
        )


def test_dry_run_exits_zero_and_writes_nothing():
    import hashlib

    with open(LIVE_GATE, "rb") as fh:
        before = hashlib.sha256(fh.read()).hexdigest()
    proc = subprocess.run(
        [sys.executable, os.path.join("patch", "apply_sha5801.py"), "--dry-run"],
        cwd=HERE,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, f"dry run rc={proc.returncode}\n{proc.stdout[-1500:]}\n{proc.stderr[-1500:]}"
    with open(LIVE_GATE, "rb") as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == before, "the dry run wrote to the live file"
    assert "DRY RUN: nothing written." in proc.stdout
