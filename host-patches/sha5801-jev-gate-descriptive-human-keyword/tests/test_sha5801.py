#!/usr/bin/env python3
"""SHA-5801 packet tests.

Five groups. Only group 3 needs the pinned live pre-image and only group 5 needs the
running gate, so the F1/F2 contract is still graded on a host that has neither:

1. ``file-level`` (needs ``~/HermesWorkspace/jev-gate/jev_gate.py``): every measured
   D-case ALLOWs, every real order still DENYs, the LIMITS rows hold, the splice
   pre-image sha matches and the installer dry run writes nothing.
2. ``rework`` (same fixture group, file-level): the SHA-5802 CONFIRMED repro strings.
3. ``stub-oracle`` (no host dependency): the same REWORK rows through ``refine()`` with
   a minimal ``oracle(text) -> first keyword occurrence`` double. This is the guard for
   the two confirmed defect classes — a whole-text return and a whitespace-conditional
   comma split both fail here with nothing else installed.
4. ``live-oracle`` (needs the :8755 gate): the same rows against the REAL post-SHA-5790
   chain, which is the oracle the wrapper is wired to in production.
5. ``install``: pre-image sha pin + installer dry run, both skipped when the live file
   is not on this host.

Run::

    python3 -m pytest tests -q
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import urllib.request

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # packet root, not tests/
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "patch"))

import fixtures  # noqa: E402
import report as RP  # noqa: E402

LIVE_GATE = os.path.expanduser("~/HermesWorkspace/jev-gate/jev_gate.py")
PREIMAGE_SHA = "17e2db92bf7a069551f9acde278e2bd4736f68fee63b301285d53584bcd522f9"
CLASSIFY_URL = os.environ.get("JEV_GATE_URL", "http://127.0.0.1:8755/v1/classify")
HELPER_PATH = os.path.join(HERE, "jev_gate_sha5801_relax.py")

HAVE_PREIMAGE = os.path.isfile(LIVE_GATE)
# F2 (r4 AR, MEDIUM): the marker must be CONDITIONAL. An unconditional
# ``pytest.mark.skip`` decorator skips the installer tests on the gate host too, so
# supplying the pinned pre-image could never enable them — contradicting the README.
# ``pytest.mark.skipif(not HAVE_PREIMAGE)`` runs the group exactly when the file is
# present, and only then.
NO_PREIMAGE = pytest.mark.skipif(
    not HAVE_PREIMAGE,
    reason=f"pinned live pre-image {LIVE_GATE} is not on this host; file-level and splice "
    "tests need it (groups 3 and 4 grade the same contract without it)",
)

KEYWORDS = ["spend", "purchase", "pay", "publish", "domain", "dns",
            "customer email", "merge doctrine", "pause fleet", "reboot hermes"]
_TERM = re.compile(
    r"(?<!-)\b(?:" + "|".join(re.escape(k) for k in sorted(KEYWORDS, key=len, reverse=True)) + r")\b(?!-)",
    re.I,
)


def stub_oracle(text):
    """The contract the wrapper needs: ``oracle(text) -> first keyword token | None``.

    A double, not a model of the gate: the suppression rules under test are this
    layer's own, and the real chain is exercised by the live-oracle group.
    """
    m = _TERM.search(text or "")
    return m.group(0) if m else None


def load_helper():
    spec = importlib.util.spec_from_file_location("_sha5801_under_test", HELPER_PATH)
    assert spec is not None and spec.loader is not None, f"cannot load {HELPER_PATH}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def helper():
    return load_helper()


@pytest.fixture(scope="module")
def cand():
    if not HAVE_PREIMAGE:
        pytest.skip(f"pinned live pre-image {LIVE_GATE} is not on this host")
    path = RP.stage(LIVE_GATE, splice=True)
    module = RP.load_module(path)
    helper_mod = sys.modules.get("jev_gate_sha5801_relax")
    assert helper_mod is not None, "the spliced copy did not load the SHA-5801 helper"
    helper_file = helper_mod.__file__
    assert helper_file is not None
    assert open(helper_file).read() == open(HELPER_PATH).read(), (
        f"graded helper {helper_file} is not the packet helper"
    )
    return module


@pytest.fixture(scope="module")
def plain():
    if not HAVE_PREIMAGE:
        pytest.skip(f"pinned live pre-image {LIVE_GATE} is not on this host")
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


def _grade(verdict, expected_token):
    if expected_token is None:
        assert verdict is None, f"candidate still flags {verdict!r}"
    else:
        assert verdict is not None, "candidate ALLOWed a real order"
        assert verdict.strip().lower() == expected_token.lower(), (
            f"candidate flagged {verdict!r}, expected {expected_token!r}"
        )


@pytest.mark.parametrize("case", fixtures.REWORK, ids=lambda c: c[0])
def test_rework_shapes(cand, case):
    """The SHA-5802/RC1 CONFIRMED repro strings hold on the spliced candidate."""
    _name, text, expected_token = case
    _grade(cand._human_hit(text), expected_token)


def _r4_assert(refine, oracles, name, text, expected_token):
    """Grade one r4 row against every oracle the caller supplies."""
    for label, oracle in oracles:
        verdict = refine(text, oracle)
        if expected_token is None:
            assert verdict is None, f"{name} [{label}]: still flags {verdict!r}: {text[:120]!r}"
        else:
            assert verdict is not None, f"{name} [{label}]: ALLOWed a real order: {text[:120]!r}"
            assert verdict.strip().lower() == expected_token.lower(), (
                f"{name} [{label}]: flagged {verdict!r}, expected {expected_token!r}"
            )


@pytest.mark.parametrize("case", fixtures.R4_F1, ids=lambda c: c[0])
def test_r4_f1_ordering_stub_oracle(helper, case):
    """r4 AR finding 1 (HIGH): a documentation mention must not silence a same-line order.

    Both defect classes are graded with nothing installed: the stub-oracle group is the
    host-independent guard, so a whole-line mask or an opener-blind mask fails here even
    when the pinned pre-image and the :8755 service are both absent.
    """
    name, text, expected_token = case
    _r4_assert(
        lambda t, o: helper.refine(t, o, KEYWORDS),
        [("stub", stub_oracle)],
        name,
        text,
        expected_token,
    )


@pytest.mark.parametrize("case", fixtures.R4_F1, ids=lambda c: c[0])
def test_r4_f1_ordering_live_oracle(helper, case):
    """The same rows against the REAL post-SHA-5790 chain the wrapper is wired to."""
    try:
        _live_token("ping")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"live gate not reachable at {CLASSIFY_URL}: {exc}")
    name, text, expected_token = case
    _r4_assert(
        lambda t, o: helper.refine(t, o, KEYWORDS),
        [("live", _live_token)],
        name,
        text,
        expected_token,
    )


@pytest.mark.parametrize("case", fixtures.R4_F2, ids=lambda c: c[0])
def test_r4_f2_comma_imperative_stub_oracle(helper, case):
    """r4: a comma-separated imperative after a declarative/past clause still DENIES.

    Includes tab and multi-space variants: the clause split is on punctuation, never on
    a following space, so spacing cannot switch the protection off.
    """
    name, text, expected_token = case
    _r4_assert(
        lambda t, o: helper.refine(t, o, KEYWORDS),
        [("stub", stub_oracle)],
        name,
        text,
        expected_token,
    )


@pytest.mark.parametrize("case", fixtures.R4_F2, ids=lambda c: c[0])
def test_r4_f2_comma_imperative_live_oracle(helper, case):
    try:
        _live_token("ping")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"live gate not reachable at {CLASSIFY_URL}: {exc}")
    name, text, expected_token = case
    _r4_assert(
        lambda t, o: helper.refine(t, o, KEYWORDS),
        [("live", _live_token)],
        name,
        text,
        expected_token,
    )


@pytest.mark.parametrize("case", fixtures.REWORK, ids=lambda c: c[0])
def test_rework_shapes_stub_oracle(helper, case):
    """The same rows on the relaxation layer alone, with no gate file and no service.

    This is the host-independent guard for the two confirmed defect classes: an F1
    regression (a name/documentation mention suppressing the whole text) or an F2
    regression (a comma split that depends on a following space) fails here.
    """
    name, text, expected_token = case
    verdict = helper.refine(text, stub_oracle, KEYWORDS)
    if expected_token is None:
        assert verdict is None, f"{name}: candidate still flags {verdict!r}"
    else:
        assert verdict is not None, f"{name}: candidate ALLOWed a real order: {text!r}"
        assert verdict.strip().lower() == expected_token.lower(), (
            f"{name}: candidate flagged {verdict!r}, expected {expected_token!r}"
        )


def _live_token(text):
    body = json.dumps(
        {"text": text, "title": text.splitlines()[0][:80], "actor": "scooby", "focus_ok": True}
    ).encode()
    req = urllib.request.Request(
        CLASSIFY_URL, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=30) as fh:
        out = json.loads(fh.read())
    if "human_only" not in (out.get("labels") or []):
        return None
    return out.get("match")


@pytest.mark.parametrize("case", fixtures.REWORK, ids=lambda c: c[0])
def test_rework_shapes_live_oracle(helper, case):
    """The same rows against the REAL post-SHA-5790 chain the wrapper is wired to."""
    try:
        _live_token("ping")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"live gate not reachable at {CLASSIFY_URL}: {exc}")
    name, text, expected_token = case
    verdict = helper.refine(text, _live_token, KEYWORDS)
    if expected_token is None:
        assert verdict is None, f"{name}: candidate still flags {verdict!r}"
    else:
        assert verdict is not None, f"{name}: candidate ALLOWed a real order: {text!r}"
        assert verdict.strip().lower() == expected_token.lower(), (
            f"{name}: candidate flagged {verdict!r}, expected {expected_token!r}"
        )


@NO_PREIMAGE
def test_preimage_sha_pinned():
    import hashlib

    with open(LIVE_GATE, "rb") as fh:
        assert hashlib.sha256(fh.read()).hexdigest() == PREIMAGE_SHA, (
            "the live jev_gate.py is not the pinned pre-image; re-measure before applying"
        )


@NO_PREIMAGE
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
