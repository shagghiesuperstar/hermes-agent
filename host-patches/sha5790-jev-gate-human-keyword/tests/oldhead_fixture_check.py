"""Run the round-5 fixture rows against a checkout of an earlier head.

Usage: python3 oldhead_fixture_check.py <patch-dir>
Prints one line per row and the failing set, so a reviewer can see exactly which
rows the new fixtures add over the old head.
"""

import os
import sys

HERE = os.path.abspath(sys.argv[1])
sys.path.insert(0, HERE)

import fixtures  # noqa: E402
from jev_gate_human_predicate import human_keyword_hit, live_keywords  # noqa: E402

keywords = live_keywords()
groups = sys.argv[2:] or ["R5"]

failed = []
for fixture in fixtures.FIXTURES:
    if groups and fixture["group"] not in groups:
        continue
    got = "DENY" if human_keyword_hit(fixture["text"], keywords) else "ALLOW"
    ok = got == fixture["expect"]
    if not ok:
        failed.append(fixture["name"])
    print(f"{'ok  ' if ok else 'FAIL'} {got:<5} expect={fixture['expect']:<5} {fixture['name']}")

print()
print(f"rows: {len([f for f in fixtures.FIXTURES if not groups or f['group'] in groups])}  failed: {len(failed)}")
print("FAILED ROWS: " + ", ".join(failed) if failed else "FAILED ROWS: none")
sys.exit(1 if failed else 0)
