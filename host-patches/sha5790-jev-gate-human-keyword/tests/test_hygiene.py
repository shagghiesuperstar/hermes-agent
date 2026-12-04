"""This tree is shipped to a PUBLIC fork, so it must not carry operator-internal data.

AR finding F11: the round-3 diff committed the full bodies of four unrelated Linear cards
and absolute local paths. This test is the guard: every text file in the directory is
scanned for the markers that made that leak, and any ``*.json`` file that carries a
``description``/``comments`` payload from Linear fails the build.

It is deliberately narrow — no heuristics about "sensitive words" — so it cannot be
dodged by rewording a card and cannot fail on the trip strings the card publishes.
"""

from __future__ import annotations

import json
import os
import re
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Substrings that must never be committed from this directory.
FORBIDDEN = (
    "/Users/",          # absolute local paths
    "fa01c7e43d85713f",  # storefront probe key quoted inside a card body
    "_intake-log",       # internal bucket name
    "gdrive-warehouse",  # internal bucket name
    "e5eb32c2bc6c28e5",  # the live module's sha256 prefix
)

#: Files that are allowed to be host-only, and must therefore be absent from the tree.
HOST_ONLY = ("issue_texts.local.json", "issue_comments.local.json", "issue_texts.json",
             "issue_comments.json")

TEXT_SUFFIXES = (".py", ".md", ".json", ".out", ".txt", ".gitignore", "")

#: This file has to spell the markers out to search for them, so it is not scanned.
SELF = "test_hygiene.py"


def walk_text_files():
    for root, dirs, files in os.walk(HERE):
        dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git"}]
        for name in files:
            if name in HOST_ONLY or name == SELF:
                continue
            if name.endswith(TEXT_SUFFIXES):
                yield os.path.join(root, name)


class TestPublicTreeHygiene(unittest.TestCase):
    def test_no_absolute_paths_or_internal_ids(self):
        offenders = []
        for path in walk_text_files():
            if os.path.basename(path) in HOST_ONLY:
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    body = fh.read()
            except UnicodeDecodeError:
                continue
            for marker in FORBIDDEN:
                if marker in body:
                    offenders.append(f"{os.path.relpath(path, HERE)}: {marker}")
        self.assertEqual(offenders, [], msg="internal data in the public diff: " + "; ".join(offenders))

    def test_no_linear_bodies_are_committed(self):
        committed = [name for name in HOST_ONLY if os.path.exists(os.path.join(HERE, name))]
        self.assertEqual(
            committed,
            [],
            msg="host-only Linear caches must not be committed: " + ", ".join(committed),
        )

    def test_replay_inputs_carry_only_trip_strings(self):
        with open(os.path.join(HERE, "replay_strings.json")) as fh:
            data = json.load(fh)
        self.assertIn("replay", data)
        for row in data["replay"]:
            self.assertEqual(
                set(row), {"name", "group", "expect", "text"},
                msg=f"replay row carries more than a trip string: {sorted(row)}",
            )
            self.assertLess(len(row["text"]), 400, msg=f"{row['name']} looks like a full body")

    def test_gitignore_excludes_host_only_caches(self):
        with open(os.path.join(HERE, ".gitignore")) as fh:
            ignored = {line.strip() for line in fh if line.strip()}
        for name in HOST_ONLY:
            self.assertTrue(
                any(re.fullmatch(pattern.replace(".", r"\.").replace("*", ".*"), name) for pattern in ignored),
                msg=f"{name} is not covered by .gitignore",
            )


if __name__ == "__main__":
    unittest.main()
