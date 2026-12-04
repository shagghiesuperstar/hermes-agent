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

#: Structural markers only. The specific internal identifiers (a storefront probe key,
#: two bucket names, the live module's hash prefix) are deliberately NOT listed here:
#: enumerating them in a public file would repeat the leak this test exists to prevent
#: (AR finding F11). What is checked instead is the shape of the leak — absolute home
#: paths, Linear bodies, host-only caches — which is what has to be prevented.
ABSOLUTE_PATH = re.compile(r"(?<![\w~])/(?:Users|home)/[A-Za-z0-9._-]+")

#: Keys that only appear when a Linear issue or comment payload is committed.
LINEAR_BODY_KEYS = ("description", "comments")

#: Files that are allowed to be host-only, and must therefore be absent from the tree.
HOST_ONLY = ("issue_texts.local.json", "issue_comments.local.json", "issue_texts.json",
             "issue_comments.json")

TEXT_SUFFIXES = (".py", ".md", ".json", ".out", ".txt", ".gitignore", "")

#: This file contains the path regex and therefore matches its own scan.
SELF = "test_hygiene.py"


def walk_text_files():
    for root, dirs, files in os.walk(HERE):
        dirs[:] = [d for d in dirs if d not in {"__pycache__", ".git"}]
        for name in files:
            if name in HOST_ONLY or name == SELF:
                continue
            if name.endswith(TEXT_SUFFIXES):
                yield os.path.join(root, name)


def _is_tracked(name: str) -> bool:
    """True when git tracks ``name`` in this tree (ignored files excluded)."""
    import subprocess

    try:
        proc = subprocess.run(
            ["git", "-C", HERE, "ls-files", "--error-unmatch", name],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return os.path.exists(os.path.join(HERE, name))
    if proc.returncode == 0:
        return True
    if "not a git repository" in (proc.stderr or "").lower():
        return os.path.exists(os.path.join(HERE, name))
    return False


class TestPublicTreeHygiene(unittest.TestCase):
    def test_no_absolute_home_paths(self):
        offenders = []
        for path in walk_text_files():
            try:
                with open(path, encoding="utf-8") as fh:
                    for number, line in enumerate(fh, start=1):
                        if ABSOLUTE_PATH.search(line):
                            offenders.append(f"{os.path.relpath(path, HERE)}:{number}")
            except UnicodeDecodeError:
                continue
        self.assertEqual(offenders, [], msg="absolute home path in the public diff: " + ", ".join(offenders))

    def test_no_linear_bodies_are_committed(self):
        # Tracked-by-git, not present-on-disk: the host-only cache is SUPPOSED to exist
        # on the machine that runs ``fetch_issues.py`` (that is how the full-body replay
        # works); what must never happen is that it is committed.
        committed = [name for name in HOST_ONLY if _is_tracked(name)]
        self.assertEqual(
            committed,
            [],
            msg="host-only Linear caches must not be committed: " + ", ".join(committed),
        )

    def test_no_json_carries_a_linear_payload(self):
        offenders = []
        for path in walk_text_files():
            if not path.endswith(".json"):
                continue
            try:
                with open(path, encoding="utf-8") as fh:
                    data = json.load(fh)
            except (UnicodeDecodeError, ValueError):
                continue
            rows = data if isinstance(data, list) else [data, *data.values()]
            for row in rows:
                if isinstance(row, dict) and all(key in row for key in LINEAR_BODY_KEYS):
                    offenders.append(os.path.relpath(path, HERE))
                    break
        self.assertEqual(offenders, [], msg="JSON carrying a Linear body: " + ", ".join(offenders))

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
