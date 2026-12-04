"""SHA-5795 regressions: wrapper placement, string oracle, comma rule, import."""
import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "patch"))

import apply_sha5790  # noqa: E402
import jev_gate_sha5790_relax as relax  # noqa: E402


def _gate(text="publish the release"):
    nouns = ("changelog", "release", "invoice", "action", "lock", "path")

    def oracle(body):
        low = body.lower()
        for verb in ("publish", "pay"):
            at = low.find(verb)
            if at < 0:
                continue
            tail = low[at + len(verb):].lstrip()
            if tail.startswith(nouns):
                return None
            return verb
        return None
    return oracle


class Placement(unittest.TestCase):
    def test_wrapper_is_before_main(self):
        src = (
            "def _human_hit(text):\n    return text\n\n"
            "def main():\n    _human_hit('x')\n\n"
            "if __name__ == \"__main__\":\n    main()\n"
        )
        planned = apply_sha5790.plan(src)
        lines = planned["new_text"].splitlines()
        wrap = next(i for i, line in enumerate(lines) if line.startswith("def _human_hit("))
        main = next(i for i, line in enumerate(lines) if line.startswith('if __name__'))
        self.assertLess(wrap, main)

    def test_string_oracle_yields_the_term(self):
        self.assertEqual(relax._match_text("publish"), "publish")
        self.assertEqual(relax._match_text({"match": "pay"}), "pay")

    def test_ordinary_comma_body_stays_suppressed(self):
        keywords = {"publish", "pay", "deploy"}
        row = "no deploy, publish lock stands, site inventory"
        self.assertIsNone(relax.refine(row, _gate(), keywords))

    def test_order_after_prohibition_stays_a_hit(self):
        keywords = {"publish", "pay", "deploy"}
        row = "no publish, pay the invoice."
        self.assertEqual(relax.refine(row, _gate(), keywords), "pay")

    def test_internal_card_dumps_are_not_shipped(self):
        for name in ("issue_texts.json", "issue_comments.json"):
            self.assertFalse(os.path.exists(os.path.join(HERE, name)), name)


if __name__ == "__main__":
    unittest.main()
