"""Canonical "is this card a review?" contract, shared by dispatch and the review gate.

SHA-5749 AR r8 (findings 1+2): the dispatcher must classify a card as a review even when
the host gate file exists but cannot be imported, because that is exactly when admission
has to fail closed for reviews and stay open for ordinary work. The r7 fallback hand-copied
the gate's reviewer-profile set (4 of its 8 names) and invented its own title regex
(``\\breview\\b``), so a broken gate admitted review cards for ``verifier`` /
``meridian-warden`` / ``reverser`` / ``slophammer`` and every ``AR:`` / ``RE-AR`` / ``AR-MM``
title, while refusing ordinary cards whose titles merely said "review" -- including
SHA-5749's own card.

One definition, two readers: this module is the fallback's source, and
``tests/hermes_cli/test_sha5749_review_contract_parity.py`` loads the SHIPPED gate
(``host-patches/sha5749-review-independence/review_independence.py``) and fails the suite
if the gate's own set or title predicate ever drifts from this one. Prose said "never a
fork" and the fork still shipped; the parity test is the mechanical check.

Do not widen the title predicate to a bare word: a builder card may legitimately contain
"review" in its title (SHA-5749's own does). Review titles are the ones the gate recognises.
"""

from __future__ import annotations

import re

# The gate's complete reviewer-profile set (review_independence._REVIEWER_PROFILES).
REVIEWER_PROFILES = frozenset({
    "redcell",
    "adversary",
    "reviewer",
    "critic",
    "verifier",
    "reverser",
    "slophammer",
    "meridian-warden",
})

# The gate's review-title predicate: a leading [AR / AR / RE-AR token, plus the two
# fleet title idioms that carry the token later ("AR-VERIFY ...", "AR-MM ...").
REVIEW_TITLE_RE = re.compile(r"^\s*\[?(?:RE-)?AR\b", re.IGNORECASE)
REVIEW_TITLE_MARKERS = ("ar-verify", "ar-mm")


def is_review_title(title: str) -> bool:
    low = (title or "").lower()
    return bool(REVIEW_TITLE_RE.search(title or "")) or any(
        marker in low for marker in REVIEW_TITLE_MARKERS
    )


def is_reviewer_profile(assignee: str) -> bool:
    return (assignee or "").strip().lower() in REVIEWER_PROFILES


def looks_like_review(title: str, assignee: str) -> bool:
    """True when a row is a review card by the same rules the gate applies."""
    return is_reviewer_profile(assignee) or is_review_title(title)
