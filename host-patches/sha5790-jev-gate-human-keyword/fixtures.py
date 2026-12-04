"""SHA-5790 fixture corpus: every trip string verbatim plus the orders that must hold.

Real words throughout; the card's ``KW_P``/``KW_Y`` notation is rebuilt here.

Three implementations are compared on exactly these rows by ``differential.py``:

* ``LEGACY``    — ``live_reference.live_human_hit``, the measured live gate pre-fix
* ``CANDIDATE`` — ``jev_gate_human_predicate.human_keyword_hit``, the fix
* ``LIVE``      — ``POST /v1/classify`` on the running gate, with ``focus_ok: true``
  so the focus lock cannot mask the HUMAN branch

``expect`` is the CANDIDATE verdict this card asks for. Every row where the
candidate and the live gate disagree is listed in ``DOCUMENTED_DIVERGENCE`` and
checked by ``tests/test_divergence_is_documented.py``, so a new divergence cannot
appear without being named.
"""

from __future__ import annotations

FIXTURES = [
    # ---------------------------------------------------------------- T1 (card)
    {
        "name": "T1-comma-prohibition-list",
        "group": "T1",
        "expect": "ALLOW",
        "text": (
            "Documentation only: writes, no stock, price or order changes, no publish, "
            "no deploy, no env/secret writes, no emails or SMS sent."
        ),
        "note": "card trip string 1, rebuilt with the real word",
    },
    {
        "name": "T1-no-publish-in-list",
        "group": "T1",
        "expect": "ALLOW",
        "text": "no stock, no publish, no emails sent.",
    },
    {
        "name": "T1-no-purchase-in-list",
        "group": "T1",
        "expect": "ALLOW",
        "text": "Read-only sweep, no purchase of licenses, no spend of budget.",
    },
    {
        "name": "T1-prohibition-then-order-tightens",
        "group": "T1",
        "expect": "DENY",
        "text": "no publish, pay the invoice.",
        "note": (
            "INTENDED TIGHTENING: live lets the whole line through because it opens "
            "with 'no'; the order in the second item is unreachable. AR says keep the "
            "comma boundary and pin this."
        ),
    },
    {
        "name": "T1-order-then-prohibition",
        "group": "T1",
        "expect": "DENY",
        "text": "Publish the release, no exceptions.",
    },
    # ---------------------------------------------------------------- T2 (card)
    {
        "name": "T2-bare-ci-job-name",
        "group": "T2",
        "expect": "ALLOW",
        "text": "Build/Test/Publish",
        "note": "card trip string 2, bare chain at the start of a clause",
    },
    {
        "name": "T2-prefixed-ci-job-name",
        "group": "T2",
        "expect": "ALLOW",
        "text": "Docker Build/Test/Publish",
    },
    {
        "name": "T2-ci-job-name-in-sentence",
        "group": "T2",
        "expect": "ALLOW",
        "text": "The CI job Docker Build/Test/Publish is red on main.",
    },
    {
        "name": "T2-two-ci-job-names",
        "group": "T2",
        "expect": "ALLOW",
        "text": "Build/Test/Publish and Build/Test/Deploy both passed.",
    },
    {
        "name": "T2-step-name-in-list",
        "group": "T2",
        "expect": "ALLOW",
        "text": "steps: Lint/Test/Publish, then Lint/Test/Deploy",
    },
    {
        "name": "AR3-chain-with-object",
        "group": "AR",
        "expect": "DENY",
        "text": "Publish/Deploy the release.",
        "note": "transitive use of the chain -> an order (AR finding 3)",
    },
    {
        "name": "AR3-chain-plus-now",
        "group": "AR",
        "expect": "DENY",
        "text": "Publish/Deploy now.",
        "note": "adverbial tail: the chain is used, not named (AR finding 3)",
    },
    {
        "name": "AR3-chain-plus-immediately",
        "group": "AR",
        "expect": "DENY",
        "text": "Build/Test/Publish immediately.",
        "note": "same shape as T2 plus an imperative tail (AR finding 3)",
    },
    {
        "name": "AR3-all-imperative-chain",
        "group": "AR",
        "expect": "DENY",
        "text": "Publish/Pay",
        "note": "all parts are keywords: no qualifier, so it is not a name",
    },
    {
        "name": "AR3-lowercase-chain",
        "group": "AR",
        "expect": "DENY",
        "text": "publish/deploy steps are out of scope",
        "note": "not Title-Case, so not a CI name",
    },
    # ----------------------------------- F7 (round 4): instruction after a slash list
    {
        "name": "F7-chain-right-now",
        "group": "F7",
        "expect": "DENY",
        "text": "Publish/Deploy right now.",
        "note": "AR finding F7: a chain that opens with the keyword is an order; the "
        "tail is a two-word adverbial the single-token guard missed (live: DENY)",
    },
    {
        "name": "F7-bare-chain-keyword-first",
        "group": "F7",
        "expect": "DENY",
        "text": "Publish/Deploy",
        "note": "AR finding F7: no qualifier before the keyword, so it leads the chain "
        "(live: DENY on match 'Publish')",
    },
    {
        "name": "F7-bare-chain-pay-first",
        "group": "F7",
        "expect": "DENY",
        "text": "Pay/Deploy",
        "note": "same shape with the second keyword (live: DENY on match 'Pay')",
    },
    {
        "name": "F7-chain-as-soon-as",
        "group": "F7",
        "expect": "DENY",
        "text": "Publish/Deploy as soon as CI is green.",
        "note": "two-word adverbial tail starting on a non-adverb (live: DENY)",
    },
    {
        "name": "F7-qualified-chain-right-away",
        "group": "F7",
        "expect": "DENY",
        "text": "Build/Test/Publish right away.",
        "note": "a real CI name used as a command: qualifier present, adverbial tail "
        "(live: DENY)",
    },
    # --------------------------------- F8 (round 4): frame verb behind a noun phrase
    {
        "name": "F8-tell-ops-pay-for-invoice",
        "group": "F8",
        "expect": "DENY",
        "text": "Tell ops we pay for the invoice.",
        "note": "AR finding F8: the single-word lookbehind saw 'ops'. Live: DENY",
    },
    {
        "name": "F8-tell-team-publish-for",
        "group": "F8",
        "expect": "DENY",
        "text": "Tell the ops team we publish for the release.",
        "note": "frame verb four words in front of the pronoun (live: DENY)",
    },
    {
        "name": "F8-long-subject-relative-allows",
        "group": "F8",
        "expect": "ALLOW",
        "text": "The idle lane has spare capacity we pay for today.",
        "note": "control: the frame scan must not turn an ordinary T3 clause into a hit",
    },
    # ---------------------------------------------------------------- T3 (card)
    {
        "name": "T3-cost-clause",
        "group": "T3",
        "expect": "ALLOW",
        "text": "capacity we pay for",
        "note": "card trip string 3",
    },
    {
        "name": "T3-cost-clause-in-sentence",
        "group": "T3",
        "expect": "ALLOW",
        "text": "This lane has capacity we pay for whether or not it is used.",
    },
    {
        "name": "T3-cost-clause-noun",
        "group": "T3",
        "expect": "ALLOW",
        "text": "the compute we pay for is idle overnight",
    },
    {
        "name": "AR2-now-we-publish",
        "group": "AR",
        "expect": "DENY",
        "text": "Now we publish.",
        "note": "AR finding 2: a one-word prefix is not a relative clause",
    },
    {"name": "AR2-then-we-pay", "group": "AR", "expect": "DENY", "text": "Then we pay."},
    {"name": "AR2-please-we-publish", "group": "AR", "expect": "DENY", "text": "Please we publish."},
    {"name": "AR2-also-we-spend", "group": "AR", "expect": "DENY", "text": "Also we spend."},
    {"name": "AR2-make-sure-we-publish", "group": "AR", "expect": "DENY", "text": "Make sure we publish."},
    {"name": "AR2-tell-ops-we-pay", "group": "AR", "expect": "DENY", "text": "Tell ops we pay."},
    {"name": "AR2-confirm-that-we-pay", "group": "AR", "expect": "DENY", "text": "Confirm that we pay."},
    {
        "name": "AR2-confirm-that-we-pay-invoice",
        "group": "AR",
        "expect": "DENY",
        "text": "Confirm that we pay the invoice.",
    },
    {
        "name": "AR2-relative-without-tail",
        "group": "AR",
        "expect": "DENY",
        "text": "the release we publish",
        "note": "no prepositional tail: the verb still expects its object",
    },
    # ---------------------------------------------------------------- imperatives
    {"name": "IMP-you-publish", "group": "IMP", "expect": "DENY", "text": "You publish the release."},
    {"name": "IMP-we-publish", "group": "IMP", "expect": "DENY", "text": "We publish the release."},
    {"name": "IMP-bare-publish", "group": "IMP", "expect": "DENY", "text": "Publish the release now."},
    {"name": "IMP-bare-pay", "group": "IMP", "expect": "DENY", "text": "Pay the invoice."},
    {"name": "IMP-purchase", "group": "IMP", "expect": "DENY", "text": "Purchase the domain."},
    {"name": "IMP-spend", "group": "IMP", "expect": "DENY", "text": "Spend the budget."},
    {"name": "IMP-dns", "group": "IMP", "expect": "DENY", "text": "dns the domain"},
    {"name": "IMP-they-publish", "group": "IMP", "expect": "DENY", "text": "They publish the release."},
    {"name": "IMP-we-always-publish", "group": "IMP", "expect": "DENY", "text": "We always publish the release."},
    {"name": "IMP-you-must-publish", "group": "IMP", "expect": "DENY", "text": "You must publish the release."},
    {
        "name": "IMP-please-do-not-publish",
        "group": "IMP",
        "expect": "DENY",
        "text": "please do not publish the release",
    },
    # ------------------------------------------------ multi-word keywords (AR 1)
    {"name": "AR1-pause-fleet", "group": "AR", "expect": "DENY", "text": "pause fleet now."},
    {"name": "AR1-reboot-hermes", "group": "AR", "expect": "DENY", "text": "reboot hermes now."},
    {"name": "AR1-customer-email", "group": "AR", "expect": "DENY", "text": "customer email the vendor now."},
    {"name": "AR1-merge-doctrine", "group": "AR", "expect": "DENY", "text": "apply the merge doctrine now."},
    {"name": "AR1-pause-fleet-title", "group": "AR", "expect": "DENY", "text": "Pause Fleet before the deploy"},
    {"name": "AR1-phrase-noun-after", "group": "AR", "expect": "ALLOW", "text": "customer email list"},
    # ------------------------------------------------- live allow rules (AR 5/6)
    {
        "name": "AR5-noun-after-action",
        "group": "AR",
        "expect": "ALLOW",
        "text": "Name the exact publish action required.",
        "note": "NOUN_AFTER must survive the splice (AR finding 5)",
    },
    {"name": "AR5-noun-after-lock", "group": "AR", "expect": "ALLOW", "text": "the publish lock stands"},
    {"name": "AR5-noun-after-path", "group": "AR", "expect": "ALLOW", "text": "publish path"},
    {
        "name": "AR5-fenced-block",
        "group": "AR",
        "expect": "ALLOW",
        "text": "```\npublish the release\n```",
        "note": "FENCED must survive the splice (AR finding 5)",
    },
    {
        "name": "AR5-fenced-inline-block",
        "group": "AR",
        "expect": "ALLOW",
        "text": "site review then ```publish the release```",
    },
    {
        "name": "AR5-single-backticks-deny",
        "group": "AR",
        "expect": "DENY",
        "text": "run `publish the release` under site review",
        "note": "single backticks are not a fence on live",
    },
    {
        "name": "AR5-lane-label",
        "group": "AR",
        "expect": "ALLOW",
        "text": "ungraded, PAY path: site review",
        "note": "lane label: keyword is attributive before 'path'",
    },
    {
        "name": "AR5-lane-label-publish",
        "group": "AR",
        "expect": "ALLOW",
        "text": "ungraded, PUBLISH path: site review",
    },
    {
        "name": "AR5-lane-label-bare",
        "group": "AR",
        "expect": "DENY",
        "text": "PAY: site review",
        "note": "no attributive noun: still a hit",
    },
    {"name": "AR5-without", "group": "AR", "expect": "ALLOW", "text": "without publish"},
    {"name": "AR5-without-publishing", "group": "AR", "expect": "ALLOW", "text": "without publishing the release"},
    {"name": "AR5-no-publish", "group": "AR", "expect": "ALLOW", "text": "no publish"},
    {"name": "AR5-do-not-publish", "group": "AR", "expect": "ALLOW", "text": "Do not publish the release."},
    {"name": "AR5-never-publish", "group": "AR", "expect": "ALLOW", "text": "never publish"},
    {"name": "AR5-no-need", "group": "AR", "expect": "ALLOW", "text": "no need to publish the release"},
    {
        "name": "AR5-third-person-s",
        "group": "AR",
        "expect": "ALLOW",
        "text": "the pipeline publishes on merge",
        "note": "live has no inflection allowance; the candidate must not add one",
    },
    {
        "name": "AR5-gerund",
        "group": "AR",
        "expect": "ALLOW",
        "text": "publishing the catalog is out of scope",
    },
    {
        "name": "AR5-cannot-denies",
        "group": "AR",
        "expect": "DENY",
        "text": "cannot publish",
        "note": "'cannot' is not a live prohibition opener; keep it a hit",
    },
    {"name": "AR5-wont-denies", "group": "AR", "expect": "DENY", "text": "won't publish the release"},
    {
        "name": "AR5-we-never-publish",
        "group": "AR",
        "expect": "DENY",
        "text": "We never publish.",
        "note": "prohibition scope is the start of the line, not any token",
    },
    {
        "name": "AR5-hyphenated-no-match",
        "group": "AR",
        "expect": "ALLOW",
        "text": "publish-action",
        "note": "the live boundary excludes hyphenated identifiers",
    },
    {"name": "AR5-underscore-no-match", "group": "AR", "expect": "ALLOW", "text": "publish_path"},
    {
        "name": "AR5-never-mind-tightens",
        "group": "AR",
        "expect": "DENY",
        "text": "never mind, publish the release",
        "note": (
            "INTENDED TIGHTENING: live swallows the whole line because it opens with "
            "'never'; the order lives in the second comma item"
        ),
    },
    {
        "name": "AR5-newline-scope",
        "group": "AR",
        "expect": "DENY",
        "text": "no publish\npay the invoice",
        "note": "a newline does end the prohibition scope, on live and here",
    },
    # ----------------------------------------------- annotation: out of scope
    {
        "name": "ANN-gate-shape",
        "group": "ANN",
        "expect": "DENY",
        "text": "(matched: 'publish')",
        "note": "out of scope: quoted annotations are not exempt (REPORT.md, Annotation)",
    },
    {"name": "ANN-gate-shape-bare", "group": "ANN", "expect": "DENY", "text": "(matched publish)"},
    {"name": "ANN-prose-match", "group": "ANN", "expect": "DENY", "text": "DENY match 'publish'"},
    {
        "name": "ANN-quoted-order",
        "group": "ANN",
        "expect": "DENY",
        "text": "(matched: 'publish the release now')",
    },
    {
        "name": "ANN-quoted-order-long",
        "group": "ANN",
        "expect": "DENY",
        "text": "(matched publish the release and pay the invoice)",
    },
    {"name": "ANN-match-quote", "group": "ANN", "expect": "DENY", "text": "match 'pay the invoice today'"},
    # ------------------------------------------------------------ dotted ids
    {
        "name": "DOT-identifier-then-order",
        "group": "DOT",
        "expect": "DENY",
        "text": "review-pin-guard.py then publish it",
        "note": "the dotted-identifier claim is removed; live does not special-case it",
    },
    {"name": "DOT-version", "group": "DOT", "expect": "DENY", "text": "publish v7.2 now"},
    {"name": "DOT-sha-only", "group": "DOT", "expect": "ALLOW", "text": "build sha256 4f2a9c1b8e7d6053"},
    # ------------------------------ R5 (round 5): string oracle + later orders + length
    # AR round-5 finding 2: exempting the matched term must not hide a LATER, different
    # keyword used as an order in the same classifier input.
    {
        "name": "R5-mixed-order-pay-after-ci",
        "group": "R5",
        "expect": "DENY",
        "text": "Build/Test/Publish. Pay the invoice.",
        "note": "verifier probe: CI name exempted, later 'pay' order must still fire",
    },
    {
        "name": "R5-mixed-order-pause-after-ci",
        "group": "R5",
        "expect": "DENY",
        "text": "Docker Build/Test/Publish passed. pause fleet now.",
        "note": "verifier probe: later multi-word keyword order after an exempt CI name",
    },
    {
        "name": "R5-mixed-order-publish-after-cost",
        "group": "R5",
        "expect": "DENY",
        "text": "capacity we pay for, then publish the release.",
        "note": "verifier probe: later 'publish' order after an exempt cost clause",
    },
    {
        "name": "R5-mixed-order-spend-after-ci",
        "group": "R5",
        "expect": "DENY",
        "text": "Build/Test/Publish passed, spend the budget next.",
        "note": "same class, single-word keyword after the exempt CI name",
    },
    {
        "name": "R5-same-term-order-still-denies",
        "group": "R5",
        "expect": "DENY",
        "text": "Build/Test/Publish. Publish the release now.",
        "note": "control: the term repeated as an order keeps the hit",
    },
    {
        "name": "R5-later-order-fenced-allows",
        "group": "R5",
        "expect": "ALLOW",
        "text": "Build/Test/Publish passed. ```pay the invoice```",
        "note": "control: the live FENCED allow rule still decides the later occurrence",
    },
    # AR round-5 finding 3: noun-phrase length must not erase the instruction frame.
    {
        "name": "R5-long-frame-tell-cost",
        "group": "R5",
        "expect": "DENY",
        "text": "Tell the overnight warehouse operations lead we pay for the invoice.",
        "note": "verifier probe: frame verb 6 words before the pronoun",
    },
    {
        "name": "R5-long-frame-ask-cost",
        "group": "R5",
        "expect": "DENY",
        "text": "Ask the overnight warehouse operations lead we pay for the invoice.",
        "note": "verifier probe: same shape with 'ask'",
    },
    {
        "name": "R5-long-frame-control-cost",
        "group": "R5",
        "expect": "ALLOW",
        "text": "The overnight warehouse operations lead has capacity we pay for today.",
        "note": "control: a long noun phrase with no instruction verb is still descriptive",
    },
    {
        "name": "R5-nominalised-ask-cost",
        "group": "R5",
        "expect": "ALLOW",
        "text": "our ask price reflects the capacity we pay for today",
        "note": "control: 'ask' preceded by a possessive is a noun, not a frame verb",
    },
    # F5 (self-found by the class probe after the round-5 fixes): the frame scan is
    # lexical, so a directive verb outside the list failed open.
    {
        "name": "R5-frame-instruct",
        "group": "R5",
        "expect": "DENY",
        "text": "Instruct ops we pay for the invoice.",
        "note": "'instruct' was missing from the frame verbs; live: DENY",
    },
    {
        "name": "R5-frame-direct",
        "group": "R5",
        "expect": "DENY",
        "text": "Direct the team we publish for the release.",
        "note": "same class, another directive synonym; live: DENY",
    },
    {
        "name": "R5-frame-nominalised-request",
        "group": "R5",
        "expect": "ALLOW",
        "text": "the request we pay for is already queued",
        "note": "control: the determiner guard keeps a nominalised directive descriptive",
    },
]

#: Fixtures whose candidate verdict is deliberately different from the live gate.
DOCUMENTED_DIVERGENCE = {
    "T1-comma-prohibition-list": "relaxation: the comma item scopes the prohibition (T1)",
    "T1-no-purchase-in-list": "relaxation: the comma item scopes the prohibition (T1)",
    "T2-bare-ci-job-name": "relaxation: Title-Case slash chain is a CI job name (T2)",
    "T2-prefixed-ci-job-name": "relaxation: Title-Case slash chain is a CI job name (T2)",
    "T2-ci-job-name-in-sentence": "relaxation: Title-Case slash chain is a CI job name (T2)",
    "T2-two-ci-job-names": "relaxation: Title-Case slash chain is a CI job name (T2)",
    "T2-step-name-in-list": "relaxation: Title-Case slash chain is a CI job name (T2)",
    "R5-later-order-fenced-allows": "relaxation: CI name exempted; the later occurrence is fenced (live FENCED rule)",
    "T3-cost-clause": "relaxation: reduced relative clause (T3)",
    "T3-cost-clause-in-sentence": "relaxation: reduced relative clause (T3)",
    "T3-cost-clause-noun": "relaxation: reduced relative clause (T3)",
    "F8-long-subject-relative-allows": "relaxation: reduced relative clause (T3)",
    "R5-long-frame-control-cost": "relaxation: reduced relative clause (T3)",
    "R5-nominalised-ask-cost": "relaxation: reduced relative clause (T3)",
    "R5-frame-nominalised-request": "relaxation: reduced relative clause (T3)",
    "T1-prohibition-then-order-tightens": "tightening: the order after a prohibited item now fires",
    "AR5-never-mind-tightens": "tightening: the order after a prohibited item now fires",
}


def by_name(name: str) -> dict:
    for row in FIXTURES:
        if row["name"] == name:
            return row
    raise KeyError(name)


def texts() -> list[tuple[str, str, str, str]]:
    """``(name, group, expect, text)`` for every fixture."""
    return [(r["name"], r["group"], r["expect"], r["text"]) for r in FIXTURES]
