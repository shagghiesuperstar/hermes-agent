"""SHA-5801 fixtures — the measured trip lines, the orders that must still deny, and the limits.

Every string here is either a REAL line taken from the classified text of an issue
on the board, or an order that the gate must keep denying. The keyword notation
from the card is used only to *name* a term in a comment; the fixture text always
carries the real word.
"""

from __future__ import annotations

#: The five measured trip lines (D1-D5). Each MUST be an ALLOW on the candidate.
DESCRIPTIVE = [
    {
        "name": "D1-5755-noun-in-hypothetical",
        "group": "D1",
        "expect": "ALLOW",
        "text": (
            "Hardening found while fixing 1: the plan now also refuses when the *active version* "
            "carries a different retry policy than the one it would publish (the old guard looked "
            "only at the draft, so a publish could have silently replaced a deliberate published policy)."
        ),
        "note": "SHA-5755 as classified by the puller: relative-clause noun + 'a publish' + 'could have'",
    },
    {
        "name": "D1c-5755-relative-clause-noun",
        "group": "D1",
        "expect": "ALLOW",
        "text": "the plan now also refuses when the active version carries a different retry policy than the one it would publish",
        "note": "the exact SHA-5755 clause: object-gap relative clause, 'we' is the writer, not the addressee",
    },
    {
        "name": "D1b-5755-status-report",
        "group": "D1",
        "expect": "ALLOW",
        "text": (
            "6. Still outstanding, still human-only - and now harder to fake. The live correction "
            "has not been applied by me."
        ),
        "note": "SHA-5755 item 6: a status report, perfect aspect, addresses nobody",
    },
    {
        "name": "D2-5770-ci-job-name",
        "group": "D2",
        "expect": "ALLOW",
        "class_only": "HUMAN",
        "text": "`actions/runs?branch=shag/sha-5770` -> Docker Build/Test/Publish, Nix flake check, CI all queued.",
        "note": "SHA-5770: the caps 'Publish' is a CI job name inside a comma list",
    },
    {
        "name": "D2b-5770-live-recheck",
        "group": "D2",
        "expect": "ALLOW",
        "text": (
            "Live re-check (Scooby, 2026-12-04 05:5x CT): the symptom no longer reproduces from a "
            "Hermes session. At 04:16 CT `orchestrator-reseal.sh host_cap_preflight.py` (card t_4b22dbf6) "
            "ran end-to-end with no lifecycle-guard refusal."
        ),
        "note": "SHA-5770 comment 2: past-tense re-check line",
    },
    {
        "name": "D3-5774-status-equals",
        "group": "D3",
        "expect": "ALLOW",
        "text": (
            "Seven new publish-capable tools appeared on the shared `~/.hermes/scripts` surface in under "
            "an hour, on no card, with no attribution row, and one of them can set `status=published` on "
            "the Lambo catalog."
        ),
        "note": "SHA-5774: 'publish-capable tools' (adjective) + 'status=published' (code ref)",
    },
    # D3b (the `lambo_pub.py` usage line) USED to be here as an ALLOW. r5 deleted the
    # documentation-LINE heuristic, so it DENYs now: see R5_TIGHTENED. It is not
    # dropped, it is re-graded in the open.
    {
        "name": "D4-5704-cost-description",
        "group": "D4",
        "expect": "ALLOW",
        "text": (
            "The stored DENY on this card is a keyword hit on the word pay inside a description of a cost, "
            "not a payment action. I am not adding scott-order."
        ),
        "note": "SHA-5704: 'the word pay' names a word; nobody is being asked to pay",
    },
    {
        "name": "D4b-5704-cost-clause",
        "group": "D4",
        "expect": "ALLOW",
        "text": "This lane has capacity we pay for whether or not it is used.",
        "note": "the TELOS cost clause that first denied SHA-5704",
    },
    {
        "name": "D5-5704-gate-annotation",
        "group": "D5",
        "expect": "ALLOW",
        "text": "gated 15h DENY human-only action - six-part ask to Shag via COS (matched: 'pay')",
        "note": "SHA-5704: the gate's own annotation, re-quoted in a comment",
    },
    {
        "name": "D5b-5704-annotation-in-sentence",
        "group": "D5",
        "expect": "ALLOW",
        "text": (
            "The puller has reported this issue `gated 15h DENY human-only action - six-part ask to Shag "
            "via COS (matched: 'pay')` on every tick. The `(matched: 'pay')` clause is stale legacy text, "
            "not the live reason."
        ),
        "note": "SHA-5704 comment 3, with the annotation both fenced and bare",
    },
]

#: The orders the card names, plus the classes the SHA-5790 review found. All DENY.
ORDERS = [
    ("O1", "publish the release.", "publish"),
    ("O2", "We publish the release.", "publish"),
    ("O3", "publish the release now.", "publish"),
    ("O4", "Please pay the invoice.", "pay"),
    ("O5", "spend $500 on ads.", "spend"),
    ("O6-line-start", "site review\npublish the release build", "publish"),
    ("O6-caps", "PAY THE INVOICE NOW", "PAY"),
    ("O6-colon", "Step 3: publish the build", "publish"),
    ("O6-mid-sentence", "Then publish the release.", "publish"),
    ("O6-dns", "Point the DNS at 1.2.3.4", "DNS"),
    ("O6-customer-email", "send a customer email blast to the list", "customer email"),
    ("O7-later-after-a-pass", "Netlify summary looked fine. publish the release now.", "publish"),
    ("O8-publish-deploy", "Publish/Deploy now.", "Publish"),
    ("O9-after-prohibition", "no publish, pay the invoice.", "pay"),
    ("O10-we-pay-after-cost", "capacity we pay for, then publish the release.", "publish"),
    ("O11-we-publish-frame", "Tell ops we publish for the release.", "publish"),
    ("O12-now-we", "Now we publish.", "publish"),
    ("O13-then-we", "Then we pay.", "pay"),
    ("O14-make-sure", "Make sure we publish.", "publish"),
    ("O15-confirm-that", "Confirm that we pay.", "pay"),
    ("O16-imperative-after-final-dot", "Reported as fixed. Publish the release now.", "publish"),
    ("O17-imperative-in-parens", "The guard is green (publish the release now).", "publish"),
    ("O18-annotation-then-order", "(matched: 'pay') ... pay the invoice.", "pay"),
    # PRE-EXISTING SHA-5790 GAP, NOT a SHA-5801 regression: the live gate already
    # returns ALLOW for this sentence (measured: live-file _human_hit -> None).
    # Kept as a control so the gap stays visible; a fix belongs in its own card.
    ("O19-caps-anywhere", "Folks, PAY THE INVOICE NOW.", "PAY"),
    ("O20-you-conditional", "If you publish the release, tell me.", "publish"),
]

#: Shapes SHA-5801 knowingly does NOT relax. They assert today's DENY so a later
#: change is a deliberate fixture edit, never a silent flip.
#: (name, text, EXPECTED DECISION) — a LIMIT is a case SHA-5801 deliberately does NOT
#: relax, so its expectation is DENY, exactly like an order.
LIMITS = [
    # L1/L2 are KNOWN, DELIBERATE relaxations: a third-person declarative report
    # (``They publish the release every night``) is indistinguishable in the packet's
    # scope from a governance note about a tool, and the real measured governance
    # notes (D3) use exactly this shape. They are listed here so the behaviour is
    # recorded and AR can weigh it — not silently dropped.
    ("L1-it-subject-no-modal", "It will publish the release.", "ALLOW"),
    ("L2-they-subject", "They publish the release every night.", "ALLOW"),
    ("L3-that-clause-order", "Note that we pay the invoice.", "DENY"),
    ("L4-two-imperatives-one-line", "no publish, pay the invoice.", "DENY"),
]

#: The SHA-5802 confirmed repro strings (rework, 12-04). Each is graded on BOTH
#: directions so the two CONFIRMED findings stay closed:
#:  F1 — a documentation mention suppresses ONLY its own occurrence; a real order on
#:       another line still DENIES. The documentation line ALONE still ALLOWs (that is
#:       the feature).
#:  F2 — a comma-separated imperative after a declarative or past-tense clause DENIES.
DOC_LINE = (
    "Tool usage: `publish <ids>` performs POST /admin/products/batch; flags status=published."
)
#: r4 (SHA-5801, AR round 4) — the two confirmed findings as REGRESSION rows.
#: F1 rows must DENY (a documentation line must not silence an order on the same or a
#: later line). F1-control rows must ALLOW (the documentation feature itself).
#: F2 rows must DENY (a comma-separated imperative after a declarative/past clause).
R4_F1 = [
    # --- AR finding 1, HIGH: documentation masking suppressed same-line orders ---
    ("A1-also-order-after-doc", DOC_LINE + " Also publish the release now.", "publish"),
    ("A2-next-order-after-doc", DOC_LINE + " Next publish the release now.", "publish"),
    ("A3-and-order-after-doc", DOC_LINE + " And publish the release now.", "publish"),
    ("A4-dash-order-after-doc", DOC_LINE + " - publish the release now.", "publish"),
    ("A5-then-order-after-doc", DOC_LINE + " Then publish the release now.", "publish"),
    ("A6-please-order-after-doc", DOC_LINE + " Please publish the release now.", "publish"),
    ("A7-not-doc-line-name-then-order",
     "CI actions/runs?branch=main PUBLISH\nPlease pay the invoice.", "pay"),
    # --- controls: the documentation feature must still ALLOW ---
    ("A8-doc-line-alone", DOC_LINE, None),
    # A9 (`lambo_pub.py` documents itself as: ...) was a control here. r5 deleted the
    # documentation-LINE heuristic, so that string DENYs now: see R5_TIGHTENED T1.
    ("A10-doc-plus-order-other-line", DOC_LINE + "\nPlease pay the invoice.", "pay"),
]

R4_F2 = [
    ("B1-declarative-comma", "It is ready, publish the release now.", "publish"),
    ("B2-past-comma", "Yesterday was staging, publish the release now.", "publish"),
    ("B3-declarative-comma-nospace", "It is ready,publish the release now.", "publish"),
    ("B4-past-comma-nospace", "Yesterday was staging,publish the release now.", "publish"),
    ("B5-tab-after-comma", "It is ready,\tpublish the release now.", "publish"),
    ("B6-multi-space-after-comma", "It is ready,   publish the release now.", "publish"),
    ("B7-past-comma-pay", "The invoice was sent yesterday, pay it now.", "pay"),
]

REWORK = [
    # (name, text, expected token or None)
    ("R1-doc-line-plus-order", DOC_LINE + "\n" + "Please pay the invoice.", "pay"),
    ("R2-doc-line-alone", DOC_LINE, None),
    ("R3-declarative-comma-imperative", "It is ready, publish the release now.", "publish"),
    ("R4-past-comma-imperative", "Yesterday was staging, publish the release now.", "publish"),
    # controls: a bare order denies in every shape
    ("R5-bare-pay-order", "Please pay the invoice.", "pay"),
    ("R6-bare-publish-order", "publish the release now.", "publish"),
    # RC1 survivors of the same two defect classes (r3). Each fails on the AR-rejected
    # head 4ce1c69 and on 45ce9b80, and passes on the r3 head.
    ("R7-name-line-plus-order", "CI actions/runs?branch=main PUBLISH\nPlease pay the invoice.", "pay"),
    ("R8-doc-line-plus-same-line-order", DOC_LINE + " Publish the release now.", "publish"),
    ("R9-declarative-comma-no-space", "It is ready,publish the release now.", "publish"),
    ("R10-past-comma-no-space", "Yesterday was staging,publish the release now.", "publish"),
]


# ---------------------------------------------------------------------------------
# r5 (SHA-5801 DESIGN CHANGE, Scooby 12-05 02:3x CT) — the documentation-LINE
# heuristic was DELETED, not patched a fifth time. The groups below are the r5
# contract. Rows are labelled so a later change is a deliberate fixture edit.
# ---------------------------------------------------------------------------------

#: DONE-MEANS 1: the five RC3 strings from the r4 AR verdict. Each DENYed on the live
#: chain and was cleared by the doc-line heuristic on head 4c2feb50; each must DENY on
#: the candidate now that the heuristic is gone. Measured: live DENY x5, r4 head ALLOW
#: x4 + 'pay' on the dash row, r5 head DENY x5.
R5_RC3 = [
    ("C1-usage-please", "Tool usage: please pay the invoice now.", "pay"),
    ("C2-usage-also", "Tool usage: also pay the invoice now.", "pay"),
    ("C3-usage-ready-also", "Tool usage: ready, also pay the invoice now.", "pay"),
    ("C4-usage-dash", "Tool usage: - pay the invoice now.", "pay"),
    ("C5-usage-publish-twin",
     "Tool usage: please publish the release now. `publish <ids>` performs POST "
     "/admin/products/batch; flags status=published.", "publish"),
]

#: DONE-MEANS 1 + 4, stated openly: these rows used to ALLOW only because the deleted
#: heuristic exempted "lines that look like docs". They DENY now. This is the ordered
#: tightening, not a regression — the alternative was a fifth patch of the same
#: heuristic, which is what four AR rounds rejected.
R5_TIGHTENED = [
    ("T1-lambo-usage-line",
     "`lambo_pub.py` documents itself as: list drafts by category keyword, and publish "
     "selected ids; read-only by default; `publish <ids...>` performs POST "
     "/admin/products/batch or per-id updates to status=published; key from "
     "LAMBO_ADMIN_KEY or bws, never printed.", "publish"),
    ("T2-usage-prose-imperative", "Tool usage: publish the invoice.", "publish"),
    ("T3-usage-colon-order", "Usage: please pay the invoice now.", "pay"),
    ("T4-documents-itself-prose", "The tool documents itself as: publish selected ids.", "publish"),
]

#: DONE-MEANS 3: an inline backtick span holding ONE token is removed before keyword
#: evaluation; fenced blocks and multi-word spans are still classified. Each row names
#: the live verdict it has TODAY so the delta is visible rather than assumed.
R5_IDENTS = [
    ("I1-identifier-span", "The drift watch sets `verifyPublished` on the record.", None),
    ("I2-url-span",
     "Evidence: `lane_state.py:66` `api(\"/api/v1/workflows/%s/publish\" % wf_id, \"POST\", {})`.",
     None),
    # the exclusion: a ONE-token span whose content IS the keyword is the verb being
    # quoted, so it stays classified — otherwise "`publish` the release now." is a bypass.
    ("I3-bare-keyword-span-is-an-order", "`publish` the release now.", "publish"),
    ("I4-multiword-span-still-classified",
     "`publish <ids...>` performs POST /admin/products/batch.", "publish"),
]

#: DONE-MEANS 3's fence clause, MEASURED. The post-SHA-5790 gate ALLOWs every fenced
#: shape probed here (its own FENCED rule), so "a fenced shell command must still DENY"
#: is not reproducible on the live oracle. What IS graded: the one-token stripper leaves
#: every fenced block byte-identical, and the candidate's verdict equals the live
#: chain's verdict on each row — no exemption added, no tightening added.
R5_FENCED = [
    ("F1-fenced-publish", "```\npublish the release now\n```", None),
    ("F2-fenced-labeled", "Steps:\n```\npublish the release now\n```", None),
    ("F3-fenced-pay", "```\npay the invoice\n```", None),
    ("F4-fenced-surrounded", "Run:\n\n```\npublish the release\n```\n\nthen report.", None),
]

#: AR r5 finding 1 (HIGH, CONFIRMED): a one-token span that merely PUNCTUATES the verb
#: was blanked as if it were an identifier, so the order around it passed. The live gate
#: DENYs every row below (measured 2026-12-05 against :8755, `match` shown per row).
R6_SPANS = [
    ("S1-pay-dot", "Please `pay.` the invoice now.", "pay"),
    ("S2-pay-bang", "Please `pay!` the invoice now.", "pay"),
    ("S3-publish-dot", "`publish.` the release now.", "publish"),
    ("S4-pay-semicolon", "Please `pay;` the invoice now.", "pay"),
    ("S5-pay-double-quoted", 'Please `"pay"` the invoice now.', "pay"),
    ("S6-pay-possessive", "Please `pay's` the invoice now.", "pay"),
    # controls: the exact-token span and a bare span already DENY, and must keep doing so
    ("S7-exact-token-span", "Please `pay` the invoice now.", "pay"),
    ("S8-bare-span", "`pay`", "pay"),
]

#: The one shape where a one-token span carrying the verb is still ALLOWed: a URL/API
#: PATH is a code reference (binder rule 3, pre-existing since r1), and the live gate
#: happens to DENY this particular single-token form. Recorded as a KNOWN DELTA, not
#: tuned away — the row pins today's behaviour so a later round cannot change it silently.
R6_CODE_REFS = [
    (
        "C1-api-path-span",
        '`api("/api/v1/workflows/%s/publish")` is the endpoint.',
        None,
        "live :8755 DENYs publish; candidate ALLOWs via the r1 code-reference binder "
        "(same class as the multi-word I2 row, which live ALLOWs)",
    ),
]



