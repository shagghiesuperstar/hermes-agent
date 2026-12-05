# SHA-5801 r5 — response to the AR `REQUEST_CHANGES` on `4c2feb50`

Design change, as ordered: the documentation-line heuristic is **deleted**, not patched a
fifth time. No prose-shape exemption remains for a keyword occurrence because a line
"looks like docs".

Code commit: **`cbe2432583`** (same branch, same draft PR #13). Docs commit follows this
file; the PR comment names both.

## DONE-MEANS → commit → test → receipt

| # | requirement | commit | test | receipt |
|---|---|---|---|---|
| **1** | DELETE the doc-line heuristic: doc-marker regex, usage-segment masking, and the helpers that only serve it; the 5 RC3 strings DENY | `cbe24325` | `tests/test_sha5801.py::test_r5_1_rc3_strings_deny_{stub,live}_oracle` (5 rows × 2 oracles) | live `:8755` DENY ×5; head `4c2feb50` **ALLOW** ×4 + `pay` on the dash row; r5 head DENY ×5 |
| **2** | SELF-ECHO: the puller's own gate comment excluded from `classified_text`, one anchored pattern, start-anchored only | `cbe24325` (`patch/puller_self_echo.py`) | `test_r5_2_puller_self_echo_splice`, `test_r5_2_puller_preimage_pinned` | splicer dry run on the pinned puller: `BOT_COMMENT_RES: 9 -> 10 patterns`, echo excluded, echo+trailing excluded, prose quote still classified, AR index intact, `DRY RUN: nothing written.` |
| **3** | IDENTIFIERS: one-token inline backtick span removed before evaluation; fenced blocks and multi-word spans still classified | `cbe24325` (`strip_single_token_spans`) | `test_r5_3_identifier_spans_{stub,live}_oracle`, `test_r5_3_strip_unit`, `test_r5_3_fenced_blocks_are_not_stripped`, `test_r5_3_fenced_parity_with_live` | `I1`/`I2` ALLOW, `I3` (`` `publish` the release now. ``) DENY, `I4` (multi-word span) DENY; stripper is length-preserving and a no-op on `F1`-`F4` |
| **4** | everything r1-r4 delivered that AR did not reject stays; its report does not regress | `cbe24325` | `REWORK`, `R4_F1`, `R4_F2`, `DESCRIPTIVE`, `ORDERS`, `LIMITS` unchanged | 73-row ladder: r4 head `4c2feb50` → 6 not-PASS; r5 head → **4** not-PASS, and those 4 (`D4b`, `O9`, `O10`, `O19`) are the pre-existing stub/live grader deltas documented at r4, not r5 changes |
| **5** | before/after table for the five issues' `classified_text` | `cbe24325` (+ this doc) | `grade_r5.py` over captures built by the puller's own `classified_text()` | 3 of 5 clear (SHA-5755/5770/5704); SHA-5759 and SHA-5774 still DENY, reasons named, not tuned |
| **6** | tests: RC3 ×5 + r1 repro + fenced command DENY; self-echo excluded; prose quote classified; pytest + installer dry-run green | `cbe24325` | `python3 -m pytest tests -q` | **86 passed, 62 skipped** — see the two PARTIALLY MET items below |
| **7** | NO live write: gate file, `:8755`, and the puller untouched; PR stays draft | — | — | gate file not on this lane (nothing written); `:8755/health` `ok=true`; puller sha unchanged `6d1963da…`; PR #13 `isDraft=true` |

## What is NOT met, in the DONE-MEANS' own words

**Item 6 — "installer --dry-run green": PARTIALLY MET.** The pinned pre-image
`~/HermesWorkspace/jev-gate/jev_gate.py` (sha `17e2db92…`) is **not on this lane** this
round: `ls ~/HermesWorkspace/jev-gate` → no such directory, and the gate module is remote
(`/health` reports `host=scooby`, the listener is `sshd-session`). `apply_sha5801.py
--dry-run` therefore refuses with rc=2 rather than pretend. It **was** runnable at r4 and
is unchanged in contract; what replaces the receipt here:

* the same rows are graded with nothing installed (`stub-oracle` group) and against the
  real chain (`live-oracle` group) — 36 r5 rows pass;
* the installer's acceptance set grew to **93 rows** (now incl. `R5_RC3`, `R5_TIGHTENED`,
  `R5_IDENTS`) and is exercised by `pytest`;
* the file-level, splice and installer groups **skip with that reason in the output**, so
  the gap is visible, not silent.

**Item 6 — "a fenced-block KW_P command ... DENY": NOT REPRODUCIBLE, reported rather than
forced.** The post-SHA-5790 gate ALLOWs every fenced shape probed (`F1`-`F4` plus
`publish the release now`, `pay the invoice`, and a surrounded fence) — that is the
gate's own FENCED rule, pre-existing and outside this card. What is graded instead: the
stripper leaves fenced blocks byte-identical, and the candidate's verdict **equals** the
live chain's on every fenced row (parity, no exemption and no tightening added). If the
intent was to make fenced commands DENY, that is a separate tightening of the live FENCED
rule and belongs on its own card.

## Where the review's own claims stand

All five RC3 strings reproduce exactly as the reviewer measured them on `4c2feb50`
(candidate `None`, live DENY). The reviewer's root-cause reading — "line 734 masks that
`pay` because it sits inside the `usage:` segment", "lines 574-575 return false whenever
`usage:` appears before the comma" — is what this commit deletes outright. The installer
skip finding was already closed at r4 and is re-confirmed: `skipif(not HAVE_PREIMAGE)`.

## Measured, on the live chain

```
live :8755 (unpatched, post-SHA-5790)   DENY on all 5 RC3 strings and on all 5 issues
r4 head 4c2feb50                         RC3 1-3,5 ALLOW  | sha-5774 ALLOW  | ladder 6 not-PASS
r5 head cbe24325                         RC3 1-5 DENY     | sha-5774 DENY    | ladder 4 not-PASS
pytest tests -q (r5)                     86 passed, 62 skipped
```

## No live write

Live `jev_gate.py` not touched (not present on this lane), `:8755` not restarted, the
puller file not edited (sha unchanged, splice is a dry run), nothing installed, no merge,
no ready-for-review. Install stays Scooby's, after a fresh AR whose family is neither
deepseek nor the builder's.
