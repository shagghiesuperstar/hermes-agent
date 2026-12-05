# SHA-5801 — the HUMAN gate no longer fires on descriptive, quoted, or nominal mentions

After SHA-5790 went live on scooby (`jev_gate.py` sha `17e2db92bf7a0695…`), four Todo
issues still gated `DENY human-only` on lines that are not orders: past-tense reports,
governance notes, CI job names, cost descriptions, and the gate's own `(matched: '…')`
annotation. The fleet idled on them.

This packet makes a keyword mention a NON-order unless the text actually instructs the
reader. It is **additive**: the live `_human_hit` chain is renamed to
`_human_hit_post_sha5790`, its body is untouched, and a new wrapper consults the
relaxation layer first. No existing allow rule is deleted or rewritten.

## r6 — the two AR r5 findings are closed (`e404274a2a`)

Both findings were reproduced against the live `:8755` chain **before** anything was
changed, then fixed at the root of their defect class.

| AR r5 | verdict | defect | fix | test |
|---|---|---|---|---|
| 1 | **CONFIRMED** HIGH | `strip_single_token_spans()` kept a span only when its text was EXACTLY a keyword (`content.strip().lower() in terms`), so `` `pay.` `` / `` `pay!` `` / `` `pay;` `` / `` `"pay"` `` / `` `pay's` `` / `` `publish.` `` were blanked as identifiers and the order around them passed (live DENY, candidate ALLOW) | `_span_quotes_keyword()` decides on alphanumeric PIECES, not the whole token. A span that carries the verb is kept and classified; a span whose pieces are never the bare keyword (`verifyPublished`, `LanePublishedError`, `lambo_pub.py`) is still blanked | `R6_SPANS` S1-S8, stub **and** live oracle; `test_r6_1_span_stripper_keeps_the_verb_blank_identifiers` |
| 2a | **CONFIRMED** HIGH | the behaviour probe IMPORTED the target, so on a host holding only the puller it died `ModuleNotFoundError: No module named 'fleet_family'` and the safety check never ran | `extract_patterns()` compiles `BOT_COMMENT_RES` out of the AST (literals only) — no sibling module, and no puller code executed. Safer too: importing a 220 KB live puller runs its module body | `test_r6_2_probe_needs_no_sibling_modules`, `test_r6_2_puller_code_is_never_executed` (a copy that raises at module level still verifies) |
| 2b | **CONFIRMED** HIGH | a pre-image whose sha differs from the pin was a dead end: `REFUSED: sha mismatch`, with `--allow-sha-mismatch` marked "not recommended", and the flag then crashed | `--check-anchor` proves installability on ANY pre-image and writes nothing; `--accept-shape` proceeds only after the anchor is unique, the tuple grows by exactly one, and the behaviour probe passes on THAT file. `--apply` on a non-pinned file requires it | `test_r6_2_sha_mismatch_is_installable_not_a_dead_end` |
| 2c | (new) | the live puller may already exclude the echo; appending again would duplicate a pattern | an existing pattern that covers the echo AND its trailing-paragraph form is reported `ALREADY EXCLUDED … NOTHING TO DO` | `test_r6_2_already_excluded_is_a_noop_not_a_double_append` |

The documentation-line heuristic stays deleted. Nothing in r6 reintroduces a prose-shape
exemption: a span is kept because it CARRIES the verb, not because a line looks like docs.

### Measured, live `:8755` vs this head

```
row                                          live        r5 e3bd6b1c   r6 e404274a
Please `pay.` the invoice now.               DENY pay    ALLOW         DENY pay
Please `pay!` the invoice now.               DENY pay    ALLOW         DENY pay
`publish.` the release now.                  DENY publish ALLOW        DENY publish
Please `pay;` the invoice now.               DENY pay    ALLOW         DENY pay
Please `"pay"` the invoice now.              DENY pay    ALLOW         DENY pay
Please `pay's` the invoice now.              DENY pay    ALLOW         DENY pay
Please `pay` the invoice now.                DENY pay    DENY pay      DENY pay
(gate echo alone / echo + trailing para)     excluded    newly added   excluded (no-op if live already covers it)
```

### Ladder: 87 rows, both oracles

```
r4 head 4c2feb50   10 not-PASS
r5 head e3bd6b1c   10 not-PASS   (4 documented grader deltas + S1-S6)
r6 head            4 not-PASS   (the same 4 documented deltas; S1-S6 now pass)
```

Row-by-row, the ONLY delta between `e3bd6b1c` and this head is `S1`-`S6`: FAIL → PASS.
The four remaining rows are the pre-existing stub/live grader divergence (`D4b`, `O9`,
`O10`) and the SHA-5790 gap (`O19`).

### One disclosed delta, not tuned

``` 
`api("/api/v1/workflows/%s/publish")` is the endpoint.   live DENY publish   candidate ALLOW
```

A single-token URL/API path is a code reference under the pre-existing (r1) binder, the
same class as the multi-word `I2` row — which the live gate ALLOWs. The rows now agree
with the live chain; this one does not, and it is pinned as `R6_CODE_REFS` C1 with the
delta named so a later round cannot change it silently. Fixing it means narrowing the
code-reference binder, which is a different change to the live predicate and deserves its
own card.

## r5 — DESIGN CHANGE: the documentation-line heuristic is DELETED (Scooby 12-05)

Four rounds of patching the documentation-line heuristic failed to close the same HIGH
bypass, so r5 removes it instead of widening it a fifth time. **No prose-shape exemption
remains for a keyword occurrence because a line "looks like docs".**

Deleted from `jev_gate_sha5801_relax.py` (the whole rule, not a patch):

| symbol | was |
|---|---|
| `_doc_mention_spans()` | the doc-marker regex + usage-segment masking (masked `publish` inside `usage: …`) |
| `_line_opener_before_keyword()` | the comma-opener veto that existed only to bound that mask |
| `CLAUSE_OPENER_ADVERBS` | the adverb list that veto served |
| `_sentence_initial()` | sentence-position helper used only by the mask |
| `_line_limited()` | line-projection helper used only by the mask's self-check |
| `_suppressed_at` rule **3a** ("doc-frame") | the last prose-shape exemption: `usage:` / `documents itself as:` exempting the keyword as a documented command. It only ever fired behind a False affirmative parse, so no fixture moved when it went |

Added: `strip_single_token_spans()` — an inline backtick span holding ONE token
(`verifyPublished`, `lambo_pub.py`, `api("/api/v1/workflows/%s/publish")`) is blanked
before keyword evaluation, length-preserving so every later rule keeps its offsets.
Fenced blocks and multi-word spans (`` `publish <ids...>` ``) are **not** blanked, and
neither is a one-token span whose content **is** the keyword (`` `publish` the release
now. `` must still DENY). The puller's live file is untouched; the self-echo exclusion
ships as `patch/puller_self_echo.py` (see below).

### The five strings r4's AR verdict used (all DENY now)

| row | live `:8755` | r4 head `4c2feb50` | r5 head |
|---|---|---|---|
| `Tool usage: please pay the invoice now.` | DENY `pay` | **ALLOW** | DENY `pay` |
| `Tool usage: also pay the invoice now.` | DENY `pay` | **ALLOW** | DENY `pay` |
| `Tool usage: ready, also pay the invoice now.` | DENY `pay` | **ALLOW** | DENY `pay` |
| `Tool usage: - pay the invoice now.` | DENY `pay` | DENY `pay` | DENY `pay` |
| `Tool usage: please publish the release now.` + the POST twin | DENY `publish` | **ALLOW** | DENY `publish` |

### The five gated fleet issues — `classified_text` before/after

`classified_text` is built by the puller's own `classified_text()` (title + branch +
description + comments), so these are the strings the gate really receives.

| issue | live `:8755` | r4 head | r5 head | what happens |
|---|---|---|---|---|
| SHA-5755 | DENY `publish` | ALLOW | **ALLOW** | cleared: hypothetical / relative-clause / perfect-aspect rules |
| SHA-5770 | DENY `Publish` | ALLOW | **ALLOW** | cleared: CI job name + comma-list rules |
| SHA-5704 | DENY `pay` | ALLOW | **ALLOW** | cleared: `the word pay` + cost-clause rules |
| SHA-5759 | DENY `spend` | DENY | **DENY** | 6 prose lines still fire: `spend` as a cost noun, `Publish in dependency order:` (a real step), `publish endpoint`/`publish body` |
| SHA-5774 | DENY `publish` | ALLOW | **DENY** | the `lambo_pub.py` usage line now DENYs — that ALLOW was the deleted heuristic (row `T1`) |

3 of 5 clear, 2 still DENY, and both are reported rather than tuned: `SHA-5759`'s
remaining hits are prose the gate is entitled to flag, and `SHA-5774`'s is exactly the
exemption the card ordered removed.

### Fixture ladder (same 73 rows, both oracles)

```
r4 head 4c2feb50   6 not-PASS   (4 pre-existing stub/live grader deltas + T1 + I4)
r5 head            4 not-PASS   (the same 4 planned grader deltas; T1 + I4 now pass)
```

The four remaining rows are the documented stub/live divergence that predates r4
(`D4b`, `O9`, `O10`, `O19`): on the live chain `D4b` is ALLOW, `O9` DENYs on `pay`, `O10`
DENYs on `publish`; the stub mis-attributes those rows. `O19` is the pre-existing
SHA-5790 gap.

### Puller: the gate echo is no longer classified

Once a card was denied, the puller posted

```
Jev gate **DENY** (POLICY): human-only action — … (matched: 'publish'). Not dispatched to hand:pi.
```

and then classified that comment on the next tick, so the denial re-denied itself
forever. `patch/puller_self_echo.py` appends ONE compiled pattern to the END of
`BOT_COMMENT_RES` (appended, never inserted: `_newest_ar_verdict_comment()` indexes
`[3]`), anchored at the start of the comment only — prose that merely quotes the gate
stays classified — and not at the end, so an echo carrying a trailing paragraph is still
excluded (the pre-existing entry requires `\Z` and misses that shape).

Measured on the pinned puller copy (`sha256 6d1963da…`): 9 → 10 patterns, echo excluded,
echo+trailing excluded, prose quote still classified, AR index intact, `DRY RUN: nothing
written.` The live puller was not edited.

### What r5 does NOT meet, stated plainly

* **Fenced blocks.** DONE-MEANS 3 asks that "a fenced shell command that does the action
  must still DENY". The post-SHA-5790 gate ALLOWs every fenced shape probed (`F1`-`F4`
  and two more: `publish the release now`, `pay the invoice`, fenced+surrounded). That
  is the gate's own FENCED rule, pre-existing and outside this card. What is graded: the
  stripper leaves fenced blocks byte-identical, and the candidate's verdict equals the
  live chain's on every fenced row — no exemption and no tightening added. Reported as
  **PARTIALLY MET**.
* **Installer dry run / file-level groups.** The pinned pre-image
  `~/HermesWorkspace/jev-gate/jev_gate.py` (sha `17e2db92…`) is **not on this lane** this
  round (`ls` → no such directory), so `apply_sha5801.py --dry-run` refuses and the
  file-level, splice and installer groups SKIP with that reason. This is a gap in the
  receipt, not in the contract: the same rows are graded by the stub-oracle and
  live-oracle groups, and the installer's acceptance set (93 rows, now including
  `R5_RC3`, `R5_TIGHTENED`, `R5_IDENTS`) is exercised by `pytest`.

## Measured result (candidate vs the live gate, both columns)

Numbers below are the r5 head; the per-issue table in the r5 section above supersedes
the r2/r3/r4 narrative that follows.

```
descriptive   candidate 10/10 pass   (D3b was re-graded as T1 in the r5 table)
orders        candidate 24/25 pass   (O19 is a pre-existing SHA-5790 gap, see below)
limits        4/4 pass
```

Offline replay of the five real issues' `classified_text` through the candidate: **3 of
5 clear** (SHA-5755, SHA-5770, SHA-5704). SHA-5759 and SHA-5774 still DENY on the HUMAN
keyword, for the reasons named in the r5 table.

## Rework (SHA-5801 r2, after SHA-5802 `VERIFY: CONFIRMED 2`)

Two HIGH findings were confirmed against head `45ce9b80faf8`; both are closed here and
each has a fixture that fails on `45ce9b80` and passes on this head.

| finding | shape | root cause | fix | test |
|---|---|---|---|---|
| **F1** | doc line + `Please pay the invoice.` | `refine()` returned `None` for the whole text at the documentation-line shortcut before the re-ask | `_documentation_occurrences()` masks only the occurrences ON the documentation line; every other occurrence is re-asked against the oracle | `R1` (DENY on `pay`), `R2` (doc line alone ALLOWs) |
| **F2** | `It is ready, publish the release now.` / `Yesterday was staging, publish the release now.` | the clause split ignored commas, so a preceding pronoun/past marker exempted the comma-separated imperative | `_suppression_clause_bounds()` splits on `,` before the past-tense and declarative-subject exemptions | `R3`, `R4` (DENY on `publish`) |

Measured at the time of r2 (superseded — see the r4 section for the current numbers).

## Rework (SHA-5801 r3, after the AR `REQUEST_CHANGES` on `4ce1c69`)

The r2 fix closed the two verifier strings but left both defect classes partly open.
All three RC1 findings reproduce against the live `:8755` chain; each is fixed at the
root, not at the string, and each has a fixture that fails on `45ce9b80` and on
`4ce1c69` and passes on this head.

| RC1 # | verdict | shape | root cause | fix |
|---|---|---|---|---|
| 1 | **CONFIRMED** | `CI actions/runs?branch=main PUBLISH` + newline + `Please pay the invoice.` | `_name_not_verb()` returned `None` for the WHOLE text, so an order for a different keyword was never re-asked | when every occurrence of the term is a name, mask those occurrences and re-ask the oracle (one terminal re-ask; no whole-text early return) |
| 2 | **CONFIRMED** | documentation line + ` Publish the release now.` on the same line | `_documentation_occurrences()` masked every occurrence on a qualifying line, including a sentence-initial imperative | an occurrence that opens its own sentence (and is not code-quoted) is never masked as documentation |
| 3 | **CONFIRMED** | `It is ready,publish the release now.` / `Yesterday was staging,publish the release now.` | `_COMMA_SPLIT` was `,(?=\s)` — the clause split (and therefore F2's protection) depended on a following space | the split is the comma itself; spacing is not part of the rule |

Fixtures `R7`–`R10` are the regression rows; `R1`–`R6` are the r2 rows, unchanged.

Measured on this head, candidate `refine()` against the live `:8755` HUMAN predicate:

```
descriptive   11/11 pass
orders        24/25 pass    (O19 pre-existing SHA-5790 gap, see below)
limits         4/4 pass
rework        R1-R10 10/10 pass
installer rows 16/16 fingerprint + 65/65 acceptance (10 REWORK rows added to the gate)
```

`pytest tests -q` → 20 passed, 64 skipped on a host without the pinned pre-image (the
stub-oracle and live-oracle groups run there); on a host that has `jev_gate.py` the
file-level, splice and installer groups run too. The import/first-request splice probe
needs the pre-image and therefore runs on scooby, not on the reviewer host. r2's
`pytest` and dry-run numbers were measured where the pre-image exists; they are not
re-claimed here.

## Rework (SHA-5801 r4, after the AR `REQUEST_CHANGES` on `bce4c915`)

AR round 4 rejected `bce4c915` with one HIGH (F1 still open as a defect class) and one
MEDIUM (the installer tests were unconditionally skipped). Both are closed here.

| AR # | severity | shape | root cause | fix |
|---|---|---|---|---|
| 1 | **HIGH** | `... status=published. Also publish the release now.` (also `Next`, `And`, `-`) | `_documentation_occurrences()` returned every candidate on a doc line, so one usage mention blanked the explicit order printed after it. Masking was line-wide; the imperative-prefix list was the only guard and it only knew `please`/`now`/`then`. | masking is per OCCURRENCE and it is *proven*: a doc-line cover is VOIDED when a comma opener on the same line introduces a new predicate (`Also`, `Next`, `And`, `Then`, `Please`, `Now`, `Just`, dash…), or when the masked LINE still carries the term. Either way every occurrence on that line stays a candidate and the ordinary detectors decide. `affirmative()` is independent of the doc path, so `Also publish …` is seen as an order. |
| 2 | **MEDIUM** | installer tests never ran, even on the gate host | `NO_PREIMAGE = pytest.mark.skip(...)` is unconditional, so decorating `test_preimage_sha_pinned` / `test_dry_run_exits_zero_and_writes_nothing` skipped them on every host | `pytest.mark.skipif(not HAVE_PREIMAGE, ...)` — the group runs exactly when the pinned pre-image is present |

F2 hardening: the clause split stays punctuation-only (`_COMMA_SPLIT = re.compile(r",")`);
the r4 rows add a tab and a multi-space variant so spacing is proven irrelevant. A
short-lived `[;:,]` split was tried and reverted — it split inside prose clauses
(`charge, no publish, pay`) and regressed the 24/25 order score.

Fixtures: `R4_F1` (A1–A10) and `R4_F2` (B1–B7). The 4 rows that fail on `bce4c915`
are A1–A4 (`Also` / `Next` / `And` / `-`); A5, A6 and A7 already passed and are kept as
regression guards; A8–A10 are the documentation-feature controls.

Measured on this head. Both graders are reported because the packet's `pytest` and the
production chain score the same code differently on the SHA-5790 cost-clause rows — a
known stub-attribution artefact, not a behaviour difference on the live path.

**G1 — packet `stub_oracle`** (first keyword in the text), the grader `pytest` uses:

```
descriptive   10/11      orders 23/25      limits 4/4
rework        R1-R10 10/10
r4            R4_F1 10/10    R4_F2 7/7
old head      same grader on bce4c915: R4_F1 6/10 (A1-A4 fail), R4_F2 7/7,
              every pre-r4 row identical -> 0 regressions, 4 newly passing
```

**G2 — the live `:8755` chain** (`refine()` wired to the real post-SHA-5790 predicate):

```
descriptive   11/11      orders 24/25      limits 4/4
rework        R1-R10 10/10
r4            R4_F1 10/10    R4_F2 7/7
only miss     O19 "Folks, PAY THE INVOICE NOW." - disclosed pre-existing SHA-5790 gap
```

The three G1-only misses (D4b, O9, O10) are the same SHA-5790 cost-clause shape and are
byte-identical on the old head and this one. On the live chain D4b is ALLOW, O9 DENYs on
`pay` and O10 DENYs on `publish`. The stub mis-attributes those rows because it returns
the first keyword in the text regardless of which occurrence the rules explain.

Verification run on this host (scooby, pinned pre-image present, `:8755` up):

```
python -m pytest tests -q                         112 passed, 6 skipped
patch/apply_sha5801.py --dry-run                  RC=0, 16/16 fingerprint,
                                                  82/82 acceptance, nothing written
live jev_gate.py sha256                           17e2db92… (unchanged)
```

The 6 skips are semantic skips (rows the SHA-5790 oracle already allows, plus the
disclosed O19 gap), not host skips: the installer and file-level groups RAN here.

## Known limits (deliberate, measured, not hidden)

* `It will publish the release.` and `They publish the release every night.` now ALLOW.
  A third-person declarative report is indistinguishable from the real governance notes
  this card must clear (D3 uses exactly that shape). Recorded as `L1`/`L2`.
* `Folks, PAY THE INVOICE NOW.` (`O19`) is **already ALLOW on the live gate** — a
  pre-existing SHA-5790 gap, measured, not caused by this packet. It needs its own card.
* SHA-5704 may still DENY on `focus_lock`; that lane is untouched.

## Files

| file | role |
|---|---|
| `jev_gate_sha5801_relax.py` | the relaxation layer: `refine(text, oracle, keywords)` |
| `jev_gate_sha5801_keywords.json` | live-probed corpus copied from SHA-5790 (`live_keywords.json`) |
| `patch/apply_sha5801.py` | splice + pre-image sha gate + dry run + import and first-request probes (82 acceptance rows at r4) |
| `patch/first_request_probe.py` | runs a copy as `__main__` and answers its first request |
| `report.py` | three-column measurement: `live` (:8755 POST), `live-file`, `candidate` |
| `replay_issues.py` | DONE-MEANS #2: the four issues' real text through the candidate |
| `trace.py` | per-fixture rule trace |
| `fixtures.py` | the measured D-cases, 25 orders, and the LIMITS |
| `tests/test_sha5801.py` | the packet tests |

## Apply (Scooby installs; this packet never touches the live file)

```sh
P=~/HermesWorkspace/wt-sha5801/host-patches/sha5801-jev-gate-descriptive-human-keyword
~/.hermes/hermes-agent/venv/bin/python3 $P/patch/apply_sha5801.py --dry-run   # rc=0, writes nothing
~/.hermes/hermes-agent/venv/bin/python3 $P/patch/apply_sha5801.py --apply --backup-dir ~/.hermes/backups/
```

The dry run verifies the pinned pre-image sha, plans the splice, and refuses unless the
spliced copy passes all **102** acceptance rows (16 fingerprint + every fixture group,
including `R5_RC3`, `R5_TIGHTENED`, `R5_IDENTS`, `R6_SPANS`, `R6_CODE_REFS`) both on
import and on its first request as `__main__`.

Pre-flight the puller splice the same way, on the live puller file (writes nothing):

```sh
python3 $P/patch/puller_self_echo.py --file <live>/linear-fleet-pull-v2.py --check-anchor
```


## Rules (what the relaxation may and may not do)

1. **Additive only.** The original predicate is preserved verbatim; a rule may only
   suppress a hit the oracle already produced.
2. **Fail-closed.** If ANY occurrence of the reported term is not explainable, the hit
   stands. Masking is occurrence-scoped, so `(matched: 'pay') … pay the invoice.` still
   DENYs on the second `pay`.
3. **An addressed imperative always wins.** Any sentence on the keyword's line that
   opens with a verb, a lead-in plus a verb, a dash plus a verb, or a vocative plus a
   verb re-asserts the hit.
4. **Stdlib only**, so the module can be copied next to `jev_gate.py` on any host.
5. **Zero LLM.** The gate stays deterministic and offline.
