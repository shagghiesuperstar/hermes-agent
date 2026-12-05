# SHA-5801 — the HUMAN gate no longer fires on descriptive, quoted, or nominal mentions

After SHA-5790 went live on scooby (`jev_gate.py` sha `17e2db92bf7a0695…`), four Todo
issues still gated `DENY human-only` on lines that are not orders: past-tense reports,
governance notes, CI job names, cost descriptions, and the gate's own `(matched: '…')`
annotation. The fleet idled on them.

This packet makes a keyword mention a NON-order unless the text actually instructs the
reader. It is **additive**: the live `_human_hit` chain is renamed to
`_human_hit_post_sha5790`, its body is untouched, and a new wrapper consults the
relaxation layer first. No existing allow rule is deleted or rewritten.

## Measured result (candidate vs the live gate, both columns)

```
descriptive   candidate 11/11 pass
orders        candidate 24/25 pass   (O19 is a pre-existing SHA-5790 gap, see below)
limits        4/4 pass
```

Offline replay of the four real issues' `classified_text` through the candidate: **0
human-only lines remain** (was 4 / 2 / 1 / 2 on the live file).

Per-issue verdicts stay as they were for SHA-5704/5755/5770 — those three still DENY,
but on other lanes (HEAVY routing and `focus_lock`), not on the HUMAN keyword. SHA-5774
becomes ALLOW.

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
spliced copy passes all 82 acceptance rows (10 F1/F2 rework strings + 17 r4 rows) both on
import and on its first request as `__main__`.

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
