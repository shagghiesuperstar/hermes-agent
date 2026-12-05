# SHA-5801 r6 — AR r5 response

Head: `e404274a2a` (code) on the same branch / same draft PR
`shagghiesuperstar/hermes-agent#13`. Builder: deepseek (`nous/deepseek-v4.1-flash-1017`).
Nothing merged, installed, or restarted; the live gate file and `:8755` were not touched.

Both findings were reproduced against the live `:8755` chain **before** any edit, then
fixed at the root of the defect class. Verdicts below are CONFIRMED / FALSE_POSITIVE as
asked, with the receipt that shows which.

## finding → commit → test

| # | verdict | sev | root cause | fix | test |
|---|---|---|---|---|---|
| 1 | **CONFIRMED** | HIGH | `strip_single_token_spans()` kept a span only on an EXACT match (`content.strip().lower() in terms`). `` `pay.` `` is not in the set, so the span was blanked and `refine()` returned `None`. | `_span_quotes_keyword()` decides on alphanumeric PIECES: a one-token span carrying the verb is KEPT and classified. `` `verifyPublished` ``, `` `LanePublishedError` ``, `` `lambo_pub.py` `` have no piece equal to the bare keyword, so they stay identifiers and are still blanked. | `R6_SPANS` S1-S8 on the stub AND live oracle; `test_r6_1_span_stripper_keeps_the_verb_blank_identifiers` (13 spans, kept/blanked asserted, length preserved) |
| 2 | **CONFIRMED** | HIGH | (a) the probe IMPORTED the target → `ModuleNotFoundError: fleet_family` off-lane, so the safety check never ran. (b) a pre-image whose sha is not the pin was a dead end: `REFUSED` by default, and the only escape (`--allow-sha-mismatch`, "not recommended") crashed on the same import. | (a) `extract_patterns()` compiles `BOT_COMMENT_RES` out of the AST from literals — no sibling module, no puller code executed (this also removes the hazard of importing a 220 KB live puller). (b) `--check-anchor` proves installability on ANY pre-image and writes nothing; `--accept-shape` proceeds only after the anchor is unique, the tuple grows by exactly one, and the behaviour probe passes on THAT file. | `test_r6_2_probe_needs_no_sibling_modules` (lone copy, the AR command shape), `test_r6_2_puller_code_is_never_executed` (a copy that raises at module level still verifies), `test_r6_2_sha_mismatch_is_installable_not_a_dead_end` (refuse-by-default + INSTALLABLE via `--check-anchor` + `--accept-shape`) |
| — | new guard | — | the live puller may already exclude the echo; a blind append would duplicate a pattern | an existing pattern covering the echo AND its trailing-paragraph form now yields `ALREADY EXCLUDED … NOTHING TO DO` | `test_r6_2_already_excluded_is_a_noop_not_a_double_append` |

## live `:8755` vs the candidate (finding 1, measured)

Oracle = the running post-SHA-5790 chain, `JEV_GATE_URL` default `http://127.0.0.1:8755/v1/classify`.

```
row                                        live          r5 e3bd6b1c     r6 e404274a
Please `pay.` the invoice now.             DENY pay      ALLOW           DENY pay
Please `pay!` the invoice now.             DENY pay      ALLOW           DENY pay
`publish.` the release now.                DENY publish  ALLOW           DENY publish
Please `pay;` the invoice now.             DENY pay      ALLOW           DENY pay
Please `"pay"` the invoice now.            DENY pay      ALLOW           DENY pay
Please `pay's` the invoice now.            DENY pay      ALLOW           DENY pay
Please `pay` the invoice now.              DENY pay      DENY pay        DENY pay   (control)
`pay`                                      DENY pay      DENY pay        DENY pay   (control)
Verify `verifyPublished` before dispatch.  ALLOW         ALLOW           ALLOW      (identifier kept)
`LanePublishedError` is the type raised.   ALLOW         ALLOW           ALLOW
`lambo_pub.py` writes the catalog row.     ALLOW         ALLOW           ALLOW
```

Four extra shapes were found while reproducing (`pay;`, `"pay"`, `pay's`, and the API path);
all of them are in the fixture set now.

## regression ladder — 87 rows, both oracles

```
r4 head 4c2feb50   10 not-PASS
r5 head e3bd6b1c   10 not-PASS   (4 documented grader deltas + S1-S6)
r6 head            4 not-PASS   (the same 4 documented deltas)
```

`diff` of the per-row verdicts between `e3bd6b1c` and this head is exactly `S1`-`S6`:
FAIL → PASS. Nothing else moved. The four remaining rows are the pre-existing stub/live
grader divergence (`D4b`, `O9`, `O10`) and the SHA-5790 cost-clause gap (`O19`), unchanged
since r4 and out of this card.

The five gated fleet issues are unchanged from r5 (`grade_r5.py` on the puller's own
`classified_text`): SHA-5755 / SHA-5770 / SHA-5704 clear, SHA-5759 and SHA-5774 still DENY.
Not tuned.

## disclosed delta (not tuned, pinned)

```
`api("/api/v1/workflows/%s/publish")` is the endpoint.    live DENY publish   candidate ALLOW
```

A single-token URL/API path is a code reference under the pre-existing (r1) binder — the
same class as `R5_IDENTS` I2, whose multi-word form the live gate ALLOWs. It is pinned as
`R6_CODE_REFS` C1 with the delta named. Narrowing that binder changes the live predicate's
code-reference rule and deserves its own card.

## tests

```
SHA5801_PULLER=~/sha5801-rw/puller/linear-fleet-pull-v2.py pytest tests -q
    108 passed, 62 skipped          (puller pinned; live oracle reachable from this lane)
pytest tests -q  (no puller on this lane)
    102 passed, 68 skipped
```

The 62 skips are the file-level / splice / installer groups: the pinned pre-image
`~/HermesWorkspace/jev-gate/jev_gate.py` is **not on this lane**, so
`apply_sha5801.py --dry-run` refuses rather than pretending. Not claimed as run here.

Installer acceptance inventory, measured by importing `acceptance_rows()`:
**102 rows** (was 93) — the 9 new rows are `R6_SPANS` S1-S8 and `R6_CODE_REFS` C1.
Fingerprint rows: 16 (unchanged).

## no live write

* live `jev_gate.py` (`17e2db92…`) — absent from this lane, not touched
* `:8755` — not restarted (`/health` → `ok=true, service=jev-gate, host=scooby`)
* live puller — not present on this lane, not edited; the splice ships as a diff in the PR
* PR #13 — still **draft**, not merged, not marked ready
* install stays Scooby's, after a fresh AR whose family is neither deepseek nor the
  builder's
