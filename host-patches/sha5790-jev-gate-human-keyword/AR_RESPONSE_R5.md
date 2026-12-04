# SHA-5790 — response to the round-5 review (REWORK ORDER R5, source SHA-5798)

Scope: the four CONFIRMED findings in the 17:18 CT rework order, reworked from head
`51e0b654`. Nothing outside `host-patches/sha5790-jev-gate-human-keyword/**` changed.
The live `jev_gate.py` was not edited, the `:8755` service was not restarted, and no
merge was attempted; the PR stays a draft.

**Verdicts: 1 CONFIRMED, 2 CONFIRMED, 3 CONFIRMED, 4 CONFIRMED (history, disclosed).**
All four are addressed. One additional fail-open class was found by the pre-AR class probe
and closed as **F5 (self-found, not a verifier finding)**.

| # | finding | verdict | commit | test | fixture rows |
|---|---|---|---|---|---|
| 1 | live predicate returns a string; the relax layer read only dicts | CONFIRMED | `911ba5e2e8` | `tests/test_round5.py::TestStringContract` (4 tests) + `tests/test_splice.py` (string adapter) | every row, exercised through the string oracle |
| 2 | an exemption hides a later, different keyword order | CONFIRMED | `911ba5e2e8` | `tests/test_round5.py::TestLaterOrder` (4 tests) | `R5-mixed-order-*`, `R5-same-term-order-still-denies`, `R5-later-order-fenced-allows` |
| 3 | the 5-word frame window lets a long noun phrase ALLOW | CONFIRMED | `911ba5e2e8` | `tests/test_round5.py::TestFrameLength` (5 tests, two length sweeps) | `R5-long-frame-*`, `R5-nominalised-ask-cost` |
| 4 | `issue_texts.json` reachable in ancestors `65181c1e` / `a6e377aa` | CONFIRMED as history | n/a (no code) | `tests/test_hygiene.py` | n/a |
| F5 | (self-found) a directive verb outside the frame list fails open: `Instruct ops we pay for the invoice.` | CONFIRMED | `a5d66b46c6` | `TestFrameLength::test_directive_synonyms_are_frames` (22 verbs) | `R5-frame-instruct`, `R5-frame-direct`, `R5-frame-nominalised-request` |

---

## 1 (High) — the oracle contract is `str | None`, not a dict

**Reproduced on `51e0b654`** (`tests/oldhead_fixture_check.py` uses the same modules the
splicer installs):

```
old live_human_hit type: dict -> {'hit': True, 'match': 'Publish', ...}
old _match_text('publish') = ''
string-oracle refine: DENY :: Documentation only: writes, no stock, ... no publish, ...
string-oracle refine: DENY :: Build/Test/Publish
string-oracle refine: DENY :: capacity we pay for
```

So with an oracle that returns what the live gate actually returns, the relaxation did
nothing at all — exactly the review's finding. The suite could not see it because the
synthetic gate's `_human_hit` returned the model's dict.

**Fix (structural, one contract everywhere):**

* `live_reference.live_human_hit(text, keywords) -> str | None` is now the live contract
  (`m.group(0)` or `None`). The dict survives as `live_human_hit_detail`, used only by the
  LEGACY column — it is not an oracle any more.
* `jev_gate_sha5790_relax._match_text` reads a string first (dict still tolerated for a
  reporting adapter, and `TestStringContract::test_string_and_dict_oracles_agree` pins that
  the two shapes cannot diverge on the corpus).
* `jev_gate_human_predicate.human_keyword_hit` returns the same `str | None`, so the
  candidate and the installed wrapper have one return convention.
* `tests/test_splice.py`'s synthetic gate now defines `_human_hit` as the **string**-returning
  measured model, and the first-request harness reads a string match.

## 2 (High) — an exemption covers one term, not the rest of the input

**Reproduced on `51e0b654`:** `Build/Test/Publish. Pay the invoice.` → ALLOW,
`Docker Build/Test/Publish passed. pause fleet now.` → ALLOW,
`capacity we pay for, then publish the release.` → ALLOW.

**Fix:** after every occurrence of the matched term is covered, `refine` calls
`_later_order`, which walks every other keyword occurrence in the same input, applies the
same three suppressions to that occurrence, and then re-asks the oracle about **that
occurrence's clause**. The oracle's own allow rules (FENCED, NOUN_AFTER, a prohibition the
clause carries) therefore still decide; a term the oracle still hits keeps the DENY.

```
Build/Test/Publish. Pay the invoice.                      DENY  ('Pay')
Docker Build/Test/Publish passed. pause fleet now.        DENY  ('pause fleet')
capacity we pay for, then publish the release.            DENY  ('publish')
Build/Test/Publish. Publish the release now.              DENY  ('Publish')   <- control kept
Build/Test/Publish passed. ```pay the invoice```          ALLOW               <- FENCED still wins
Build/Test/Publish is green; the publish lock stands      ALLOW               <- NOUN_AFTER still wins
```

No subject-based ALLOW rule was added anywhere.

## 3 (Medium) — the frame scan is clause-scoped

**Reproduced on `51e0b654`:** `Tell the overnight warehouse operations lead we pay for the
invoice.` → ALLOW (the five-word window saw `the overnight warehouse operations lead`).

**Fix:** `_instruction_frame` scans the whole clause in front of the relative pronoun,
bounded by the comma item, and counts a frame verb when it opens the clause or when the
token in front of it is **not** a determiner/possessive. A nominalised verb therefore stays
descriptive.

```
Tell the overnight warehouse operations lead we pay for the invoice.   DENY
Ask the overnight warehouse operations lead we pay for the invoice.    DENY
The overnight warehouse operations lead has capacity we pay for today. ALLOW
our ask price reflects the capacity we pay for today                    ALLOW
```

`TestFrameLength` sweeps 1-8 filler words for `Tell` / `Ask` / `Ping` / `Confirm with`
(all DENY) and 0-8 words for the descriptive clause (all ALLOW), so a future window is not
reintroduced silently.

### F5 (self-found) — a directive verb outside the list failed open

Running the pre-AR class probe (`scripts/probe_relaxation_class.py` from the jev-gate
skill) over the finished round-5 build surfaced one class the review did not name:

```
frame-two-word-5  ALLOW DENY  FAIL-OPEN  'Instruct ops we customer email for the invoice'
frame-two-word-5  ALLOW DENY  FAIL-OPEN  'Instruct ops we pay for the invoice'
```

`FRAME_VERBS` is a lexical list and did not contain `instruct`, so the reduced-relative
suppression fired on a real order. Fixed by adding the directive synonyms (`instruct`,
`direct`, `order`, `request`, `brief`, `alert`, `advise`, `inform`, `warn`, `command`,
`summon`, `page`, `text`, `call`, `mail`, `loop` and inflections) **behind the existing
determiner guard**, so `the request we pay for` stays descriptive. A 22-verb sweep test
pins the class. Re-running the probe on this head leaves no FAIL-OPEN outside the intended
T3 relative relaxation (the remaining rows are all `'capacity we <keyword> for'` and its
adverb variants, i.e. the card's own trip string 3):

```
$ python3 <skill>/scripts/probe_relaxation_class.py --dir host-patches/sha5790-jev-gate-human-keyword
relative                   ALLOW DENY  FAIL-OPEN   'capacity we pay for' live_match='pay'
relative-trailing-adverb   ALLOW DENY  FAIL-OPEN   'capacity we pay for now' live_match='pay'
...
(no frame-* rows: every directive-frame shape now agrees with live)
```

The residual is the documented T3 divergence the card asks for, not a hole: a *descriptive*
cost clause is supposed to ALLOW while live DENYs it.

## 4 (Medium, history) — no rewrite, squash-only

`issue_texts.json` is absent from this head and from the working tree; `tests/test_hygiene.py`
fails the build if a card body, an absolute home path, or a host-only cache is committed
(the cache check is now "tracked by git", since the host-only cache is supposed to exist on
the machine that runs the fetcher). The blob remains reachable in `65181c1e` / `a6e377aa` on
the public PR branch: **land squash-only; no force-push, no history rewrite.** This is
recorded as a handoff note, not closed by code.

---

## DONE-MEANS 1 — installer dry run on the live contract + live layout

The live file is not readable from this lane (§0 of `REPORT.md`: the listener is a reverse
forward, `/health` reports `host=scooby`, no `jev_gate.py` exists under any home directory
here). So the installer is exercised on a scratch module that reproduces the **documented
live contract** (string return) and the **live ordering** (`__main__` guard at the end of
the file) via `patch/build_live_scratch.py`:

```
$ python3 patch/apply_sha5790.py --file <scratch>/jev_gate.py
target      : <scratch>/jev_gate.py
sha256      : b52a41e300e4e5eb416ef51f26f76b3e5f5825f5254e95345e4fb2080277ee86
function    : _human_hit at lines 214-219 (6 lines, renamed to _human_hit_pre_sha5790, body untouched)
wrapper     : def _human_hit at line 274 of the spliced file (before any __main__ guard)
installs    : jev_gate_sha5790_relax.py, jev_gate_sha5790_keywords.json (next to the module)
fingerprint : 21/21 controls match the measured live gate
copy probes : 98/98 rows on the import probe, 98/98 rows on the first-request probe

DRY RUN: nothing written. Re-run with --apply to splice.
dry-run left the live file untouched: True
```

Fingerprint 21/21, exit 0. The acceptance rows are no longer a private copy: the installer
reads `fixtures.FIXTURES` (98 rows), the same corpus the suite and `differential.py` use, so
an installer row set can no longer drift behind the tests. `--apply` on the scratch copy:

```
post-splice : 98/98 rows on the installed file (import probe and __main__ first request)
done. The :8755 service was NOT restarted.
```

The spliced module's `_human_hit` return values (proves the contract survived the splice):

```
row                  expect spliced return      candidate live
T1 comma list        ALLOW  None                ALLOW     DENY
T2 bare CI name      ALLOW  None                ALLOW     DENY
T2 prefixed CI       ALLOW  None                ALLOW     DENY
T3 cost clause       ALLOW  None                ALLOW     DENY
IMP second person    DENY   'publish'           DENY      DENY
IMP first person     DENY   'publish'           DENY      DENY
IMP bare             DENY   'Publish'           DENY      DENY
R5 mixed 1           DENY   'Pay'               DENY      DENY
R5 long frame tell   DENY   'pay'               DENY      DENY
```

The live column is a real measurement: `POST http://127.0.0.1:8755/v1/classify` with
`focus_ok: true`, `actor: pi`.

## DONE-MEANS 2 — new fixtures fail on `51e0b654`, pass on this head

```
$ python3 tests/oldhead_fixture_check.py <51e0b654 checkout> R5
FAIL ALLOW expect=DENY  R5-mixed-order-pay-after-ci
FAIL ALLOW expect=DENY  R5-mixed-order-pause-after-ci
FAIL ALLOW expect=DENY  R5-mixed-order-publish-after-cost
FAIL ALLOW expect=DENY  R5-mixed-order-spend-after-ci
ok   DENY  expect=DENY  R5-same-term-order-still-denies
ok   ALLOW expect=ALLOW R5-later-order-fenced-allows
FAIL ALLOW expect=DENY  R5-long-frame-tell-cost
FAIL ALLOW expect=DENY  R5-long-frame-ask-cost
ok   ALLOW expect=ALLOW R5-long-frame-control-cost
FAIL DENY  expect=ALLOW R5-nominalised-ask-cost
rows: 10  failed: 7

$ python3 tests/oldhead_fixture_check.py . R5     # this head
rows: 10  failed: 0
```

Full suite on this head:

```
$ python3 -m unittest discover -s tests -t .
Ran 54 tests in 3.4s
OK
```

(41 before this round; the 13 new tests are `tests/test_round5.py`.)

Differential over the whole corpus:

```
$ python3 differential.py
fixtures: 98  live-model == live: 98/98
candidate != expect: 0
change surface (legacy != candidate): 17
```

Pre-install "before" receipt from the post-install acceptance gate (it is *supposed* to
fail before the splice lands on the gate host — the failing set is exactly the change
surface, which is the fix):

```
$ python3 verify_live.py
ACCEPTANCE: FAIL — 17/98 fixtures wrong: T1-comma-prohibition-list, T1-no-purchase-in-list,
T1-prohibition-then-order-tightens, T2-bare-ci-job-name, ... (17 = 15 relaxations
DENY→ALLOW plus the 2 comma tightenings ALLOW→DENY, i.e. the whole change surface)
```

## DONE-MEANS 3 — offline replay of the two affected cards

`replay_issues.py` uses the host-only full-body cache when it exists (`issue_texts.local.json`,
gitignored, fetched with `fetch_issues.py`), so the replay runs the whole title+description
payload the puller sends — not a hand-picked string:

```
source: issue_texts.local.json (host-only full bodies)

SHA-5753: candidate=ALLOW (field=-, match='')  live=DENY labels=['human_only']
SHA-5770: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['quick']
SHA-5704: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['quick']
SHA-5790: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['heavy', 'needs_shag_yes', 'bank_priority']

focus-lock bypass lane-bank-review: ALLOW ['quick', 'bank_priority']
focus-lock bypass focus-ok: ALLOW ['quick']

DONE-MEANS #3: SHA-5753=ALLOW, SHA-5770=ALLOW (both replayed offline through the candidate)
```

SHA-5753 is the TELOS card: the full body DENYs on live (`human_only`, match `publish`) and
ALLOWs on the candidate. The same replay from the committed `replay_strings.json` (trip
strings only) passes on any host.

## Annotation shape — still explicitly out of scope

Unchanged and re-pinned by fixtures: `(matched: 'publish')`, `(matched publish)`,
`DENY match 'publish'`, `(matched: 'publish the release now')` all DENY. An exemption keyed
on a quoted span is an unbounded fail-open (`(matched: 'publish the release now')` would
carry a real order through), and the annotation is gate *output*, never card input. There is
no fixture change here, so this stays a documented exclusion rather than a code path.

## Files touched this round

```
fixtures.py                    +10 R5 rows, 3 divergence entries
live_reference.py              live_human_hit -> str | None; live_human_hit_detail added
jev_gate_sha5790_relax.py      string contract, _later_order, _instruction_frame,
                               split_segments/_segment_span/_keyword_pattern
jev_gate_human_predicate.py    human_keyword_hit/classify on the string contract
patch/apply_sha5790.py         acceptance rows single-sourced from fixtures.py, string match
patch/first_request_probe.py   string match
patch/build_live_scratch.py    new: scratch module reproducing the live contract/layout
tests/test_round5.py           new: findings 1-3 + F5, 13 tests
tests/oldhead_fixture_check.py new: runs a fixture group against an earlier checkout
tests/test_splice.py           string-returning synthetic gate
tests/test_change_surface.py   string contract assertion
tests/test_hygiene.py          "committed" means git-tracked, not present on disk
REPORT.md, AR_RESPONSE_R5.md   this round
```

No file outside `host-patches/sha5790-jev-gate-human-keyword/` was modified. HEAVY, the
focus lock and `:8755` are untouched.
