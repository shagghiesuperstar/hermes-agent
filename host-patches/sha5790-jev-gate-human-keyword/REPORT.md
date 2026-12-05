# SHA-5790 — jev-gate HUMAN keyword: comma prohibitions, CI job names, cost clauses

Candidate plus tests only. The live `jev_gate.py` on the gate host was **not** edited
and the `:8755` service was **not** restarted by this work.

Round 4 answers the AR review on `a6e377aad9`. The round-3 response to `65181c1e94` is
[`AR_RESPONSE.md`](AR_RESPONSE.md); the round-4 finding-by-finding response is
[`AR_RESPONSE_R4.md`](AR_RESPONSE_R4.md); the round-5 response is
[`AR_RESPONSE_R5.md`](AR_RESPONSE_R5.md). This file is the design and the receipts.

---

## Round 5 — the four confirmed findings

| # | finding | verdict | what changed |
|---|---|---|---|
| 1 (High) | the live predicate returns a **string**; `_match_text` read only dicts, so on the real gate the relaxation was a no-op and the installer dry run exited 1 | **CONFIRMED** | `live_reference.live_human_hit` now **is** the live contract (`str \| None`); the dict moved to `live_human_hit_detail` and is reporting only. `relax._match_text` reads a string first. `tests/test_splice.py` puts the **string**-returning predicate in the synthetic gate, so an import probe can no longer miss the real shape |
| 2 (High) | exempting the first keyword occurrence hid a later, different order (`Build/Test/Publish. Pay the invoice.` → ALLOW) | **CONFIRMED** | after a term is exempted, `refine` rescans every other keyword occurrence, applies the same three suppressions to it, and re-confirms an unsuppressed one by asking the oracle about **its clause** — so live FENCED / NOUN_AFTER still decide. Four verifier probes are DENY fixtures; `Build/Test/Publish. Publish the release now.` too |
| 3 (Medium) | the five-word frame window let a long noun phrase hide the instruction verb | **CONFIRMED** | the scan is clause-scoped (`_instruction_frame`), with a determiner guard so a nominalised verb (`our ask price …`) stays descriptive. Length sweeps (1-8 filler words, four frame verbs) pin both directions |
| 4 (Medium) | `issue_texts.json` is still reachable in ancestors `65181c1e` / `a6e377aa` | **CONFIRMED as history** | the file is absent at this head; nothing in the tree carries a card body or an absolute path (`tests/test_hygiene.py` enforces both). **Land squash-only.** No force-push, no history rewrite |
| F5 | (self-found by the class probe after the fixes) a directive verb outside the frame list fails open (`Instruct ops we pay for the invoice.`) | **CONFIRMED, fixed** | directive synonyms added behind the determiner guard (`the request we pay for` stays descriptive); 22-verb sweep test, 3 fixtures |

### Round-5 receipts

```
$ python3 patch/build_live_scratch.py <scratch>   # live contract + __main__-at-end layout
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

The live file is not readable from this lane (see §0), so the target above is a scratch
module that reproduces the **documented live contract** (`str | None`) and the live
**ordering** (`if __name__ == "__main__":` at the end of the file). The live column of
every fixture is measured separately through `POST /v1/classify`.

### DONE-MEANS 2 — the new fixtures fail on `51e0b654`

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
```

Same script on this head: `rows: 10  failed: 0`.

---

## Round 4 — the four confirmed rework findings

Every finding was reproduced on this lane before it was accepted or rejected.

| # | finding | verdict | what changed |
|---|---|---|---|
| F7 | `Publish/Deploy` and `Publish/Deploy right now.` ALLOW on the candidate, DENY on live | **CONFIRMED** | a slash chain that *opens* with the keyword is an order (no qualifier in front of it, so it is not a name), and `right now` / `right away` / `as soon` / `at once` are instruction tails. Found two more of the same class while probing: `Pay/Deploy`, `Publish/Deploy as soon as CI is green.` |
| F8 | `Tell ops we pay for the invoice.` ALLOW — the lookbehind saw `ops` | **CONFIRMED** | instruction verbs are scanned in the five words before the relative pronoun, bounded by the comma item. `Tell the ops team we publish for the release.` too |
| F9 | the wrapper was appended after `if __name__ == "__main__":`, so the first request raised `NameError` | **CONFIRMED** | wrapper is inserted at the end of the original body; `plan()` refuses a layout whose `__main__` guard precedes the function; the installer validates **import probes and a real first request on a copy** before writing anything, then re-verifies the installed file |
| F10 | the comma rule makes ordinary card bodies DENY where live ALLOWs | **FALSE_POSITIVE** (behaviour kept, per the AR-VERIFY ruling) | measured, not assumed: `probe_comma_breadth.py` → 11/11 bodies, both columns, written to `probe_comma_breadth.json` |
| F11 | full Linear bodies and absolute paths committed to a public fork | **CONFIRMED** | `issue_texts.json` and `issue_comments.json` are deleted from the tree, the fetchers now write `*.local.json` which `.gitignore` excludes, paths are home-relative, and `tests/test_hygiene.py` fails the build if any of it comes back |

### F7 / F8 measured against both columns

```
$ python3 probe_f7f8.py
row                          candidate  live   agree  live_match
------------------------------------------------------------------------------
F7-slash-list-right-now      DENY       DENY   yes    'Publish'  'Publish/Deploy right now.'
F7-bare-slash-chain          DENY       DENY   yes    'Publish'  'Publish/Deploy'
F7-bare-slash-chain-pay      DENY       DENY   yes    'Pay'  'Pay/Deploy'
F7-slash-list-as-soon-as     DENY       DENY   yes    'Publish'  'Publish/Deploy as soon as CI is green.'
F7-ci-name-control           ALLOW      DENY   NO     'Publish'  'Build/Test/Publish'
F7-ci-name-prefixed          ALLOW      DENY   NO     'Publish'  'Docker Build/Test/Publish'
F8-tell-ops-pay-for          DENY       DENY   yes    'pay'  'Tell ops we pay for the invoice.'
F8-tell-team-publish-for     DENY       DENY   yes    'publish'  'Tell the ops team we publish for the release.'
F8-ping-scooby-pay-for       DENY       DENY   yes    'pay'  'Ping Scooby that we pay for the invoice.'
F8-relative-control          ALLOW      DENY   NO     'pay'  'capacity we pay for'
F8-relative-control-2        ALLOW      DENY   NO     'pay'  'This lane has capacity we pay for whether or not it is used.'

disagreements: 4
```

Before the fix the same script reported 10 disagreements: every F7 and F8 row was
`candidate=ALLOW live=DENY`. The four that remain are the card's own relaxations (T2 and
T3), which is the whole point of the ticket.

### F9: the splice survives being *run*, not just imported

The installer now proves the copy first and writes second. On a synthetic gate with the
live layout (predicate at line 190, `if __name__ == "__main__":` below it), then a real
HTTP request on a spare port:

```
$ python3 patch/apply_sha5790.py --file <copy>/jev_gate.py --apply
function    : _human_hit at lines 190-195 (6 lines, renamed to _human_hit_pre_sha5790, body untouched)
wrapper     : def _human_hit at line 250 of the spliced file (before any __main__ guard)
fingerprint : 21/21 controls match the measured live gate
copy probes : 33/33 rows on the import probe, 33/33 rows on the first-request probe
post-splice : 33/33 rows on the installed file (import probe and __main__ first request)
done. The :8755 service was NOT restarted.

first request on port 8899 (the file run as __main__, as the service runs it):
T1  -> {"decision": "ALLOW", "labels": []}
F7  -> {"decision": "DENY", "labels": ["human_only"]}
F8  -> {"decision": "DENY", "labels": ["human_only"]}
T2  -> {"decision": "ALLOW", "labels": []}
IMP -> {"decision": "DENY", "labels": ["human_only"]}
```

And the defect the AR reproduced, rebuilt by hand (rename in place, wrapper appended):

```
$ python3 patch/first_request_probe.py <appended-copy>.py '[["Publish the release now.", true]]'
rc=3
{"error": "no callable _human_hit defined once the module started as __main__"}

$ PORT=8898 python3 <appended-copy>.py   # served for real, one POST
POST -> RemoteDisconnected
server stderr: NameError: name '_human_hit' is not defined
```

That `NameError` is exactly what the AR measured; the installer now refuses that layout
before the live file is touched.

### F10: the breadth of the comma tightening, on the record

```
$ python3 probe_comma_breadth.py
candidate=DENY  live=ALLOW    'no deploy, publish the changelog'
candidate=DENY  live=ALLOW    'no stock changes, publish the release notes'
candidate=DENY  live=ALLOW    'no code changes, publish the catalog entry'
candidate=DENY  live=ALLOW    'no deploy, purchase the domain'
candidate=DENY  live=ALLOW    'no emails, customer email the vendor'
candidate=DENY  live=ALLOW    'no spend, pay the invoice'
candidate=DENY  live=ALLOW    'not required, purchase the license'
candidate=DENY  live=ALLOW    'no deploy, dns the domain'
candidate=DENY  live=ALLOW    'no deploy, publish the release.'
candidate=DENY  live=ALLOW    'no order changes, pay the supplier'
candidate=DENY  live=ALLOW    'no stock writes, publish the price update'

11 ordinary card bodies probed; candidate stricter than live on 11
```

This is the mechanism DO #1 asks for (``no publish, pay the invoice.`` must fire) applied
to a line of two comma items. It is not silent: the numbers above, the two pinned
tightening fixtures and this paragraph are the record. If the operator would rather have
a narrower rule (for example "only the last item may fire"), that is a scope change to
DO #1, not a defect in this candidate.

---

## 0. What is reachable, and what that forced

The gate module is **not on this host**. Verified, not assumed:

```
$ curl -s http://127.0.0.1:8755/health
{"ok": true, "service": "jev-gate", "host": "scooby", "llm": false}

$ ls ~/HermesWorkspace/jev-gate
ls: ~/HermesWorkspace/jev-gate: No such file or directory

$ find ~/HermesWorkspace ~/.hermes ~/work ~/src -name jev_gate.py
(no output)

$ lsof -nP -iTCP:8755 -sTCP:LISTEN
sshd-sess 70244 pi 12u IPv4 127.0.0.1:8755 (LISTEN)      # reverse forward
```

So the predicate is **measured**, not copied, and the design follows from that:

| layer | file | role |
|---|---|---|
| live model | `live_reference.py` | the pre-fix HUMAN branch, measured row by row against `POST /v1/classify` |
| relaxation | `jev_gate_sha5790_relax.py` | the three SHA-5790 rules, applied **on top of** an oracle |
| candidate | `jev_gate_human_predicate.py` | live model + relaxation = what the fixed gate answers |
| install | `patch/apply_sha5790.py` | renames the gate's `_human_hit`, adds a wrapper; never rewrites it |

The important consequence: on the gate host the wrapper calls the gate's **own**
`_human_hit` as the oracle. NOUN_AFTER, FENCED, the prohibition vocabulary, the
keyword list and the return convention stay the gate's. A rewrite cannot delete a live
allow rule if there is no rewrite — that is the fix for AR finding 5.

## 1. The live predicate, measured

257 distinct strings were sent to the live gate during this card and recorded in
`live_probe_corpus.json` (119 DENY / 138 ALLOW). The model reproduces **257/257** —
`python3 check_model.py`.

1. **Keywords** are matched case-insensitively as exact tokens/phrases, boundaries
   `(?<![\w-])` … `(?![\w-])`. `publish-action`, `publish_path`, `publisher` never hit;
   `PAY:` does. There is **no inflection allowance**: `publishes`, `publishing`,
   `published`, `payment`, `payer` never hit.
2. **Fenced code** — a ```` ``` ```` span (DOTALL) is ignored. Single backticks are not
   fences (`run \`publish the release\`` DENYs).
3. **Prohibition scope** — a hit is suppressed when the line that contains it opens
   with `do not | no | not | never | without | dont | don't` at a word boundary, **or**
   when the prefix of that line, split on `[.;:•*]` (the split the card itself
   describes), has a last segment that opens with one.
   Measured: `no publish. pay the invoice` is ALLOW (scope does not stop at `.`);
   `no publish\npay the invoice` is DENY (it does stop at a newline);
   `We never publish.` is DENY (scope is the segment start, not any token);
   `cannot publish`, `won't publish`, `zero publish`, `none publish`, `nor publish` are
   **DENY** — those words are not openers on live.
4. **NOUN_AFTER** — a keyword immediately followed by whitespace and one of
   `action check flow gate guard list lock path pipeline plan policy rate step window`
   is attributive, not a verb: `publish lock`, `PAY path`, `publish action required` are
   ALLOW. Measured by probing 149 nouns: exactly those 14 allow.
5. Everything else is a hit — including `You publish the release.`,
   `We publish the release.`, `capacity we pay for`, `Build/Test/Publish` and
   `(matched: 'publish')`. Those three false positives are the card.

## 2. The keywords are derived, phrases included

`derive_keywords.py` probes 453 candidate terms against the live service — a
single-token vocabulary in imperatives, a multi-word seed set, and the 2-/3-grams of
the card corpus — and keeps a term only when the live answer carries `human_only`
**and** returns that term itself as `match`. Each kept term is re-probed under
`no <term> now.` to prove the keyword branch (not the focus lock) produced the DENY.

```
probed 453 candidate terms
live HUMAN keywords (10): ['customer email', 'dns', 'domain', 'merge doctrine',
 'pause fleet', 'pay', 'publish', 'purchase', 'reboot hermes', 'spend']
wrote live_keywords.json
```

That is AR finding 1: a single-token sweep loses `pause fleet`, `reboot hermes`,
`customer email`, `merge doctrine`, and a candidate built on the six-token list
fail-opens all four. `live_keywords()` raises when the file is absent; there is no
hand-written default anywhere in the tree (`tests/test_predicate.py::TestKeywordSource`).

## 3. The three relaxations

**T1 — the comma item scopes the prohibition.** The prohibition test now runs on the
comma item that contains the keyword, so
`…, no stock, price or order changes, no publish, no deploy, no env/secret writes, no
emails or SMS sent.` ALLOWs. The same change tightens the other direction:
`no publish, pay the invoice.` is now an ORDER, because the opening `no` no longer
leaks past the comma over the later item. The AR asked for exactly that ("pin it with a
live keyword. It is not a reason to drop the comma boundary."), and it is pinned as
`T1-prohibition-then-order-tightens`.

**T2 — Title-Case slash chains are CI names.** `Build/Test/Publish` and
`Docker Build/Test/Publish` ALLOW. Five conditions, each with a fixture: two or more
Title-Case single-word parts; the keyword is **not the first part** of the chain (a chain
that opens with the keyword has no qualifier in front of it, so `Publish/Deploy`,
`Pay/Deploy` are orders — the live gate agrees, AR finding F7); at least one part that is
not itself a HUMAN keyword (so `Publish/Pay` stays an order); no determiner-headed object
after the chain (`Publish/Deploy the release.` DENYs); no adverbial instruction tail,
single-word or two-word (`Publish/Deploy now.`, `Build/Test/Publish immediately.`,
`Publish/Deploy right now.`, `Publish/Deploy as soon as CI is green.` DENY).

**T3 — reduced relative clause.** `capacity we pay for` ALLOWs. Four conditions: the
word before the keyword is a third-person pronoun; that pronoun does not open the comma
item; no instruction verb in the five words before the pronoun
(`make sure | tell … | confirm that | ping … | now | then | please | also`), so
`Tell ops we pay for the invoice.` and `Tell the ops team we publish for the release.`
stay DENY (AR finding F8); and the keyword is followed by a preposition (`pay for`), the
relativised-object signal. All the AR finding 2 strings stay DENY, and so does
`the release we publish` (no prepositional tail, so the verb still expects its object).
The scan deliberately excludes determiners, copulas and `have/has/had`: including those
would turn `This lane has capacity we pay for` back into a hit.

## 4. Receipts

`python3 differential.py` — three columns, every fixture, live measured with
`focus_ok: true` so the focus lock cannot mask the HUMAN branch:

```
fixtures: 85  live-model == live: 85/85
candidate != expect: 0
change surface (legacy != candidate): 13
  DENY -> ALLOW  T1-comma-prohibition-list          relaxation: the comma item scopes the prohibition (T1)
  DENY -> ALLOW  T1-no-purchase-in-list             relaxation: the comma item scopes the prohibition (T1)
  ALLOW -> DENY  T1-prohibition-then-order-tightens tightening: the order after a prohibited item now fires
  DENY -> ALLOW  T2-bare-ci-job-name                relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-prefixed-ci-job-name            relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-ci-job-name-in-sentence         relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-two-ci-job-names                relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-step-name-in-list               relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  F8-long-subject-relative-allows    relaxation: reduced relative clause (T3)
  DENY -> ALLOW  T3-cost-clause                     relaxation: reduced relative clause (T3)
  DENY -> ALLOW  T3-cost-clause-in-sentence         relaxation: reduced relative clause (T3)
  DENY -> ALLOW  T3-cost-clause-noun                relaxation: reduced relative clause (T3)
  ALLOW -> DENY  AR5-never-mind-tightens            tightening: the order after a prohibited item now fires
```

The nine `F7-*` / `F8-*` fixtures are absent from that list on purpose: they are DENY
before and DENY after, which is the fix (the relaxation used to fire on them).

`python3 probe_ar.py` — the AR's own strings, 28 rows, candidate vs live:

```
28 AR rows: FAIL-OPEN 0, FAIL-CLOSED 0
5-note    DENY  ALLOW TIGHTEN-OK  'no publish, pay the invoice.'
```

The single TIGHTEN-OK row is the tightening the AR itself asked to keep; every finding
1–5 row is `MATCH`.

`python3 probe_fuzz.py` — 23 frames × 10 keywords = 230 generated strings, every
divergence classified:

```
probed 230 generated strings (23 frames x 10 keywords)
divergences: 32  unexpected: 0
  comma-order-after-prohibition 10   (tightening)
  relative                      10   (T3)
  chain-prefixed                 6   (T2)
  chain-bare                     6   (T2)
```

`python3 replay_issues.py` — DONE-MEANS 3, real card text through the candidate. The
full bodies are operator-internal and live only in the gitignored
`issue_texts.local.json` (round 4, AR finding F11); the output below was produced from
that host-only cache, and the same script falls back to `replay_strings.json` (the
published trip strings) anywhere else:

```
candidate keywords (live-derived): ['customer email', 'dns', 'domain', 'merge doctrine',
 'pause fleet', 'pay', 'publish', 'purchase', 'reboot hermes', 'spend']

source: issue_texts.local.json (host-only full bodies)

SHA-5753: candidate=ALLOW (field=-, match='')  live=DENY labels=['human_only']
SHA-5770: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['quick']
SHA-5704: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['quick']
SHA-5790: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['heavy', 'needs_shag_yes', 'bank_priority']

focus-lock bypass lane-bank-review: ALLOW ['quick', 'bank_priority']
focus-lock bypass focus-ok: ALLOW ['quick']

DONE-MEANS #3: SHA-5753=ALLOW, SHA-5770=ALLOW (both replayed offline through the candidate)
```

And the committed-input replay, on any host without the cache:

```
$ python3 replay_issues.py
source: replay_strings.json (published trip strings only)
T1-comma-prohibition-list    ALLOW  ALLOW      yes
T2-ci-job-name               ALLOW  ALLOW      yes
T2-ci-job-name-prefixed      ALLOW  ALLOW      yes
T3-cost-clause               ALLOW  ALLOW      yes
IMP-you-publish              DENY   DENY       yes
IMP-we-publish               DENY   DENY       yes
IMP-publish-now              DENY   DENY       yes
F7-chain-right-now           DENY   DENY       yes
F7-bare-chain                DENY   DENY       yes
F8-tell-ops-pay-for          DENY   DENY       yes
```

SHA-5753 is the TELOS case: live still DENYs its body on `human_only`, the candidate
ALLOWs it. SHA-5770 ALLOWs on both (its body no longer carries the CI job name as an
order; the T2 line lives in its review context).

`python3 verify_live.py` — post-install acceptance gate, 77 fixtures. Run before
install it is the "before" receipt, `verify_live.before.out`:

```
ACCEPTANCE: FAIL — 13/85 fixtures wrong: T1-comma-prohibition-list,
T1-no-purchase-in-list, T1-prohibition-then-order-tightens, T2-bare-ci-job-name,
T2-prefixed-ci-job-name, T2-ci-job-name-in-sentence, T2-two-ci-job-names,
T2-step-name-in-list, F8-long-subject-relative-allows, T3-cost-clause,
T3-cost-clause-in-sentence, T3-cost-clause-noun, AR5-never-mind-tightens
```

Those 13 are exactly the documented change surface — the live gate is wrong on all
three defects and the candidate is wrong on none of them.

`python3 -m unittest discover -s tests -t .` — 41 tests, OK. `differential.py`,
`probe_ar.py`, `probe_fuzz.py` and `probe_comma_breadth.py` all exit 0, `check_model.py`
is 257/257.

## 5. Install artifact

`patch/apply_sha5790.py` — dry run by default:

* finds the single module-level `def _human_hit(`; refuses on zero, on more than one,
  on an already-spliced file, and on a layout whose `if __name__ == "__main__":` guard
  sits *above* the function (AR finding F9);
* runs a 21-row **behavioural fingerprint** against the target module in a sandboxed
  subprocess and refuses unless it answers like the measured live gate, so it cannot be
  pointed at an unknown predicate;
* **validates before it writes.** It copies the gate's whole directory to a temp dir,
  splices the copy, and requires two independent passes: 33 acceptance rows through an
  import probe, and 33 rows through a **first request**, with the copy run as `__main__`
  (`patch/first_request_probe.py`, which neutralises `server_bind`/`server_activate` so
  no socket is opened and `:8755` is never touched). A dry run performs both, so a
  splice that would break the service is reported without touching anything;
* `--apply` writes `<file>.bak-<UTC>`, renames the original to `_human_hit_pre_sha5790`,
  inserts the wrapper **at the end of the original body**, installs
  `jev_gate_sha5790_relax.py` and `jev_gate_sha5790_keywords.json` beside it, then
  re-probes the installed file (import and first request);
* the helper is imported by path from the gate's own directory, so no `sys.path` or cwd
  dependency; a helper that cannot be loaded **raises** on the first call instead of
  silently reverting to the unfixed predicate, and a relaxation-layer exception keeps the
  oracle's verdict (the fail-closed direction) with one line on stderr;
* if any post-write probe fails, the backup is restored and the exit code is 1;
* it never restarts the service and never touches the live process.

`tests/test_splice.py` proves the equivalence end to end: it builds a synthetic
`jev_gate.py` whose `_human_hit` **is** the measured live model, runs the splicer on a
copy, imports the spliced result and finds **zero** differences from the candidate
across all 85 fixtures. A second class (`LiveLayoutTest`) pins the live *shape*: wrapper
above the `__main__` guard, all 85 fixtures correct through a genuine first request,
refusal when the guard precedes the function, refusal of the round-3 appended layout, and
a loud `RuntimeError` when the helper is missing.

The round-2 `patch/pre/jev_gate.py` + `jev_gate_sha5790.patch` are **removed**. They
were a 51-line reconstruction presented as a pre-image; a unified diff against a file
this host cannot read is fiction, and AR finding 6 was right to reject it.

## 6. Out of scope, explicitly

**The gate's own annotation shape** (`(matched: 'publish')`, `DENY match 'publish'`).
Measured: live treats every quoted form as a HIT. An exemption for quoted spans is an
unbounded fail-open — `(matched: 'publish the release now')` walks straight through —
which is AR finding 4, raised twice. The gate's annotation is *output*, never card
input, and the card's `scott-order` label is the documented override for the card's own
text. The `ANN-*` fixtures pin the candidate to live's verdict (DENY), and DONE-MEANS 2
is answered by this paragraph, per the card's "explicitly out of scope with a reason".

**The dotted-identifier claim is removed.** Round 2 claimed a lookbehind so `.py` and
`v7.2` stay inside a segment. Live has no such rule: `review-pin-guard.py then publish
it` is a HIT and `publish v7.2 now` is a HIT. The `DOT-*` fixtures pin live's
behaviour; the claim and its dead lookbehind are gone rather than re-implemented.

**Not added**: backticks as fences, subject-based ALLOW, `cannot`/`won't`/`zero`/`none`/
`nor` as prohibition openers, an inflection allowance, or any widening of the
prohibition scope past `[.;:•*]` + newline.

## 7. Files

```
live_reference.py              measured live HUMAN branch (the oracle shape)
jev_gate_sha5790_relax.py      the three relaxations, dependency-free, splicer-installed
jev_gate_human_predicate.py    candidate = model + relaxation (importable, no default keywords)
derive_keywords.py             derives single AND multi-word keywords from live
live_keywords.json             derivation receipt (10 keywords, 4 of them phrases)
fixtures.py                    85 fixtures + DOCUMENTED_DIVERGENCE
differential.py                LEGACY / CANDIDATE / LIVE columns, hard assertions
probe_ar.py                    the AR's own strings, FAIL-OPEN / FAIL-CLOSED accounting
probe_fuzz.py                  230-string sweep, every divergence classified
probe_f7f8.py                  round-4 rows (F7 slash lists, F8 frame verbs), both columns
probe_comma_breadth.py         the comma tightening's breadth on ordinary card bodies (F10)
replay_issues.py               DONE-MEANS 3 replay (host-only cache, else trip strings)
replay_strings.json            the published trip strings — the only replay input committed
verify_live.py                 post-install acceptance gate (85 fixtures)
verify_live.before.out         the pre-install receipt
patch/apply_sha5790.py         wrapper splicer: fingerprint, copy probes, first request
patch/first_request_probe.py   runs a gate copy as __main__ and answers its first request
fetch_issues.py                Linear body fetch -> issue_texts.local.json (gitignored)
fetch_comments.py              Linear comment fetch -> issue_comments.local.json (gitignored)
tests/                         41 tests: predicate, change surface, live parity, splice, hygiene
```

Nothing in this directory carries a Linear body, an absolute local path or the live
module's hash: `issue_texts.json` and `issue_comments.json` are deleted, the fetchers
write `*.local.json` which `.gitignore` excludes, and `tests/test_hygiene.py` fails the
build if any of that is reintroduced.

Diff surface: `host-patches/sha5790-jev-gate-human-keyword/**` only. No HEAVY branch, no
focus logic, no gateway code, no service file.
