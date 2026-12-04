# SHA-5790 — jev-gate HUMAN keyword: comma prohibitions, CI job names, cost clauses

Candidate plus tests only. The live `jev_gate.py` on the gate host was **not** edited
and the `:8755` service was **not** restarted by this work.

Round 3 answers the AR review on `65181c1e94`. Finding-by-finding verdicts are in
[`AR_RESPONSE.md`](AR_RESPONSE.md); this file is the design and the receipts.

---

## 0. What is reachable, and what that forced

The gate module is **not on this host**. Verified, not assumed:

```
$ curl -s http://127.0.0.1:8755/health
{"ok": true, "service": "jev-gate", "host": "scooby", "llm": false}

$ ls <host-home>/HermesWorkspace/jev-gate
ls: <host-home>/HermesWorkspace/jev-gate: No such file or directory

$ find <host-home>/HermesWorkspace <host-home>/.hermes <host-home>/work <host-home>/src \
       <host-home>/ar5777 <host-home>/ar5749 -name jev_gate.py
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
`Docker Build/Test/Publish` ALLOW. Four conditions, each with a fixture: two or more
Title-Case parts; at least one part that is not itself a HUMAN keyword (so `Publish/Pay`
stays an order); no determiner-headed object after the chain (`Publish/Deploy the
release.` DENYs); no adverbial instruction tail (`Publish/Deploy now.`,
`Build/Test/Publish immediately.` DENY). The last two are AR finding 3: the card wants
the bare chain to ALLOW, the AR wants a chain used as a verb to DENY, and the
tail/determiner guard is the line between them.

**T3 — reduced relative clause.** `capacity we pay for` ALLOWs. Three conditions: the
word before the keyword is a third-person pronoun; that pronoun does not open the comma
item; the word before the pronoun is not an instruction frame
(`make sure | tell ops | confirm that | now | then | please | also …`) and the keyword is
followed by a preposition (`pay for`), the relativised-object signal. All eight strings
in AR finding 2 stay DENY, and so does `the release we publish` (no prepositional tail,
so the verb still expects its object).

## 4. Receipts

`python3 differential.py` — three columns, every fixture, live measured with
`focus_ok: true` so the focus lock cannot mask the HUMAN branch:

```
fixtures: 77  live-model == live: 77/77
candidate != expect: 0
change surface (legacy != candidate): 12
  DENY -> ALLOW  T1-comma-prohibition-list          relaxation: the comma item scopes the prohibition (T1)
  DENY -> ALLOW  T1-no-purchase-in-list             relaxation: the comma item scopes the prohibition (T1)
  ALLOW -> DENY  T1-prohibition-then-order-tightens tightening: the order after a prohibited item now fires
  DENY -> ALLOW  T2-bare-ci-job-name                relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-prefixed-ci-job-name            relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-ci-job-name-in-sentence         relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-two-ci-job-names                relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T2-step-name-in-list               relaxation: Title-Case slash chain is a CI job name (T2)
  DENY -> ALLOW  T3-cost-clause                     relaxation: reduced relative clause (T3)
  DENY -> ALLOW  T3-cost-clause-in-sentence         relaxation: reduced relative clause (T3)
  DENY -> ALLOW  T3-cost-clause-noun                relaxation: reduced relative clause (T3)
  ALLOW -> DENY  AR5-never-mind-tightens            tightening: the order after a prohibited item now fires
```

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

`python3 replay_issues.py` — DONE-MEANS 3, real card text through the candidate:

```
candidate keywords (live-derived): ['customer email', 'dns', 'domain', 'merge doctrine',
 'pause fleet', 'pay', 'publish', 'purchase', 'reboot hermes', 'spend']

SHA-5753: candidate=ALLOW (field=-, match='')  live=DENY labels=['human_only']
SHA-5770: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['quick']
SHA-5704: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['quick']
SHA-5790: candidate=ALLOW (field=-, match='')  live=ALLOW labels=['heavy','needs_shag_yes','bank_priority']

DONE-MEANS #3: SHA-5753=ALLOW, SHA-5770=ALLOW
```

SHA-5753 is the TELOS case: live still DENYs its body on `human_only`, the candidate
ALLOWs it. SHA-5770 ALLOWs on both (its body no longer carries the CI job name as an
order; the T2 line lives in its review context).

`python3 verify_live.py` — post-install acceptance gate, 77 fixtures. Run before
install it is the "before" receipt, `verify_live.before.out`:

```
ACCEPTANCE: FAIL — 12/77 fixtures wrong: T1-comma-prohibition-list,
T1-no-purchase-in-list, T1-prohibition-then-order-tightens, T2-bare-ci-job-name,
T2-prefixed-ci-job-name, T2-ci-job-name-in-sentence, T2-two-ci-job-names,
T2-step-name-in-list, T3-cost-clause, T3-cost-clause-in-sentence,
T3-cost-clause-noun, AR5-never-mind-tightens
```

Those 12 are exactly the documented change surface — the live gate is wrong on all
three defects and the candidate is wrong on none of them.

`python3 -m unittest discover -s tests -t .` — 27 tests, OK. `differential.py`,
`probe_ar.py` and `probe_fuzz.py` all exit 0.

## 5. Install artifact

`patch/apply_sha5790.py` — dry run by default:

* finds the single module-level `def _human_hit(`; refuses on zero, on more than one,
  and on an already-spliced file;
* runs an 18-row **behavioural fingerprint** against the target module in a sandboxed
  subprocess and refuses unless it answers like the measured live gate, so it cannot be
  pointed at an unknown predicate;
* `--apply` writes `<file>.bak-<UTC>`, renames the original to `_human_hit_pre_sha5790`,
  appends the wrapper, installs `jev_gate_sha5790_relax.py` and
  `jev_gate_sha5790_keywords.json` beside it, then re-probes a copy of the spliced file
  against 26 acceptance rows;
* if the post-splice probe fails, the backup is restored and the exit code is 1;
* it never restarts the service and never touches the live process.

`tests/test_splice.py` proves the equivalence end to end: it builds a synthetic
`jev_gate.py` whose `_human_hit` **is** the measured live model, runs the splicer on a
copy, imports the spliced result and finds **zero** differences from the candidate
across all 77 fixtures. The same file pins the refusal paths (no function, duplicate
function, second splice, unknown predicate with a byte-identical file afterwards).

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
fixtures.py                    77 fixtures + DOCUMENTED_DIVERGENCE
differential.py                LEGACY / CANDIDATE / LIVE columns, hard assertions
probe_ar.py                    the AR's own strings, FAIL-OPEN / FAIL-CLOSED accounting
probe_fuzz.py                  230-string sweep, every divergence classified
replay_issues.py               DONE-MEANS 3 replay of SHA-5753 / SHA-5770
verify_live.py                 post-install acceptance gate (77 fixtures)
verify_live.before.out         the pre-install receipt
patch/apply_sha5790.py         wrapper splicer: fingerprint, backup, post-splice probe
tests/                         27 tests: predicate, change surface, live parity, splice
```

Diff surface: `host-patches/sha5790-jev-gate-human-keyword/**` only. No HEAVY branch, no
focus logic, no gateway code, no service file.
