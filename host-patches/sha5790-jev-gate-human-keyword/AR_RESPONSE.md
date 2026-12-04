# SHA-5790 — response to the AR review on `65181c1e94`

Every finding was reproduced against this host before it was accepted or rejected.
Commands are runnable as written; the outputs quoted here are pasted from this
workspace.

Headline: **5 confirmed, 1 confirmed-in-part / false-in-part.** All of it is fixed in
this round, and the fix is structural rather than a patch over the symptoms: the gate's
own predicate is no longer re-implemented, it is wrapped.

---

## 1 (high) Keyword derivation drops four live orders — **CONFIRMED**

Reproduced: the live HUMAN branch fires on `pause fleet`, `reboot hermes`,
`customer email` and `merge doctrine`, while the shipped `live_keywords.json` carried
six single tokens. The review's round-2 `probe_ar.py` rows were:

```
1  ALLOW  DENY  FAIL-OPEN  'pause fleet now.'
1  ALLOW  DENY  FAIL-OPEN  'reboot hermes now.'
1  ALLOW  DENY  FAIL-OPEN  'customer email the vendor now.'
1  ALLOW  DENY  FAIL-OPEN  'apply the merge doctrine now.'
```

(That script was in the reviewer's scratch tree, not the repo; the live side of every
row is independently re-measured here — `DENY`, `human_only`, match `pause fleet` /
`reboot hermes` / `customer email` / `merge doctrine`.)

Root cause was exactly as reported: only single tokens were posted. `derive_keywords.py`
now derives **phrases** as well (multi-word seeds plus the 2-/3-grams of the card
corpus), keeps a term only when live answers `human_only` *and* returns that term as
`match`, and re-probes every kept term under `no <term> now.` to prove the keyword
branch fired:

```
probed 453 candidate terms
live HUMAN keywords (10): ['customer email', 'dns', 'domain', 'merge doctrine',
 'pause fleet', 'pay', 'publish', 'purchase', 'reboot hermes', 'spend']
```

After: all four rows are `MATCH DENY` on the candidate (`probe_ar.py` exit 0).

## 2 (high) The relative-clause rule is a subject allow with a one-word prefix — **CONFIRMED**

Reproduced by reading the round-2 predicate against the measured live side: the old
`_in_relative_clause` accepted any pronoun that was not at position 0 with no
determiner-headed object, so `Now we publish.` / `Make sure we publish.` were ALLOW
while live answers `DENY` (`human_only`, match `publish`).

Fix: the rule no longer keys off "pronoun not at position 0". It now requires all of:
a third-person pronoun immediately before the keyword; the pronoun not opening the
comma item; the word before the pronoun not being an instruction frame
(`make sure | tell ops | confirm that | now | then | please | also …`); **and** a
prepositional tail showing the object is relativised (`pay for`).

After (`probe_ar.py`):

```
2  DENY  DENY  MATCH  'Now we publish.'
2  DENY  DENY  MATCH  'Then we pay.'
2  DENY  DENY  MATCH  'Please we publish.'
2  DENY  DENY  MATCH  'Also we spend.'
2  DENY  DENY  MATCH  'Make sure we publish.'
2  DENY  DENY  MATCH  'Tell ops we pay.'
2  DENY  DENY  MATCH  'Confirm that we pay.'
2  DENY  DENY  MATCH  'Confirm that we pay the invoice.'
```

`the release we publish` also stays DENY (no prepositional tail), and `capacity we pay
for` — the card's T3 — ALLOWs.

## 3 (high) The slash-chain rule allows orders that are not a CI job name — **CONFIRMED**

Reproduced by reading the round-2 predicate against the measured live side: the old
"chain not followed by a determiner" guard suppressed
`Publish/Deploy now.` and `Build/Test/Publish immediately.`, while live answers `DENY`
(`human_only`, match `Publish`).

Fix: the chain must be two or more Title-Case parts, at least one part that is not
itself a HUMAN keyword (`Publish/Pay` hence stays an order), it must not be followed by
a determiner-headed object, **and** it must not be followed by an adverbial instruction
tail (`now | immediately | asap | today | …`). The tail guard is the only place the
card's T2 ("the bare chain at the start of a clause must ALLOW") and this finding
("a chain used as a verb must DENY") can both be satisfied: the bare chain has no tail,
`Build/Test/Publish immediately.` does.

After: all three rows `MATCH DENY`; `Build/Test/Publish` and
`Docker Build/Test/Publish` still ALLOW.

## 4 (high) The annotation exemption can hide an arbitrary order — **CONFIRMED**

Reproduced by inspection of the round-2 predicate, and accepted: the old
`_in_gate_output_quote` exempted any quoted span introduced by `matched`/`match`, so
`(matched: 'publish the release now')` was ALLOW while live answers `DENY`. That was a
backtick bypass under another wrapper.
It is **removed entirely** — there is no annotation code in the candidate any more.

The gate's annotation shape is now explicitly out of scope, and the reasoning is in
`REPORT.md` §6: the annotation is the gate's *output*, never card input; measured, live
treats every quoted form as a HIT; and exempting quoted spans lets
`(matched: 'publish the release now')` through, which is this finding. DONE-MEANS 2
permits "explicitly out of scope with a reason", and that is the branch taken.

After:

```
4  DENY  DENY  MATCH  "(matched: 'publish the release now')"
4  DENY  DENY  MATCH  '(matched publish the release and pay the invoice)'
4  DENY  DENY  MATCH  "match 'pay the invoice today'"
4  DENY  DENY  MATCH  "(matched: 'publish')"
4  DENY  DENY  MATCH  '(matched publish)'
```

## 5 (high) The splicer deletes live allow rules and adds suffix denies — **CONFIRMED**

This was the most important finding, and it was structural: the splicer replaced
`_human_hit`, so NOUN_AFTER, FENCED and the lane-label behaviour disappeared, and the
replacement added an inflection suffix rule that live does not have.

Fix, two parts:

1. **No rewrite.** `patch/apply_sha5790.py` renames the gate's own function to
   `_human_hit_pre_sha5790` and adds a wrapper that calls it as an **oracle**:
   `_sha5790_refine(text, _human_hit_pre_sha5790)`. The relaxation module can only
   suppress a hit for the three card shapes, or re-assert a hit that a line-scoped
   prohibition swallowed after a comma. It cannot delete a live allow rule, because it
   never sees the live predicate's internals.
2. **The model was wrong where the AR measured it wrong.** `live_reference.py` is now
   the measured baseline: NOUN_AFTER is the measured 14-noun set, FENCED is triple
   backticks only, and there is **no inflection allowance** (`publishes`, `publishing`,
   `published`, `payment` never hit — measured).

After (`probe_ar.py`, finding 5 rows):

```
5  ALLOW  ALLOW  MATCH  'Name the exact publish action required.'
5  ALLOW  ALLOW  MATCH  'the publish lock stands'
5  ALLOW  ALLOW  MATCH  'site review then ```publish the release```'
5  ALLOW  ALLOW  MATCH  'ungraded, PAY path: site review'
5  ALLOW  ALLOW  MATCH  'without publish'
5  ALLOW  ALLOW  MATCH  'the pipeline publishes on merge'
5  ALLOW  ALLOW  MATCH  'publishing the catalog is out of scope'
```

`tests/test_splice.py` pins this mechanically: it builds a synthetic `jev_gate.py` whose
`_human_hit` **is** the measured live model, runs the splicer on a copy, imports the
spliced module, and asserts **zero** verdict differences from the candidate across all
77 fixtures.

The round-2 module comment that "the live gate does not honour `without`" was also
false, as reported; `without` is a measured prohibition opener and is in the model.

## 6 (medium) The shipped patch is not an install artifact and the tests do not see the holes — **CONFIRMED in part, FALSE_POSITIVE in part**

**Confirmed, fixed.** `patch/pre/jev_gate.py` was a 51-line reconstruction and
`jev_gate_sha5790.patch` did not apply to anything real; `legacy.py` was the same straw
man, so 38 green tests proved nothing about the gate. Both are **deleted**. The suite is
27 tests that assert against the measured live model, a change-surface manifest, a live
parity check, and the splicer's own output.

**False positive.** The finding states the live file *is* on this host:

> It is: `~/HermesWorkspace/jev-gate/jev_gate.py`, sha256 `e5eb32c2bc6c28e5…`, prefix
> `e5eb32c2bc6c28e5`, and GET `http://127.0.0.1:8755/health` returned 200.

The health check is reachable, but for a different reason, and the file is not present:

```
$ curl -s http://127.0.0.1:8755/health
{"ok": true, "service": "jev-gate", "host": "scooby", "llm": false}

$ ls <host-home>/HermesWorkspace/jev-gate
ls: <host-home>/HermesWorkspace/jev-gate: No such file or directory

$ find <host-home>/HermesWorkspace <host-home>/.hermes <host-home>/work <host-home>/src \
       <host-home>/ar5777 <host-home>/ar5749 -name jev_gate.py
(no output)

$ lsof -nP -iTCP:8755 -sTCP:LISTEN
sshd-sess 70244 pi 12u IPv4 127.0.0.1:8755 (LISTEN)
```

`host: scooby` and an `sshd-session` listener mean `:8755` is a reverse forward to the
gate host, not a local process with a readable module. A sha256 comparison from this
lane is therefore not possible, and the artifact was rebuilt around that fact: the
splicer is shape-tolerant (one module-level `def _human_hit(`, indentation-based block
detection, no line numbers) and gated by an 18-row **behavioural fingerprint** so it
refuses to touch a predicate that does not answer like the measured gate.

## What holds, unchanged

* T1 comma list, bare and prefixed `Build/Test/Publish`, `capacity we pay for`:
  candidate ALLOW, live `human_only` DENY.
* `You publish the release.`, `We publish the release.`, `Publish the release now.`:
  DENY on both.
* HEAVY and FOCUS_OK untouched (they are not in the diff at all).
* `no publish, pay the invoice.` DENY is kept and pinned — the comma rule working, per
  the review's own note.
* Draft PR only, no merge, no ready-for-review, no service restart, no live edit.
