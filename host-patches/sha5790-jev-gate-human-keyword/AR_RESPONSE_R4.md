# SHA-5790 — response to the round-4 AR review on `a6e377aad9`

Scope of this round is the rework comment of 14:5x CT: **F7, F8, F9, F11 fixed; F10
FALSE_POSITIVE (kept); F12 UNCLEAR (no action)**. Each finding was reproduced on this
lane before it was accepted or rejected, with the live gate measured through
`POST /v1/classify` (`focus_ok: true`) so the focus lock cannot mask the HUMAN branch.

Headline: **4 confirmed and fixed, 1 confirmed-as-intended (F10), 1 no-action (F12).**
Nothing outside `host-patches/sha5790-jev-gate-human-keyword/**` was touched. The live
`jev_gate.py` was not edited and the `:8755` service was not restarted.

---

## F7 (high) An instruction that follows a slash list — **CONFIRMED, fixed**

Reproduced with `probe_f7f8.py` before any change:

```
F7-slash-list-right-now      ALLOW      DENY   NO     'Publish'  'Publish/Deploy right now.'
F7-bare-slash-chain          ALLOW      DENY   NO     'Publish'  'Publish/Deploy'
```

Root cause was as reported and slightly wider than reported: the chain rule accepted any
Title-Case slash chain whose parts were not *all* keywords, and `Deploy` is not a HUMAN
keyword — so `Publish/Deploy` and `Pay/Deploy` were read as names. The tail guard only
understood single-word adverbials, so `right now` walked through.

Fix, two rules:

1. **the keyword must not be the first part of the chain.** A CI job name has a
   qualifier in front of the keyword (`Build/Test/Publish`, `Docker Build/Test/Publish`).
   A chain that *opens* with the keyword is an imperative verb, and live agrees: DENY.
   The "at least one part is not a keyword" rule is kept as well, so `Publish/Pay` and
   `Deploy/Publish` stay orders.
2. **two-word adverbial tails** are instruction tails: `right now`, `right away`,
   `as soon`, `at once`, `from now`, `in future`.

After:

```
F7-slash-list-right-now      DENY       DENY   yes    'Publish'
F7-bare-slash-chain          DENY       DENY   yes    'Publish'
F7-bare-slash-chain-pay      DENY       DENY   yes    'Pay'
F7-slash-list-as-soon-as     DENY       DENY   yes    'Publish'
F7-ci-name-control           ALLOW      DENY   NO     'Publish'      <- the card's T2
F7-ci-name-prefixed          ALLOW      DENY   NO     'Publish'      <- the card's T2
```

`Pay/Deploy` and `Publish/Deploy as soon as CI is green.` were found while probing the
same class and are pinned too. Five new DENY fixtures (`F7-*`) plus a
`Build/Test/Publish right away.` case where the name *is* used as a command.

## F8 (high) `Tell ops we pay for the invoice.` — **CONFIRMED, fixed**

Reproduced: candidate ALLOW, live DENY (`match='pay'`). The lookbehind inspected only
`words[-2]`, which is `ops`.

Fix: instruction verbs are scanned in the **five words before the relative pronoun**
(`FRAME_WINDOW = 5`), bounded by the comma item — `tell, told, make, confirm, ensure,
check, verify, note, remind, know, hope, think, say, ask, want, need, must, should, will,
would, can, could, please, sure, let, ping, message, notify, email, assume, expect,
decide, agree`. The set deliberately excludes determiners, copulas and `have/has/had`:
including those would re-DENY the card's own T3 (`This lane has capacity we pay for`).

After:

```
F8-tell-ops-pay-for          DENY       DENY   yes    'pay'
F8-tell-team-publish-for     DENY       DENY   yes    'publish'
F8-ping-scooby-pay-for       DENY       DENY   yes    'pay'
F8-relative-control          ALLOW      DENY   NO     'pay'   <- T3, unchanged
F8-relative-control-2        ALLOW      DENY   NO     'pay'   <- T3, unchanged
```

Two new DENY fixtures, and one ALLOW control (`The idle lane has spare capacity we pay
for today.`) so the wider scan cannot quietly eat ordinary cost clauses. All AR finding 2
strings still DENY; `the release we publish` still DENYs (no prepositional tail).

## F9 (high) The install artifact can break the service it patches — **CONFIRMED, fixed**

Reproduced end to end on a synthetic gate with the live layout. The round-3 artifact
produced exactly the failure the review measured:

```
$ PORT=8898 python3 <appended-copy>.py ; POST one request
POST -> RemoteDisconnected
server stderr: NameError: name '_human_hit' is not defined
```

Three changes, in the order they matter:

1. **The wrapper is no longer appended.** `plan()` inserts it at the end of the original
   function body, so the definition precedes every module-level use including a
   `__main__` block. `plan()` refuses when the guard sits above the function, and it
   re-checks the spliced text for `def _human_hit(` being after any guard.
2. **Validation happens before the write, on a copy.** The installer copies the gate's
   *directory* to a temp dir (so sibling imports still resolve), splices the copy, and
   requires two passes: 33 acceptance rows through an import probe **and** 33 rows
   through a genuine **first request** with the copy run as `__main__`
   (`patch/first_request_probe.py` neutralises `server_bind`/`server_activate` and
   answers the first request from `_human_hit`, so no socket is opened and `:8755` is
   never touched). Only then is the live file written; afterwards both probes run again
   against the installed file and the backup is restored on any failure.
3. **No silent no-op on a missing helper.** The helper is loaded by path from the gate's
   own directory (no `sys.path`/cwd dependency). If it cannot be loaded, `_human_hit`
   raises `RuntimeError` on the first call instead of returning the unfixed verdict, and
   a relaxation-layer exception keeps the *oracle's* verdict (the fail-closed direction)
   with one line on stderr.

Receipt on the live-shaped copy:

```
function    : _human_hit at lines 190-195 (6 lines, renamed, body untouched)
wrapper     : def _human_hit at line 250 of the spliced file (before any __main__ guard)
fingerprint : 21/21 controls match the measured live gate
copy probes : 33/33 rows on the import probe, 33/33 rows on the first-request probe
post-splice : 33/33 rows on the installed file (import probe and __main__ first request)

first request on port 8899, the file run as __main__:
T1  -> ALLOW   F7 -> DENY   F8 -> DENY   T2 -> ALLOW   IMP -> DENY
```

`tests/test_splice.py::LiveLayoutTest` pins all of it: wrapper above the guard, all 85
fixtures correct through a real first request, refusal of a gate whose guard precedes the
function (file byte-identical afterwards), the round-3 appended layout rejected by the
harness, and `RuntimeError` when the helper is missing.

## F10 (medium) The comma rule creates a new false-DENY class — **FALSE_POSITIVE, behaviour kept**

The AR-VERIFY ruling on SHA-5795 was FALSE_POSITIVE; the behaviour is mandated by DO #1
and is kept. What I changed is that it is no longer only two pinned rows: `probe_comma_breadth.py`
prints both columns for eleven ordinary card bodies and writes `probe_comma_breadth.json`.

```
candidate=DENY  live=ALLOW    'no deploy, publish the changelog'
candidate=DENY  live=ALLOW    'no spend, pay the invoice'
...  11/11

11 ordinary card bodies probed; candidate stricter than live on 11
```

REPORT.md documents the mechanism and states the trade-off explicitly: a narrower rule
("only the final item may fire") is a change to DO #1, not a defect in this candidate.

## F11 (medium) Internal material in a public fork — **CONFIRMED, fixed**

`gh api repos/shagghiesuperstar/hermes-agent` and `LAMBODOG/hermes-agent` both return
`visibility: public`, so the review is right.

* `issue_texts.json` (four full Linear bodies, storefront/bucket detail, a probe key) and
  `issue_comments.json` are **deleted from the tree**.
* `fetch_issues.py` / `fetch_comments.py` now write `issue_texts.local.json` /
  `issue_comments.local.json`, and this directory's `.gitignore` excludes both (and the
  old names) so they cannot come back by accident. `replay_issues.py` uses the cache when
  it exists and otherwise replays `replay_strings.json` — the published trip strings, the
  only replay input that is committed.
* `REPORT.md` and `AR_RESPONSE.md` now show paths home-relative, and the live module's
  sha256 prefix is no longer quoted anywhere in the tree (a neutral hex string stands in
  for it in the `DOT-sha-only` fixture).
* `tests/test_hygiene.py` is the guard, and it checks the *shape* of the leak rather than
  enumerating the identifiers (listing them in a public file would repeat it): no absolute
  home path in any text file, no JSON carrying a Linear `description`+`comments` payload,
  no host-only cache committed, no replay row beyond name/group/expect/text, and
  `.gitignore` still covering the caches.

Residual, stated rather than hidden: the earlier commits on this branch still contain the
deleted JSON in history, and the stale round-2 branch on the other fork still carries the
fabricated pre-image. This round ships new commits (the AR verified a pinned head); it
does not rewrite published history. If Scooby wants the blobs gone, that is a history
rewrite of a public fork — an operator decision, not this card's.

## F12 (low) §6 wording — **UNCLEAR, no action**

Ruling was UNCLEAR / no action. The wording point is moot in this head for a different
reason: as part of F11 the quoted path and hash are gone, and the sentence now says what
is established — the file is absent *on this lane*, while `host: scooby` on the health
endpoint and an `sshd-session` listener show the gate lives behind the reverse forward.

---

## What holds, unchanged

* T1 comma list, bare and prefixed `Build/Test/Publish`, `capacity we pay for`:
  candidate ALLOW, live `human_only` DENY.
* `You publish the release.`, `We publish the release.`, `Publish the release now.`:
  DENY on both.
* HEAVY and FOCUS_OK untouched (they are not in the diff at all); `:8755` untouched.
* `no publish, pay the invoice.` DENY is kept and pinned.
* `check_model.py` 257/257; `differential.py` 85 fixtures, 85/85 model-vs-live, 0
  candidate-vs-expect mismatches; `probe_ar.py` 28 rows, 0 fail-open, 0 fail-closed;
  `probe_fuzz.py` 230 strings, 32 divergences, 0 unexplained; 41 unit tests green.
* Draft PR only, no merge, no ready-for-review, no service restart, no live edit.
