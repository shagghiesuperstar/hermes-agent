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
| `patch/apply_sha5801.py` | splice + pre-image sha gate + dry run + import and first-request probes |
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
spliced copy passes all 55 acceptance rows both on import and on its first request as
`__main__`.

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
