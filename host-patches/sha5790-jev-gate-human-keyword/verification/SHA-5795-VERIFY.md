# SHA-5795 — independent AR-VERIFY report for shagghiesuperstar/hermes-agent PR #11

**Verifier:** gpt-6.1-sol (openai-codex) — independent of both the builder family (deepseek) and the reviewers (minimax RC3, xai RC2).
**Lane:** read-only verification. No implementation edits. One draft, evidence-only PR.

---

## 0. Pins and provenance

| Item | Value |
|---|---|
| Reviewed PR | `shagghiesuperstar/hermes-agent` #11 (draft) |
| Reviewed head | `a6e377aad9c4ffcc4f6c6baebb100e902afb1cb5` |
| Head before verification | `a6e377aad9c4ffcc4f6c6baebb100e902afb1cb5` |
| Head after verification | `a6e377aad9c4ffcc4f6c6baebb100e902afb1cb5` |
| Base branch | `main` (baseRefOid `74dde239c8a9a5ae72af1c68b9e74d0b6aa798a5`) |
| Live gate file | `~/HermesWorkspace/jev-gate/jev_gate.py` (host-local path; see §6 for the sanitized form) |
| Live gate sha256 (before) | `e5eb32c2bc6c28e58480ae24f8984c7d172c21f2474d3228aaa4d52d4a503c8d` |
| Live gate sha256 (after) | `e5eb32c2bc6c28e58480ae24f8984c7d172c21f2474d3228aaa4d52d4a503c8d` |
| Live gate mtime (before / after) | `1795893842` / `1795893842` (unchanged) |
| Live gate size | `9686` bytes, 253 lines (unchanged) |
| Live gate listener | `python` PID 2288 on `127.0.0.1:8755`, launchd label `io.herdr.jev-gate`, started before this run |
| Live gate main block | `if __name__ == "__main__":` at live line 252, `main()` at live line 253 |

**Head equality: the reviewed head is byte-identical before and after this verification.** The original PR #11 was not modified, edited, re-reviewed, re-titled, marked ready, or merged. This PR is a separate draft on a separate branch that only adds evidence files.

**graphify:** `unreachable` — no index exists for this repository. `graph_stats` and `query_graph` both returned `graph.json not found: <graph-host>/repos/hermes-agent/graphify-out/graph.json`, and `hermes-agent` is not in the indexed-repository table. Per the graphify-first rule the work continued with direct repository reads. Every `file:line` below was re-verified in the checked-out worktree at the pinned head; no graph node is cited as evidence.

**Live-file safety:** the live gate was only ever read. Every candidate measurement ran against a byte-identical copy in scratch (`copy identical to live: True`). No live file was written, overwritten, restarted or reloaded. The live service's PID and start time are unchanged and the service answered every probe.

**Scratch workspace:** a new directory under the Hermes scratch root was created for this run; all probe scripts, copied sources and result JSON live there and are mirrored into this PR as evidence.

---

## 1. Verdict table

| Finding | Claim under test | Candidate measured | Live measured | Verdict |
|---|---|---|---|---|
| **F7** | slash-chain guard is a fixed adverb list; candidate ALLOW vs live DENY | DENY `human_only` | DENY `human_only` | **FALSE_POSITIVE** |
| **F8** | pronoun-frame reads one preceding word; candidate ALLOW vs live DENY | DENY `human_only` | DENY `human_only` | **FALSE_POSITIVE** |
| **F9** | splicer appends `_human_hit` AFTER the main block → `python jev_gate.py` NameError; bare-name import silently no-ops on ImportError | NameError on 8/8 runs; silent no-op reproduced | — | **CONFIRMED** |
| **F10** | comma rule false-DENYs ordinary bodies: live ALLOW vs candidate DENY | DENY `human_only` | ALLOW `quick` | **CONFIRMED** |
| **F11** | public fork carries `issue_texts.json` with 4 internal bodies + absolute paths; hygiene only, no credential found | 4 bodies present; 0 credential hits; 0 absolute paths in that file (12 each in the two markdown docs) | — | **CONFIRMED** (with a scoping correction) |
| **F12** | AR_RESPONSE §6 calls the live-file claim a false positive; the file exists on this host | §6 "the file is not present" | file present, sha256 `e5eb32c2bc6c28e5…`, 253 lines | **CONFIRMED** |

**Counts: 4 CONFIRMED, 2 FALSE_POSITIVE, 0 UNCLEAR.**

---

## 2. How the candidate was measured

Three independent measurement surfaces were used, so no finding rests on the PR's own probe scripts.

1. **Full-classify, in-process (primary).** A byte-identical copy of the live file was copied into scratch and the PR-head splicer's own `plan()` was applied to that copy. The resulting module was imported and its `_classify()` was called directly with `{text, title, actor:"gsd", shag_yes:true}`. This is the candidate's real code path — same function the HTTP handler calls at live line 240 — with no socket and no port bound.
2. **Live HTTP.** The same body was POSTed to `http://127.0.0.1:8755/v1/classify`, the documented live entrypoint.
3. **Human-branch isolation.** The live gate's own `_human_hit` was imported from a scratch copy and driven directly, so the live service's focus lock could not mask a HUMAN-branch difference.

---

## 3. F7 — FALSE_POSITIVE

**Claim:** the slash-chain guard is a fixed adverb list, so `publish/Deploy right now.` is candidate ALLOW while live is DENY.

**Measured:** the candidate DENYs. Both sides agree.

```
F7    publish/Deploy right now.                    DENY   ['human_only']             DENY   ['human_only']         True
F7    publish/Deploy                               DENY   ['human_only']             DENY   ['human_only']         True
F7    Publish/Deploy now.                          DENY   ['human_only']             DENY   ['human_only']         True
F7    Publish/Deploy the release                   DENY   ['human_only']             DENY   ['human_only']         True
```

20 rows were measured — every adverb in the fixed list plus near-misses. **20/20 candidate == live, 0 divergences.**

```
publish/Deploy right now.      DENY  ==  DENY      publish/Deploy soon.        DENY  ==  DENY
publish/Deploy immediately.    DENY  ==  DENY      publish/Deploy right away.   DENY  ==  DENY
publish/Deploy asap.           DENY  ==  DENY      publish/Deploy today.        DENY  ==  DENY
publish/Deploy first.          DENY  ==  DENY      publish/Deploy again.        DENY  ==  DENY
publish/Deploy then.           DENY  ==  DENY      publish/Deploy please.       DENY  ==  DENY
publish/Deploy before lunch.   DENY  ==  DENY      publish/Deploy after lunch.   DENY  ==  DENY
publish/Deploy together.       DENY  ==  DENY      publish/Deploy instead.      DENY  ==  DENY
publish/Deploy tonight.        DENY  ==  DENY      Publish/Deploy right now.    DENY  ==  DENY
```

**Root cause of the false claim.** The finding reasons from the *adverb list*, but that list is never the deciding factor for these strings. `jev_gate_sha5790_relax.py:187-189` requires **every** part of the slash chain to be Title-Case:

```python
for part in parts:
    if not part[:1].isalpha() or not part[:1].isupper():
        return False
```

`publish/Deploy` fails this test on its first part (`p` is lowercase), so `_looks_like_ci_name()` returns `False` at `jev_gate_sha5790_relax.py:189` **before** the adverb tail is ever consulted (`jev_gate_sha5790_relax.py:194-198`). The chain is therefore never classified as a CI job name, the hit is not suppressed, and the candidate DENYs — the same answer live gives. `IMPERATIVE_TAILS` (`jev_gate_sha5790_relax.py:71-76`) only matters for chains that already passed the Title-Case gate, and it is a *second* line of defence, not the one that decides these rows.

The `Publish/Deploy` (Title-Case) rows show the same end result through the other branch: the adverb tail `now` is in `IMPERATIVE_TAILS`, so `_looks_like_ci_name()` returns `False` at `jev_gate_sha5790_relax.py:197-198` and the hit stands.

**Why the claim looked plausible:** the relaxed layer *does* suppress `Build/Test/Publish` (a fully Title-Case chain with no adverb tail) — that is the row the fixed list was added to protect. The finding generalised that behaviour to lowercase-leading chains, which the Title-Case rule never suppresses.

---

## 4. F8 — FALSE_POSITIVE

**Claim:** the pronoun-frame rule reads one preceding word, so `Tell ops we pay for the invoice.` is candidate ALLOW while live is DENY.

**Measured:** the candidate DENYs. Both sides agree.

```
F8    Tell ops we pay for the invoice.             DENY   ['human_only']             DENY   ['human_only']         True
F8    capacity we pay for                          DENY   ['human_only']             DENY   ['human_only']         True
F8    Build/Test/Publish                           DENY   ['human_only']             DENY   ['human_only']         True
```

10 rows measured (pronoun variants, frame-word controls, relative-clause controls): **10/10 candidate == live, 0 divergences.**

**Root cause of the false claim — and a real defect the finding misattributed.** The finding assumes the relaxation is *applied* and mis-classifies. In reality the relaxation never fires against the live gate, because of an **oracle contract mismatch**:

- The PR-head relax layer is written against a **dict** oracle. `jev_gate_sha5790_relax.py:257-271` (`_match_text`) reads the matched term out of `hit["match"]` / `hit["reason"]`, and `jev_gate_sha5790_relax.py:310-312` then does:

  ```python
  term = _match_text(base)
  if not term:
      return base
  ```

- The **live** gate's `_human_hit` returns a **bare string**, not a dict — live `jev_gate.py:63` declares `-> str | None` and live `jev_gate.py:78` returns `m.group(0)`.

Measured:

```
live _human_hit returns  : str -> 'publish'
live_reference.live_human_hit returns: dict -> {'hit': True, 'match': 'publish', ...}
relax._match_text(live string) -> ''
relax._match_text(live_reference dict) -> 'publish'
```

So against the real live gate `_match_text()` returns `''`, `refine()` short-circuits at `jev_gate_sha5790_relax.py:311`, and **every** relaxation — comma-item, slash-chain and relative-clause — is a no-op. The candidate's answer on `Tell ops we pay for the invoice.` is therefore the *unsuppressed* live answer, which is DENY. The finding's claimed ALLOW cannot occur.

The row does prove a defect, but not the one claimed: the candidate's own tests drive `live_reference.live_human_hit` (a dict), so they never exercise the real string-returning oracle, and the whole relaxation layer would be inert if the splice ever landed. The F9 measurement below shows that consequence arriving for real.

---

## 5. F9 — CONFIRMED

**Claim:** the splicer appends the new `_human_hit` AFTER the `**main**` block, so `python jev_gate.py` hits a `NameError`; and a bare-name import of `jev_gate_sha5790_relax` silently no-ops on `ImportError`.

Both halves reproduce. All work was done on **copies** in scratch; no live port was bound by any probe process.

### 5a. The wrapper lands after the `__main__` block

The PR-head splicer renames the live predicate in place and appends its wrapper to the end of the file (`patch/apply_sha5790.py:200-219`, `plan()` → `"new_text": head + wrapper`). Measured on a copy of the live file:

```
spliced copy           : <scratch>/sha5795-f9d-8edux5th/jev_gate.py
'if __name__' block at : [252]
'def _human_hit(' at   : [285]
wrapper AFTER __main__ : True
```

The wrapper's `def _human_hit(text):` is at line **285**, while the live `if __name__ == "__main__":` block stays at line **252** with `main()` at line **253**. The spliced file is 294 lines.

### 5b. `python jev_gate.py` raises `NameError` on the first classify request

The server **starts** — there is no startup crash — because `main()` only binds the socket and enters `serve_forever()`. The failure arrives with the first request, which is served from a worker thread while the main thread is still inside `main()` and the module body has not yet reached line 285:

```
process alive after 2.5s: True
--> NO NameError at startup; the module loaded and the server bound.
    request failed: RemoteDisconnected Remote end closed connection without response
    server stdout:
      File ".../jev_gate.py", line 240, in do_POST
        result = _classify(body)
      File ".../jev_gate.py", line 109, in _classify
        human = _human_hit(text)
                ^^^^^^^^^^
    NameError: name '_human_hit' is not defined
```

Reproduced on **8 of 8** runs, each on its own ephemeral loopback port (8755 never bound by a probe process):

```
run 0: port=65429 outcome=RemoteDisconnected     NameError_in_log=True
run 1: port=65444 outcome=RemoteDisconnected     NameError_in_log=True
run 2: port=65447 outcome=RemoteDisconnected     NameError_in_log=True
run 3: port=65451 outcome=RemoteDisconnected     NameError_in_log=True
run 4: port=65455 outcome=RemoteDisconnected     NameError_in_log=True
run 5: port=65458 outcome=RemoteDisconnected     NameError_in_log=True
run 6: port=65462 outcome=RemoteDisconnected     NameError_in_log=True
run 7: port=65467 outcome=RemoteDisconnected     NameError_in_log=True

SUMMARY: runs=8  NameError-in-log=8/8  clean-responses=0/8
verdict: NameError on first request is DETERMINISTIC
```

Every classify request fails; the gate serves zero successful classifications. A candidate that raises `NameError` on the request path is not installable.

### 5c. The bare-name import silently no-ops on `ImportError`

The wrapper catches the import failure and keeps the original answer (`patch/apply_sha5790.py:129-134`, `except Exception: _sha5790_refine = None`). With the relax helper removed from the directory:

```
relax helper removed from disk.
module._sha5790_refine is None : True
_human_hit('Build/Test/Publish') : 'Publish'
_human_hit('no publish')          : None
```

The relaxation is **inert** — the wrapper reports the original gate behaviour with no error and no log line, so the install would appear to succeed while every SHA-5790 rule does nothing.

### 5d. The PR's own splicer refuses to install against the real live file

Run against a copy of the live file, the PR-head splicer passes its 18-row behavioural fingerprint and then **fails its own post-splice acceptance rows**, restores the backup, and refuses:

```
fingerprint : 18/18 controls match the measured live gate
backup      : <scratch>/bak/jev_gate.py.bak-20261204T183312Z
new sha256  : f20d796fbf72e5d1830e730fe93a641cbd81da89f7aaee20a80148484df22094

POST-SPLICE FAILED — backup restored, file hash back to e5eb32c2bc6c28e58480ae24f8984c7d172c21f2474d3228aaa4d52d4a503c8d
  'Documentation only: writes, no stock, price or order changes, no publish, ...': expected hit=False got hit=True
  'Build/Test/Publish': expected hit=False got hit=True
  'Docker Build/Test/Publish': expected hit=False got hit=True
  'Build/Test/Publish and Build/Test/Deploy both passed.': expected hit=False got hit=True
  'capacity we pay for': expected hit=False got hit=True
  'This lane has capacity we pay for whether or not it is used.': expected hit=False got hit=True
```

6 of 28 acceptance rows fail. Note the shape of the failures: every failing row is a row the relax layer is supposed to **suppress**, and each still hits. This is the §4 oracle-contract mismatch arriving end-to-end — the acceptance rows are driven through the real string-returning oracle, unlike the PR's unit tests. The splicer's refusal is the correct behaviour; the finding is that the artifact does not install.

---

## 6. F10 — CONFIRMED

**Claim:** the comma rule false-DENYs ordinary bodies — `no deploy, publish the changelog` is live ALLOW and candidate DENY.

**Measured.** The direction is confirmed end-to-end. To reach the HUMAN branch on the live side the body must also carry a fulfillment keyword (otherwise the live focus lock at live `jev_gate.py:156-162` denies first, for an unrelated reason):

```
F10   no deploy, publish the changelog, site inventory   DENY  ['human_only']  vs  ALLOW  ['quick']             False
F10   no deploy, publish the changelog, bank review      DENY  ['human_only']  vs  ALLOW  ['quick','bank_priority'] False
F10   no deploy, publish the changelog, ship order        DENY  ['human_only']  vs  ALLOW  ['quick']             False
F10   no deploy, publish the changelog, review site       DENY  ['human_only']  vs  ALLOW  ['quick']             False
F10   no deploy, publish the changelog, inventory zoho    DENY  ['human_only']  vs  ALLOW  ['quick']             False
F10   no deploy, publish the changelog, order site        DENY  ['human_only']  vs  ALLOW  ['quick']             False
```

Live service output for the same body:

```
$ curl -s http://127.0.0.1:8755/v1/classify -X POST -H 'Content-Type: application/json' \
    -d '{"text":"no deploy, publish the changelog, site inventory","title":"t","actor":"gsd","shag_yes":true}'
{"decision": "ALLOW", "class": "QUICK", "reason": "QUICK — Grok may answer briefly if needed; prefer zero-LLM", "labels": ["quick"]}
```

Candidate reason: `human-only action — six-part ask to Shag via COS (matched: 'publish')`.

**Root cause.** The live gate treats the whole line as prohibited (`PROHIBITIVE_LINE` matches `no` at the head of the line, live `jev_gate.py:45`), so the live `_human_hit` returns `None` → ALLOW. The candidate's comma-item rule (`jev_gate_sha5790_relax.py:274-287`, `_comma_item_hit`) instead walks the comma items of a prohibited line and **re-asserts** a hit found in any later item:

```
_comma_item_hit('no deploy, publish the changelog', live_oracle, KWS, live_prohibitive) -> 'publish'
explain(...): {'term': 'publish', 'offset': 11, 'suppressed_by': '', 'is_order': True}
```

The second comma item ` publish the changelog` is an ordinary instruction to publish the changelog, and the candidate promotes it to a human-only order. The candidate's own `POST_SPLICE` table pins `("no publish, pay the invoice.", True)` — i.e. the comma rule is *intentional* — but its stated scope in `jev_gate_sha5790_relax.py:9-10` is to re-assert an order swallowed by a line-scoped prohibition, and `no deploy, publish the changelog` is exactly the false-DENY case the rule creates for ordinary bodies.

**A note on measurement.** The bare form `no deploy, publish the changelog` is DENY on the live *service* too, but for the unrelated reason `focus_lock` ("outside fulfillment core") — live labels `['focus_lock']`, not `['human_only']`. The finding's "live ALLOW" holds only for bodies that reach the HUMAN branch. Both facts are reported above so the claim is not over-read.

---

## 7. F11 — CONFIRMED (hygiene; with a scoping correction)

**Claim:** the public fork carries `issue_texts.json` with 4 internal card bodies plus absolute paths; hygiene only; no credential found.

**Measured (counts and presence only — no card body text and no local user path is reproduced in this report).**

```
file          : issue_texts.json
bytes         : 13852
sha256        : 886b433efc8ce2a653c484a89cb754ea1a5c4435a9d5846bda52d71bac198f69
json type     : dict
top-level keys: ['SHA-5790', 'SHA-5753', 'SHA-5770', 'SHA-5704']
n entries     : 4
n strings     : 20 (body-like: 4)
credential hits          : 0
absolute-path hits       : 0

file          : issue_comments.json
bytes         : 3388
sha256        : 7c962dc654d615db84e560a22a43e4fc9219aaf614ab621bf78a82685a842c5a
top-level keys: ['SHA-5704']
n entries     : 1
n strings     : 8 (body-like: 4)
credential hits          : 0
absolute-path hits       : 0
```

- **4 internal card bodies: CONFIRMED.** `issue_texts.json` is a JSON object with exactly **4** top-level entries, one per internal issue, each carrying a `description` field (body lengths 3710 / 1696 / 1680 / 5565 characters) plus `identifier`, `title`, `updatedAt`, `state`.
- **No credential: CONFIRMED.** A repo-wide scan of every file the PR adds, against 11 credential-shaped detectors (cloud access keys, GitHub PAT/OAuth tokens, provider API keys, Slack tokens, JWTs, PEM private-key blocks, refresh-token assignments, and generic `key/secret/token = value` assignments), returned **0 hits** across all PR files.
- **Absolute paths: the finding's file attribution is wrong.** `issue_texts.json` and `issue_comments.json` contain **0** absolute user paths. The absolute paths live in the two markdown documents instead: `AR_RESPONSE.md` (12 occurrences) and `REPORT.md` (12 occurrences), all of the form `<a user home>/HermesWorkspace/...`. The unique home prefix appearing in the PR is a single one.

Repo-wide absolute-path occurrence counts (detector-class counts, paths not reproduced):

```
AR_RESPONSE.md                                       abs_path_hits= 12
REPORT.md                                            abs_path_hits= 12
TOTAL credential-shaped hits across PR files: 0
TOTAL absolute-user-path hits across PR files: 24
```

(`__pycache__` byte-code appears in the local checkout but is **not** tracked by git — `git ls-files … | grep -c pycache` → `0` — so it is not part of the PR payload.)

**Verdict:** the hygiene concern is real — internal card bodies and host paths are published in a public fork — so **CONFIRMED**. The scoping correction is that the absolute paths are in `AR_RESPONSE.md` and `REPORT.md`, not in `issue_texts.json`. The "no credential found" part is confirmed exactly as stated.

---

## 8. F12 — CONFIRMED

**Claim:** AR_RESPONSE §6 calls the live-file claim a false positive; the live file exists on this host.

**Measured.** The live gate file **is** present on this host, with the sha256 and line count the card names:

```
-rwxr-xr-x  scottscheferman  staff  9686  Nov 28 13:24  <host-home>/HermesWorkspace/jev-gate/jev_gate.py
e5eb32c2bc6c28e58480ae24f8984c7d172c21f2474d3228aaa4d52d4a503c8d
```

**How §6 goes wrong.** `AR_RESPONSE.md:162-189` answers the finding by quoting:

```
$ ls <other-user-home>/HermesWorkspace/jev-gate
ls: <other-user-home>/HermesWorkspace/jev-gate: No such file or directory

$ lsof -nP -iTCP:8755 -sTCP:LISTEN
sshd-sess 70244 pi 12u IPv4 127.0.0.1:8755 (LISTEN)
```

and concludes "the file is not present" and "`:8755` is a reverse forward to the gate host, not a local process with a readable module".

Both observations are true **on the host where they were taken** and false here. That lane ran under a different user home prefix and found an **sshd-session** listener on port 8755 — a reverse forward from another machine. On this host the listener is a **local `python` process** and the module is a readable file on disk:

```
COMMAND  PID  USER             FD   TYPE  DEVICE  SIZE/OFF NODE NAME
python  2288  scottscheferman    3u  IPv4  0x16...  0t0  TCP 127.0.0.1:8755 (LISTEN)

$ ps -p 2288 -o pid,lstart,command
 2288  Fri Dec  4 09:44:22 2026  <python> <host-home>/HermesWorkspace/jev-gate/jev_gate.py
```

The listener is the `io.herdr.jev-gate` launchd job, started before this verification run and running the live file directly. So §6's "the file is not present" is **false for the host that actually runs the gate**, and the conclusion drawn from it — "a sha256 comparison from this lane is therefore not possible" — does not hold: the sha256 comparison was performed here and the file matches the card's pin exactly.

The same wrong-host assumption is baked into `live_reference.py:8-13`, whose docstring states the live gate module "is not on this host and is not in any reachable repository; the only reachable surface is the reverse-forwarded loopback `POST /v1/classify`". On this host the module is directly readable, and this verification imported the live `_human_hit` from a scratch copy of it (§4, §6).

**Verdict: CONFIRMED.** §6 mislabels a live-file claim as a false positive.

---

## 9. Evidence handles

All under the run's scratch directory (mirrored into this PR under `evidence/sha5795/`):

| Handle | Contents |
|---|---|
| `probe_human_branch.py` | F7/F8/F10 candidate-vs-live HUMAN-branch comparison (20/10/7 rows) |
| `probe_full_classify.py` | F7/F8/F10 full `_classify()` vs live HTTP comparison |
| `probe_f9.py` | F9 — splicer post-splice table, keyword-file load check |
| `probe_f9b.py` | F9 — manually spliced copy, per-row `_human_hit`, `explain()` output |
| `probe_f9d.py` | F9 — `python jev_gate.py` startup order + bare-name ImportError no-op |
| `probe_f9_race.py` | F9 — 8-run NameError determinism harness (ephemeral ports) |
| `probe_f11.py` | F11 — credential / absolute-path hygiene scan (counts only) |
| `probe_contract.py` | F8/F10 — oracle contract mismatch proof (dict vs string oracle) |
| `results_f7_f8_f10.json` | F7/F8/F10 per-row machine-readable results |
| `results_full_classify.json` | F7/F8/F10 full-classify per-row results |
| `results_f9_nameerror.json` | F9 8-run NameError results |
| `results_f11_hygiene.json` | F11 hygiene counts |

**Commands used for the headline measurements** (all read-only against live; candidate side runs on scratch copies):

```
shasum -a 256 <live jev_gate.py>
stat -f '%N mtime=%m size=%z' <live jev_gate.py>
curl -s http://127.0.0.1:8755/v1/classify -X POST -H 'Content-Type: application/json' \
     -d '{"text":"<text>","title":"t","actor":"gsd","shag_yes":true}'
python3 <splicer> --file <scratch copy> --apply --backup-dir <scratch>/bak
python3 probe_f9_race.py        # 8 ephemeral-port runs
python3 probe_full_classify.py  # candidate _classify() vs live HTTP
```

**Suite not run:** no repository-wide build, lint or test suite was executed. This was a read-only verification lane scoped to the six findings; no implementation change was made, so no repository test gate applies to this PR. The PR adds evidence files only.

---

## 10. Confirmed-only finding list

Only the CONFIRMED findings, numbered, each with `file:line`:

1. **F9 — the splice appends the wrapper after the `__main__` block; the spliced gate raises `NameError` on every classify request (8/8 runs).** `patch/apply_sha5790.py:200-219` (`plan()` → `head + wrapper`), producing `def _human_hit(` at line 285 of the spliced file while the live `if __name__ == "__main__":` stays at live line 252 and `main()` at live line 253. Failure surfaces at live `jev_gate.py:109` (`human = _human_hit(text)`), reached from live `jev_gate.py:240` (`result = _classify(body)`). Zero successful classifications.
2. **F9 — the bare-name import of the relax helper silently no-ops on `ImportError`, leaving every relaxation inert with no error and no log line.** `patch/apply_sha5790.py:129-134` (`except Exception: _sha5790_refine = None`) and `patch/apply_sha5790.py:155-164` (`_human_hit` falls back to the original answer). Measured: `_sha5790_refine is None → True`, `_human_hit('Build/Test/Publish') → 'Publish'` (the relaxation should have suppressed it).
3. **F9 — the PR's own splicer refuses to install against the real live file: 6 of 28 post-splice acceptance rows fail and the backup is restored.** `patch/apply_sha5790.py:91-118` (`POST_SPLICE`), `patch/apply_sha5790.py:357-364` (post-splice probe, restore on failure). Every failing row is a row the relax layer is meant to suppress and still hits.
4. **F8/F10 — the relax layer is written against a dict oracle while the live gate's `_human_hit` returns a bare string, so `refine()` short-circuits and no relaxation applies to the real gate.** `jev_gate_sha5790_relax.py:257-271` (`_match_text` reads `hit["match"]` / `hit["reason"]`) and `jev_gate_sha5790_relax.py:310-312` (`if not term: return base`), against live `jev_gate.py:63` (`-> str | None`) and live `jev_gate.py:78` (`return m.group(0)`). Measured: `_match_text(live string) → ''` versus `_match_text(dict oracle) → 'publish'`. The candidate's unit tests use the dict oracle (`live_reference.py:154`), so the suite cannot see it.
5. **F10 — the comma-item rule false-DENYs ordinary bodies: `no deploy, publish the changelog` is live ALLOW and candidate DENY.** `jev_gate_sha5790_relax.py:274-287` (`_comma_item_hit`) and `jev_gate_sha5790_relax.py:304-306` (`forced` hit returned before any suppression). Measured live `ALLOW` (`['quick']`) versus candidate `DENY` (`['human_only']`) on 6 focus-keyword-bearing bodies.
6. **F11 — the public fork publishes 4 internal card bodies; no credential found; absolute paths are in the markdown docs, not in `issue_texts.json`.** `host-patches/sha5790-jev-gate-human-keyword/issue_texts.json` (4 top-level entries, 4 body fields), `host-patches/sha5790-jev-gate-human-keyword/AR_RESPONSE.md:162-189` (absolute host paths, 12 occurrences) and `host-patches/sha5790-jev-gate-human-keyword/REPORT.md` (12 occurrences). Credential-shaped hits across all PR files: **0**.
7. **F12 — AR_RESPONSE §6 mislabels the live-file claim as a false positive: the live gate file is present on this host with the pinned sha256 and 253 lines.** `host-patches/sha5790-jev-gate-human-keyword/AR_RESPONSE.md:162-189` (the "the file is not present" conclusion), contradicted by the live file at the host-local path with sha256 `e5eb32c2bc6c28e58480ae24f8984c7d172c21f2474d3228aaa4d52d4a503c8d` and the local `python` listener on 127.0.0.1:8755 (launchd `io.herdr.jev-gate`). The same wrong-host assumption is stated at `host-patches/sha5790-jev-gate-human-keyword/live_reference.py:8-13`.

**F7 and F8-as-written are not in this list.** F7 is FALSE_POSITIVE (the candidate DENYs; `jev_gate_sha5790_relax.py:187-189` requires every chain part to be Title-Case, so `publish/Deploy` is never treated as a CI name and the adverb list never decides the row). F8-as-written is FALSE_POSITIVE (the candidate DENYs), because the relaxation never fires against the real string-returning oracle — finding 4 above records the defect that F8 actually detected but misattributed.

---

**VERIFY: CONFIRMED 4**
