# SHA-5794 AR-VERIFY of SHA-5777 / hermes-agent #9

Head verified: `bf8851df652c5319f8fef4631a8e56a590d2df76` (draft PR #9).
Verifier: grok on scooby. Reviewer: MiniMax-M3, comment on SHA-5777 at 2026-12-04T15:47Z.
This file is the verify record. It does not change the port and it does not contain the sealed gate.

Verdict: VERIFY: CONFIRMED 6

## r9 deciding question

Command (copy only, never the live sealed path):

```
python3 forward_port_sha5777.py --file <copy of sealed sha256 d953f70a9cdeebce19b96f63727cbc17a659c18222e2364b3036dbd5f4474d3d> --check --diff
```

Result: RC 5. Stdout 0 bytes, 0 hunks. Stderr:

```
REFUSED (<copy>): post-condition: the rc-15 rewrite removed local assignment(s) the enclosing function still reads: names
  nothing was written.
```

`--apply --diff` against a second copy of the same sha: RC 5, that copy unchanged.
Live sealed sha before and after both runs: `d953f70a9cdeebce19b96f63727cbc17a659c18222e2364b3036dbd5f4474d3d`.

Outcome: refuse, not apply, not mis-patch. No port-produced patched copy exists, so `host-tests/test_sha5777_default_board_gate.py` was not driven under `RI_MODULE_PATH`.

In-memory transform of the same copy (discarded, not written) rewired `card_id`, deleted `names`, kept `tail = f"...{', '.join(names)}..."`, and replaced the r9 F8 wording with the r8 block (`The decision `--merge-check` makes` present; r9 `therefore opens ONLY` absent). `verify()` then refused that candidate. That is why the file on disk is untouched.

## Findings

F1 CONFIRMED. Own fixture renamed `def _load_card_in` to `_load_card_in_moved` and left the old name only in a comment. `forward_port_sha5777.py --file <f1-copy> --apply --allow-sha 783e2144b262a298...` → RC 0, `ok: sealed gate forward-ported in place`. Driving `merge_check('t_x')` on that patched copy under a private HOME → `rc= 19` / `msg= lookup failed (fail closed)`. The real r9 helpers are real definitions with the pair contract, so this r9 file is not an F1 victim; the guard hole is real.

F2 CONFIRMED. Own fixture interpolates `late_id`, assigned only after the rc-15 return. `--apply --allow-sha 739c05d391a6ff89...` → RC 0, `rc-15 call site: rewired (late_id)`, written file contains `not_on_allowlisted_board(late_id)`. `merge_check('t_x')` → `rc= 19` / `msg= lookup failed (fail closed)`.

F3 CONFIRMED. Own fixture added `R9_EXTRA_SENTENCE must survive a byte-preserving edit.` to the F8 comment run. `--apply --allow-sha 6eb0bd54b9aa83a9...` → RC 0, `F8 trust-anchor sentence: corrected`. Extra sentence absent. r8 sentence `The decision `--merge-check` makes` present.

F4 CONFIRMED. Own fixture reworded the claim to `a card that resolves on no other board is ever read`. `--apply --allow-sha 2fd6cc1f99fbf25b...` → RC 0, `F8 trust-anchor sentence: no F8 'never read' claim present, nothing to correct`. Reworded sentence still in the written file. Exact phrase `anywhere else is never read` absent.

F5 CONFIRMED. `forward_port_sha5777.py:70` and `host-tests/test_sha5777_default_board_gate.py:5` both cite `kanban_db_workspace.py:121`. `git show origin/main:hermes_cli/kanban_db_workspace.py` and `git show pr-9:...` both print line 121 blank and `default board at <home>/kanban.db` at line 128.

F6 CONFIRMED. PR #9 body still says no check run was reported (`gh pr checks 9` → "no checks reported" on `shag/sha-5777-review_independence-merge-check-returns-rc-15`). Live `gh pr checks 9` reports Socket Security Pull Request Alerts pass, Detect affected areas pending, Resolve release phase and affected areas pending, Socket Security Project Report pass. `gh` exit 8 because checks are pending, not because none were reported.
