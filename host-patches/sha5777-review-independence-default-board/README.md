# SHA-5777 host half: the default board is an ALLOWLISTED gate board

This directory carries the **host-local half** of SHA-5777. `review_independence.py` is a host
file that no package imports (the dispatcher loads it by path: `RI_GATE_PATH`, else
`~/.hermes/scripts/review_independence.py`), so the change has to travel as a host artifact.

**This PR installs a forward port, not a replacement file.** The head before last
(`a7650d34f40`) shipped a full 205 KB copy of the gate and told the operator to overwrite the
sealed file with it. That copy was a different program: it lacked `builder_token_unparsed`,
`is_standalone_review_card` and `_merge_check_core`, and its `_merge_check()` went from the fence
check straight to `contradiction_fault` — installing it would have deleted the sealed merge-path
stops (the rc-20 unparseable-builder-token guard and the Dec 4 standalone-review-card stop).
`forward_port_sha5777.py` edits the sealed file **in place**, proves every function and method
the input defined still exists afterwards (AST census, not a line grep), proves every helper it
inserts is really *defined* by the target (AST definition plus a call-compatible signature, not
a name in a comment), and writes a sha-read-back backup first.

## The defect

`--merge-check` answered **rc 15** for every card on the default board:

```
REFUSED: cannot load card t_9f97aa4c: not on an allowlisted board (… axi-rollout, default, growth, n8n, peptides …)
rc=15
```

Measured on scooby 2026-12-02, twice in one hour (`t_9f97aa4c`, `t_ef2244d1`). The refusal is
about **where the card lives**, not about the review: on the default board merge authorisation
could never be issued, so the guard looked like it ran and looked like it decided.

Cause: `GATE_BOARD_ALLOWLIST` (a code constant by design — the F8 trust anchor) named only board
**directories** (`~/.hermes/kanban/boards/<slug>/kanban.db`), but the default board is the
**home-root db** `~/.hermes/kanban.db`. Hermes splits those two layouts itself:

```
hermes_cli/kanban_db_workspace.py:128
    default board at ``<home>/kanban.db`` and named boards at
    ``<home>/kanban/boards/<slug>/kanban.db``.
```

So the root db was never read by the gate, `load_card()` returned `None` for every card that
lives there, and the refusal fell through to "not on an allowlisted board".

## Which remedy, and why this one

The card allowed two: make the root db a board (a missing allowlist entry), or perform the
intended **re-homing** of AR cards onto an allowlisted board (a missing step). This picks the
first: it is the smaller change, it needs no dispatch-time actor, and the re-homing step cannot
help a card that already exists and is being merged. The sealed comment itself says the root db is
not a board directory — that is why the entry was missing, not evidence that root must stay out.

The allowlist entry's slug is **`root`**, not `default`. The root db IS the default board, and
two different dbs may legitimately be called `default` (a board *directory* named `default` is
legal: `hermes_cli/kanban_db.py:330`). The gate's own `board_label()` already labels that path
`root` — the provenance label a verdict records — so the allowlist uses the same name, the
locator reuses `builder_lookup_dbs()`/`board_label()` instead of writing a second one, and the
refusal can never tell the operator to re-home a card onto the board it is already on.

## What the port changes (five anchored edits)

| # | where | change |
|---|---|---|
| 1 | `GATE_BOARD_ALLOWLIST` | insert `("root", str(Path.home() / ".hermes" / "kanban.db"))` as the first entry. Still a literal tuple; still reachable only by a code change plus a reseal. |
| 2 | before `def board_dbs()` | add report-only `gate_board_slugs()`, `card_board_on_disk()`, `not_on_allowlisted_board()` (plus `_allowlisted_board_phrase()`), and the provenance marker that records the sha this port was applied to. |
| 3 | the `card is None` rc-15 return | return `EXIT_CANNOT_LOAD, not_on_allowlisted_board(<in-scope id>)`. The identifier is **resolved from the source** (the name the message interpolates that is bound *above that return* — position-aware, so a name assigned only after the return does not count), never hardcoded; the parenthetical slug list and its `names`/`tail` locals are removed **only when nothing else in that function reads them**, transitively (a kept `tail` line keeps the `names` it reads). |
| 4 | the cross-board BUILDER-CARD comment | the sentence "a root-DB card can never receive a verdict … which is not a board directory at all" is rewritten to past tense + the new allowlist entry. |
| 5 | the F8 trust-anchor comment | **one clause only**: "`--merge-check` therefore opens ONLY the boards named here; a card that resolves anywhere else is never read." becomes "… opens ONLY the boards named here. No read outside this constant can produce a verdict." Every other line of that paragraph survives byte for byte; the port refuses (exit 4) if the claim is reworded rather than transplanting its own wording, and refuses if the clause wraps across lines. |

The refusal now reads (one sentence a human can act on):

```
REFUSED: card t_x is not on an allowlisted gate board -- it lives on board 'growth'
(/…/.hermes/kanban/boards/growth/kanban.db); re-home the AR card onto the allowlisted board
'root' (/…/.hermes/kanban.db), or add its board to GATE_BOARD_ALLOWLIST in
review_independence.py (a code change plus a reseal, which is an operator action).
```

A card that resolves nowhere keeps a distinct sentence (`… it resolves on no live local board db,
so nothing names it; …`) and is still refused rc 15.

## F8 is unchanged as a rule, corrected as a sentence

* `load_card()` is **not** widened. Inside the gate, `board_dbs()` still returns
  `GATE_BOARD_ALLOWLIST` entries only; a scratch db, an env var (`RI_BOARD_DBS`,
  `HERMES_KANBAN_DB`) and a glob all still fail to add a board.
* `card_board_on_disk()` never feeds a decision: it is called from the refusal branch only, opens
  every db `mode=ro`, and returns a label for the message.
* A card that resolves nowhere is still `rc 15` (`test_unresolvable_card_is_still_refused`).
* Adding a board is still a code change plus a reseal. The new entry is a literal in the same
  tuple; there is no file, glob or environment route to it.
* The old F8 sentence claimed no card outside the constant is ever read. That is no longer
  literally true (the locator reads one to name it), so that **clause** now reads "No read
  outside this constant can produce a verdict." and every other line of the paragraph is left
  exactly as the target had it. A claim the port does not recognise word for word — including a
  paraphrase like "… is ever read" — is a **refusal**, not "nothing to correct";
  `verify()` refuses to ship a patch that leaves a read promise in place.

## Install (operator host — NOT a file replacement)

Target: `~/.hermes/scripts/review_independence.py` (or `RI_GATE_PATH`), sealed revision
sha256 `d953f70a9cdeebce19b96f63727cbc17a659c18222e2364b3036dbd5f4474d3d`, 202799 bytes.

```
# 1. dry run: verifies the sha and every anchor, prints the diff, writes nothing
python3 forward_port_sha5777.py --check --diff

# 2. apply: backup + in-place edit + compile + sha read-back
python3 forward_port_sha5777.py --apply
```

The program refuses (exit 3) if the file is any other revision, refuses (exit 4) if an anchor does
not match exactly once, if a helper the patch calls is not really defined by the target (or is
defined with an incompatible signature), if the in-scope card id cannot be resolved at the
return, or if the F8 read promise is worded in a way the port does not recognise; refuses
(exit 6) if the file is still `uchg`; and refuses (exit 5) if the result would lose a function or
method, fail to compile, leave a false rule comment behind, route rc 15 through a name that is
not bound above the call, or delete a local the same function still reads. It writes
`review_independence.py.bak-sha5777-<UTC>`, reads the backup's sha back, then moves the patched
text into place and prints the new sha. Run the sanctioned sealed-script flow around it (clear
`uchg`, apply, reseal); this program never changes flags itself.

**"Already patched" cannot bless the wrong program.** The patch writes a provenance marker
naming the sha it was applied to, and a second run only reports "already patched" when that
recorded sha is one the invocation accepts. A file that carries the patch text with no marker is
refused (exit 3) — the rejected r1 replacement copy had exactly that shape. Even a forged marker
naming the sealed revision is refused (exit 5) unless the file still defines
`builder_token_unparsed`, `is_standalone_review_card` and `_merge_check_core`.

Post-install check against the installed file (this is the check the earlier packet could not
make — its tests never imported the sealed program):

```
RI_MODULE_PATH=~/.hermes/scripts/review_independence.py \
  python3 -m unittest test_sha5777_default_board_gate -v
```

That run drives the real installed gate through every DONE-MEANS case.

## Tests

`host-tests/test_sha5777_forward_port.py` (26 tests) pins the install contract: unaccepted sha is
refused with the file byte-identical; apply backs up, patches and reads back; apply is idempotent
**when the recorded sha is accepted**; a re-run without it is refused; `--check` writes nothing; a
missing anchor and an ambiguous anchor are refusals; a `uchg` target is refused; sealed-only
functions survive the port; **patch text without the provenance marker is refused**; **a forged
sealed marker cannot bless a file without the sealed stops**; **the rc-15 identifier is resolved
from the enclosing signature** (a `task_ref` variant is patched and then executes to rc 15, not
NameError rc 19); **an undeterminable scope is refused**; **a live `names` local is kept** (the
`finally` variant executes to rc 15); **a kept line keeps the locals it reads** (transitive);
**the F8 sentence is corrected**, and **the port refuses when it has moved** — plus, from the
SHA-5794 rework round:

* **a helper that exists only as a comment is refused** (rc 4) — the target's `_load_card_in`
  renamed, its old name surviving in a comment, as the verifier's own fixture had it;
* **a helper with an incompatible signature is refused** (rc 4, keyword-only params);
* **a ported file that lost a helper is not reported "already patched"** (rc 5);
* **a name bound only AFTER the return is not in scope** (rc 4, `late_id`);
* **the F8 correction preserves the rest of the paragraph** (exactly one line differs; a
  target-only sentence survives);
* **a reworded F8 promise is refused** (rc 4, "… is ever read");
* **the `kanban_db_workspace.py:128` citation is checked against the repo file**.

`host-tests/test_sha5777_default_board_gate.py` (10 tests) is hermetic: it applies the shipped
port to `fixtures/gate_r8.py` under a private `HOME` (default board, allowlisted named board,
non-allowlisted named board, a board *directory* named `default`, scratch db outside the scan
root), imports the resulting gate, and asserts the real, un-monkeypatched constant. The pre-fix
class imports the same fixture **without** the port and asserts rc 15 — the receipt that the
change is what moves the decision.

```
$ python3 -m unittest test_sha5777_forward_port test_sha5777_default_board_gate -v
Ran 36 tests … OK
```

`fixtures/gate_r8.py` is a **test fixture only** — the SHA-5749 r8 gate (sha256
`c042dfaddab4387492985e5b0440fa22160c0d18e50552b3f3d81df52e5ecfdb`, 202062 bytes) from PR #6.
It is never installed. It is here because the sealed r9 file is not present on this hand's host
(`~/.hermes/scripts/review_independence.py` does not exist here) and no reachable repo carries it,
so the port's behaviour is demonstrated on the newest sealed-lineage revision this hand can read.
Applying the port to it yields sha256
`8df1b68dc9781f599da6d7d90a74abc83134c3c8f7a1bbdc2d572e8d73c1a6d5` (204945 bytes).

## Residuals this round does not close

* The sealed r9 file (sha `d953f70a…`, 202799 B) is still not readable from this hand, so every
  behavioural claim above is proven on the r8 sealed-lineage fixture. Findings about the target's
  own wording are therefore closed by **failing closed**: the port refuses (exit 4) rather than
  guessing when a helper it needs is not defined, when a card id is not bound above the return,
  or when the F8 promise is worded differently from the one it knows how to correct.
* The F8 correction is single-line by construction. If the sealed r9 paragraph wraps the claim
  across two comment lines, the port refuses and the operator edits that paragraph by hand
  (the message says so); it will not transplant its own wording to make progress.
* The `default`-directory behaviour is pinned by a synthetic board dir, not by the operator
  host's contents.

## Provenance

The card cites `review_independence.py:1002` (F8 comment) and `:1109` (the re-home comment); in
r7/r8 those comments sit at `:1404` and `:1511`. Line numbers moved, the defect did not.
