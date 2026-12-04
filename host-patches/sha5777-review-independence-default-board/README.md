# SHA-5777 host half: the default board is an ALLOWLISTED gate board

This directory carries the **host-local half** of SHA-5777. `review_independence.py` is a host
file that no package imports (the dispatcher loads it by path: `RI_GATE_PATH`, else
`~/.hermes/scripts/review_independence.py`), so the change has to travel as a host artifact.

**This PR installs a forward port, not a replacement file.** The earlier head
(`a7650d34f40`) shipped a full 205 KB copy of the gate and told the operator to overwrite the
sealed file with it. That copy was a different program: it lacked `builder_token_unparsed`,
`is_standalone_review_card` and `_merge_check_core`, and its `_merge_check()` went from the fence
check straight to `contradiction_fault` — installing it would have deleted the sealed merge-path
stops (the rc-20 unparseable-builder-token guard and the Dec 4 standalone-review-card stop).
The full copy is gone. `forward_port_sha5777.py` edits the sealed file **in place**, proves every
function the input defined still exists afterwards, and writes a sha-read-back backup first.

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
hermes_cli/kanban_db_workspace.py:121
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
`board_label()` in the gate already labels that exact path `root`; the refusal prints it as
`default`, the name a human sees on the board.

## What the port changes (four anchored edits)

| # | where | change |
|---|---|---|
| 1 | `GATE_BOARD_ALLOWLIST` | insert `("default", str(Path.home() / ".hermes" / "kanban.db"))` as the first entry. Still a literal tuple; still reachable only by a code change plus a reseal. |
| 2 | before `def board_dbs()` | add report-only `gate_board_slugs()`, `card_board_on_disk()`, `not_on_allowlisted_board()`. |
| 3 | the `card is None` rc-15 return in `_merge_check()` | return `EXIT_CANNOT_LOAD, not_on_allowlisted_board(card_id)`; the parenthetical slug list and its `names`/`tail` locals are removed. |
| 4 | the cross-board BUILDER-CARD comment | the sentence "a root-DB card can never receive a verdict … which is not a board directory at all" is now false; it is rewritten to say the default board is allowlisted (AR finding 2). |

The refusal now reads (one sentence a human can act on):

```
REFUSED: card t_root is not on an allowlisted gate board -- it lives on board 'growth'
(/…/.hermes/kanban/boards/growth/kanban.db); re-home the AR card onto the allowlisted board
'default', or add its board to GATE_BOARD_ALLOWLIST in review_independence.py (a code change
plus a reseal, which is an operator action).
```

A card that resolves nowhere keeps a distinct sentence (`… it resolves on no live local board db,
so nothing names it; …`) and is still refused rc 15.

## F8 is unchanged

* `load_card()` is **not** widened. Inside the gate, `board_dbs()` still returns
  `GATE_BOARD_ALLOWLIST` entries only; a scratch db, an env var (`RI_BOARD_DBS`,
  `HERMES_KANBAN_DB`) and a glob all still fail to add a board.
* `card_board_on_disk()` never feeds a decision: it is called from the refusal branch only, opens
  every db `mode=ro`, and returns a label for the message.
* A card that resolves nowhere is still `rc 15` (`test_unresolvable_card_is_still_refused`).
* Adding a board is still a code change plus a reseal. The new entry is a literal in the same
  tuple; there is no file, glob or environment route to it.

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
not match exactly once, refuses (exit 6) if the file is still `uchg`, and refuses (exit 5) if the
result would lose a top-level function, fail to compile, or not route rc 15 through the new
helper. It writes `review_independence.py.bak-sha5777-<UTC>`, reads the backup's sha back, then
moves the patched text into place and prints the new sha. Run the sanctioned sealed-script flow
around it (clear `uchg`, apply, reseal); this program never changes flags itself.

Post-install check against the installed file (this is the check the earlier packet could not
make — its tests never imported the sealed program):

```
RI_MODULE_PATH=~/.hermes/scripts/review_independence.py \
  python3 -m unittest test_sha5777_default_board_gate -v
```

That run drives the real installed gate through every DONE-MEANS case. The sealed-only functions
are guarded at install time by the port's post-condition (the set of top-level `def` names in the
input must be a subset of the output), and `--check` on the installed file reports "already
patched" only when all four edits are present.

## Tests

`host-tests/test_sha5777_forward_port.py` (8 tests) pins the install contract: unaccepted sha is
refused with the file byte-identical; apply backs up, patches and reads back; apply is idempotent;
`--check` writes nothing; a missing anchor and an ambiguous anchor are refusals; a `uchg` target is
refused; and **sealed-only functions survive the port** (stand-in `builder_token_unparsed` /
`is_standalone_review_card` / `_merge_check_core` are present after applying).

`host-tests/test_sha5777_default_board_gate.py` (9 tests) is hermetic: it applies the shipped port
to `fixtures/gate_r8.py` under a private `HOME` (default board, allowlisted named board,
non-allowlisted named board, scratch db outside the scan root), imports the resulting gate, and
asserts the real, un-monkeypatched constant. The pre-fix class imports the same fixture **without**
the port and asserts rc 15 — the receipt that the change is what moves the decision.

```
$ python3 -m unittest test_sha5777_forward_port test_sha5777_default_board_gate -v
Ran 17 tests … OK
```

`fixtures/gate_r8.py` is a **test fixture only** — the SHA-5749 r8 gate (sha256
`c042dfaddab4387492985e5b0440fa22160c0d18e50552b3f3d81df52e5ecfdb`, 202062 bytes) from PR #6.
It is never installed. It is here because the sealed r9 file is not present on this hand's host
(`~/.hermes/scripts/review_independence.py` does not exist here) and no reachable repo carries it,
so the port's behaviour is demonstrated on the newest sealed-lineage revision this hand can read.

## Provenance

The card cites `review_independence.py:1002` (F8 comment) and `:1109` (the re-home comment); in
r7/r8 those comments sit at `:1404` and `:1511`. Line numbers moved, the defect did not.
