# SHA-5777 host half: the default board is an ALLOWLISTED gate board

This directory carries the **host-local half** of the SHA-5777 fix so that this pull request is
a self-contained, gradable unit — the same shape `host-patches/sha5749-review-independence/`
uses, because `review_independence.py` is a host file that no package imports (the dispatcher
loads it by path: `RI_GATE_PATH`, else `~/.hermes/scripts/review_independence.py`).

`review_independence.py` here is the SHA-5749 r7 gate **plus** this card's change. The three
family modules (`family_guard.py`, `fleet_family.py`, `remote_build_ledger.py`) are byte-identical
to the r7 set and are included for the same reason: the gate resolves engine families through
them, so a standalone copy must carry them.

## The defect

`--merge-check` answered **rc 15** for every card on the default board:

```
$ python3 review_independence.py --merge-check t_0fd4ed7f
REFUSED: cannot load card t_0fd4ed7f: not on an allowlisted board (non-allowlisted board hermes)
rc=15
```

Measured on scooby 2026-12-02, twice in one hour (`t_9f97aa4c`, `t_ef2244d1`), and reproduced on
pi 2026-12-04 against this host's root db (`t_0fd4ed7f`). The refusal is about **where the card
lives**, not about the review: on the default board merge authorisation could never be issued,
so the guard looked like it ran and looked like it decided.

Cause: `GATE_BOARD_ALLOWLIST` named only board **directories**
(`~/.hermes/kanban/boards/<slug>/kanban.db`), but the default board is the **home-root db**
`~/.hermes/kanban.db`. Hermes splits those two layouts itself:

```
hermes_cli/kanban_db_workspace.py:121
    default board at ``<home>/kanban.db`` and named boards at
    ``<home>/kanban/boards/<slug>/kanban.db``.
```

So the root db was never read by the gate, `load_card()` returned `None` for every card that
lives there, and the refusal fell through to the "not on an allowlisted board" branch.

## The change (two edits, one helper)

| # | where | change |
|---|---|---|
| 1 | `GATE_BOARD_ALLOWLIST` | add the default board as a **code constant** entry: `("default", ~/.hermes/kanban.db)`. Nothing about how the constant is built changes; it is still a literal tuple, still reachable only by a code change plus a reseal. |
| 2 | the `card is None` branch of `_merge_check()` | return `EXIT_CANNOT_LOAD, not_on_allowlisted_board(card_id)` instead of a parenthetical list of every slug on disk. |
| 3 | new `not_on_allowlisted_board()` / `card_board_on_disk()` / `gate_board_slugs()` | the rc-15 sentence names the board the card actually lives on and the remedy that opens it. `card_board_on_disk()` is a **read-only, report-only** probe that runs only after the gate has already decided to refuse. |

The refusal now reads (one sentence a human can act on):

```
REFUSED: card t_root is not on an allowlisted gate board -- it lives on board 'growth'
(/…/.hermes/kanban/boards/growth/kanban.db); re-home the AR card onto the allowlisted board
'default', or add its board to GATE_BOARD_ALLOWLIST in review_independence.py (a code change
plus a reseal, which is an operator action).
```

A card that resolves nowhere keeps a distinct sentence (`… it resolves on no live local board db,
so nothing names it; …`) and is still refused rc 15.

## Which remedy, and why this one

The card allowed two: make the root db a board (a missing allowlist entry), or perform the
intended **re-homing** of AR cards onto an allowlisted board (a missing step). This picks the
first because it is the smaller change and because the second is not a defect in the gate — it is
a dispatch-time step, and no code in this file can re-home a card that already exists.

Evidence for "the root db is the default board", not an invented convention: the Hermes source
line quoted above, plus `board_label()` in the gate itself, which already labels that exact path
`root`. The refusal sentence prints it as `default`, because that is the name a human sees on the
board.

## F8 is unchanged

* `load_card()` is **not** widened. Inside the gate, `board_dbs()` still returns
  `GATE_BOARD_ALLOWLIST` entries only; a scratch db, an env var (`RI_BOARD_DBS`,
  `HERMES_KANBAN_DB`) and a glob all still fail to add a board.
* `card_board_on_disk()` never feeds a decision: it is called from the refusal branch only, opens
  every db `mode=ro`, and returns a label for the message.
* A card that resolves nowhere is still `rc 15` (`test_unresolvable_card_is_still_refused`).
* Adding a board is still a code change plus a reseal. The new entry is a literal in the same
  tuple; there is no file, glob or environment route to it.

## Tests

`host-tests/test_sha5777_default_board_gate.py` is hermetic: it builds its own `HOME` (default
board, an allowlisted named board, a NON-allowlisted named board, a scratch db outside the scan
root) and imports the **real** gate there, so `GATE_BOARD_ALLOWLIST` is not monkeypatched — the
real constant is what the assertions see.

```
$ python3 -m unittest test_sha5777_default_board_gate -v      # GREEN, this copy
Ran 7 tests … OK

$ RI_MODULE_PATH=<pre-fix r7 gate> python3 -m unittest test_sha5777_default_board_gate -v
FAILED (failures=6, errors=1)
  test_default_board_card_reaches_a_decision:
    AssertionError: 15 != 0 : REFUSED: cannot load card t_root: not on an allowlisted board
```

The red receipt that matters is the first one: on the pre-fix gate the default-board card is
refused `15` before a verdict is ever computed.

Regression on the SHA-5749 contract (the builder-provenance suite that owns this file):

```
$ RI_MODULE_PATH=<this copy> RI_PLUGIN_PATH=<r7 plugin> python3 -m unittest \
    test_sha5749_review_independence test_sha5749_r6_shared_refusal
Ran 22 tests … OK
```

## Install (host, not this repo)

The host copy is `~/.hermes/scripts/review_independence.py` (or `RI_GATE_PATH`). No reapply entry
is shipped here: this hand cannot see the operator's `series.json` / `held/` set, and inventing a
series row for a host it cannot read would be a guess. The operator installs by replacing the host
file and re-running the seal with the **backup plus sha read-back** the sealed-script flow
requires; `HASHES.txt` / `SIZES.txt` pin the bytes so the read-back is checkable.

## Forward-port note

The card cites `review_independence.py:1002` (F8 comment) and `:1109` (the re-home comment). In
this r7 copy those comments sit at `:1404` and `:1511`, so the card was filed against an older
revision — the line numbers moved, the defect did not: r7 still refused rc 15 for a root-db card
(reproduced on pi 2026-12-04). This patch is against r7, the newest revision of the gate reachable
from this hand.
