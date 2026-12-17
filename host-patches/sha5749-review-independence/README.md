# SHA-5749 host half: the review-independence gate (reviewable copy)

This directory carries the **host-local half** of the SHA-5749 fix so that this pull request is
a self-contained, gradable unit. `hermes_cli/kanban_db_dispatch.py` is the repo-side half; it
calls three names that live in a host file:

| name | meaning |
|---|---|
| `review_claim_refusal(task_id, db, *, title, body, assignee, model, provider) -> str \| None` | claim-time admission decision. `None` = admit, a string = the refusal reason shown on the board event |
| `_REVIEWER_PROFILES` | the reviewer profile set (`redcell`, `adversary`, `reviewer`, `critic`, `verifier`, …) |
| `is_review_title(title)` | the gate's own "this title is a review" predicate |

Before this PR the only copy of those names was `~/.hermes/scripts/review_independence.py` on
one operator host, installed by a reapply entry, so a reviewer could not grade the contract the
dispatcher depends on (AR-VERIFY SHA-5762, finding F1). The files here are **byte-identical
copies** of what that reapply entry installs; `HASHES.txt` pins them
(`shasum -a 256 -c HASHES.txt`, byte sizes in `SIZES.txt`).

## Nothing here is imported by the package

`review_independence.py` is a host-local core file: it resolves engine families through three
host siblings (`family_guard.py`, `fleet_family.py`, `remote_build_ledger.py`, all included
here for the same reason). Moving it into `hermes_cli/` would fork the family map that the
verdict gate and `safe-merge.sh` also read, which is exactly what the code is written to avoid.
The dispatcher therefore loads it **by path**:

```
RI_GATE_PATH                     # explicit override (tests use this)
~/.hermes/scripts/review_independence.py   # the installed host gate
```

Absent gate file -> the dispatcher fails open, unchanged stock behaviour. Gate file present but
unimportable -> **review cards are refused, ordinary cards are not** (this PR's fix; see
`_GateImportFailure` in `hermes_cli/kanban_db_dispatch.py`).

## One review-card contract (why a broken gate still classifies correctly)

When the gate cannot be imported the dispatcher must still decide "is this a review?" the way
the gate would. That definition lives in `hermes_cli/kanban_review_contract.py`
(`REVIEWER_PROFILES`, `is_review_title`, `looks_like_review`) and the dispatcher's fallback is a
thin call into it. `tests/hermes_cli/test_sha5749_review_contract_parity.py` loads the gate that
ships here and fails if the two ever disagree, so the fallback cannot drift again (r7 carried a
4-of-8 profile copy and a `\breview\b` title regex: a broken gate then admitted review cards for
`verifier` / `meridian-warden` / `reverser` / `slophammer` and every `AR:` / `RE-AR` / `AR-MM`
title, while refusing ordinary cards whose titles merely said "review").

## Where the builder identity comes from

Admission and the verdict read **one** resolver, `authoritative_builder_families`:

1. **measured** lineage - the card's own authorized implementation runs, each `BUILDER-CARD:`
   target's measured runs, artifact-bound parents, the remote build ledger;
2. **declared** fallbacks, in order - a `BUILDER: <family>` **task comment** (durable,
   append-only, and ignored when the author is a reviewer profile or the card's own non-
   orchestrator assignee), then an authorized implementation run's `builder_family` metadata
   field, then a `BUILDER-CARD: <task-id>` body line;
3. body prose (`BUILDER: <family>` in `tasks.body`) is the **last** fallback only.

That is what fixes the dead end: a worker can always post a comment, and the producer of the
artifact can always write its own run metadata, while `tasks.body` is immutable to both.

## Install path (host, not this repo)

```
~/.hermes/local-patches/hermes-agent/reapply/sha5749-dispatch-review-admission/
```

registered as series row 13 (`series.json`), replayed by `replay-local-patches.sh` (`REPLAY=1`)
and `reapply-after-update.sh`. The entry is **HELD** under `held/` until an independent AR
APPROVE, because the replay scripts ignore the entry's `STATUS`. `reapply/` in this directory
holds the exact entry patch and its `META` for grading.

## Tests

* `tests/hermes_cli/test_sha5749_review_gate_admission.py`,
  `tests/hermes_cli/test_sha5749_gate_import_failure.py` and
  `tests/hermes_cli/test_sha5749_review_contract_parity.py` in the repo are hermetic: temp board,
  temp gate state dir, this directory's gate loaded through `RI_GATE_PATH`. They are the
  red-first fixtures for the two measured symptoms, the fail-closed import fix, the
  contract/parity lock and the operator-visible refusal.
* `host-tests/` holds the full host suites that were run on the builder host (r8). They expect
  host paths (`~/.hermes/hermes-agent`) and the `KANBAN_DISPATCH_PATH` / `RI_GATE_PATH` /
  `RI_MODULE_PATH` / `RI_PLUGIN_PATH` environment variables; see `host-tests/` usage headers.
  Their receipts are in the SHA-5749 patch package (`~/.hermes/patches/2026*-sha5749-*`).
