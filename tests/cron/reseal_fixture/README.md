# Reseal fixture harness (#SHA-5770)

The fleet's sanctioned reseal path is `orchestrator-reseal.sh` on the orchestrator host, together
with `live-script-sha-guard.sh`, `drift-attribute.py` and `review-pin-guard.py`. None of those files
lives in this repository, so this directory ships a **fixture model** of the shape that the issue
measured on 2026-12-02, plus the harness that drives it through the real guard entry point.

What it models:

* a wrapper named `orchestrator-reseal.sh` whose every reference is `"${CHECKS}/guard_NN.sh"` — one
  per pinned guard in the fleet manifest (70 here, the count that exhausted the 64-read cap);
* the four-step hand-run the operator had to perform when the wrapper was refused: live sha,
  immutable flag, sealed copy, manifest row, ledger row;
* a drift baseline that the run advances.

What it is not: it is not the real seal implementation, and it makes no claim about that script's
internals. It is the re-runnable receipt for the *guard* behaviour — the guard must allow this
wrapper, must not spawn a backend read for it, and a lifecycle command in a *resolvable* referenced
step must still block.

## Run it

```bash
python3 -m pytest tests/cron/test_orchestrator_reseal_runs_unblocked.py -q
```

The test asserts, for every sealed file: `SEAL FACT 1..5` are printed by the wrapper's own output,
the live sha in the facts equals the bytes on disk, the sealed copy matches, the manifest and ledger
row counts advance, and the drift baseline moves off `<unsealed>` to the live sha.

A manual receipt (prints the guard verdict, the backend-read count, the five seal facts and the
drift advance):

```bash
python3 -m tests.cron.reseal_fixture.receipt
```

`immutable=` reports `unsupported` on hosts without `os.chflags` (non-darwin); the type is reported
honestly rather than faked.
