"""A run's role is a CLAIM-TIME machine fact -- never inferred from card state.

WHY THIS MODULE EXISTS
----------------------
Review independence asks one question: *is the session filing this verdict the run the
review lane claimed, or the builder coming back for another pass?* Answering it from
ambient card state is what made the question lie:

* ``card.status == "review"`` is true of EVERY run of a card sitting in review, so the
  builder's own rework run inherited it;
* "this run id is newer than the newest ``review_requested``" is true of any run claimed
  after a hand-off, however it was claimed.

Measured on kanban card ``t_5b6fe308``: the builder handed off at run 104
(``review_requested``), runs 109/112 reviewed it, ``changes_requested`` reopened it, and
the builder's OWN rework run 118 -- claimed out of ``ready`` -- read ``118 > 104`` and was
classified as a reviewer run. The builder could therefore satisfy the review gate on its
own card.

The fix is not a better heuristic, it is a fact written where no worker can reach it:
``hermes_cli.kanban_db._claim_and_open_run`` stamps ``task_runs.run_role``
(``reviewer`` only for a claim whose CAS source status is the review column, ``builder``
for every other lane) inside the transaction that CASes the card into ``running``. The
kanban tool surface exposes tasks, comments and events -- never ``task_runs`` -- so a run
cannot write its own role.

THE RULE THIS MODULE ENFORCES
-----------------------------
Decide from ``task_runs.run_role`` and nothing else. ``reviewer`` -> True. ``builder`` ->
False. **No role at all -> False** (fail closed): a legacy row, a synthetic completion, a
board that predates the column, an unreadable database. An unproven reviewer must never be
able to file a verdict, and a builder's run must never count as one.

The reader never writes: a path is opened read-only, and an already-open connection is
only ``SELECT``-ed.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Iterable, Optional

RUN_ROLE_BUILDER = "builder"
RUN_ROLE_REVIEWER = "reviewer"
RUN_ROLES = (RUN_ROLE_BUILDER, RUN_ROLE_REVIEWER)


def normalise_run_role(value: Any) -> str:
    """``"builder"`` / ``"reviewer"`` for a recognised role, ``""`` for anything else.

    Anything outside the two roles -- ``NULL``, ``""``, a typo, a value a future writer
    invents -- is *no machine fact*, never a guess and never a family.
    """
    if value is None:
        return ""
    role = str(value).strip().lower()
    return role if role in RUN_ROLES else ""


def _as_connection(db: Any) -> tuple[Optional[sqlite3.Connection], bool]:
    """``(connection, owned)`` for a path or an existing connection.

    ``owned`` is True when this call opened it and must close it. A path is opened
    read-only so a reader can never mutate a board (or create an empty one); a missing or
    unreadable file raises ``sqlite3.Error`` that the callers below turn into "no fact".
    """
    if isinstance(db, sqlite3.Connection):
        return db, False
    path = Path(str(db)).expanduser()
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    con.row_factory = sqlite3.Row
    return con, True


def _close(con: Optional[sqlite3.Connection], owned: bool) -> None:
    if owned and con is not None:
        try:
            con.close()
        except sqlite3.Error:
            pass


def run_role(db: Any, run_id: Optional[int]) -> str:
    """Role recorded on the run row at CLAIM time: ``builder``, ``reviewer`` or ``""``.

    ``""`` means "no machine fact" and every caller must treat it as NOT a reviewer.
    """
    if run_id is None:
        return ""
    try:
        rid = int(run_id)
    except (TypeError, ValueError):
        return ""
    try:
        con, owned = _as_connection(db)
    except sqlite3.Error:
        return ""
    try:
        row = con.execute("SELECT run_role FROM task_runs WHERE id = ?", (rid,)).fetchone()
    except sqlite3.Error:
        return ""
    finally:
        _close(con, owned)
    if row is None:
        return ""
    return normalise_run_role(row["run_role"])


def _payload(raw: Any) -> dict:
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def run_id_for_session(db: Any, task_id: str, session_id: str) -> Optional[int]:
    """Run id this session owns on ``task_id``, or None.

    Two machine-written traces, both written for the run that actually executed: the
    run's ``metadata.worker_session_id`` / ``metadata.session_id``, and an
    ``owner_admitted`` event carrying ``session_id``. No match -> None (no fact).
    """
    if not task_id or not session_id:
        return None
    try:
        con, owned = _as_connection(db)
    except sqlite3.Error:
        return None
    try:
        rows = con.execute(
            "SELECT id, metadata FROM task_runs WHERE task_id = ? ORDER BY id DESC",
            (str(task_id),),
        ).fetchall()
        for row in rows:
            meta = _payload(row["metadata"])
            if session_id in {meta.get("worker_session_id"), meta.get("session_id")}:
                return int(row["id"])
        events = con.execute(
            "SELECT run_id, payload FROM task_events "
            "WHERE task_id = ? AND kind = 'owner_admitted' AND run_id IS NOT NULL "
            "ORDER BY id DESC",
            (str(task_id),),
        ).fetchall()
        for event in events:
            if str(_payload(event["payload"]).get("session_id") or "").strip() == session_id:
                return int(event["run_id"])
    except sqlite3.Error:
        return None
    finally:
        _close(con, owned)
    return None


def is_reviewer_run(
    db: Any, task_id: str, session_id: str = "", *, run_id: Optional[int] = None
) -> bool:
    """True only when THIS run was CLAIMED as a review run.

    ``run_id`` wins when the caller knows it (a worker's own ``HERMES_KANBAN_RUN_ID``);
    otherwise the run is resolved from ``session_id``. Either way the answer comes from
    the recorded role alone, and a run with no recorded role is NOT a reviewer.

    Read-only. Never raises: an unreadable board, an unknown run, an unmatched session and
    a role-less row all answer False -- the fail-closed direction.
    """
    try:
        rid = run_id if run_id is not None else run_id_for_session(db, task_id, session_id)
        if rid is None:
            return False
        return run_role(db, rid) == RUN_ROLE_REVIEWER
    except Exception:  # a broken board must never license a verdict
        return False


def roles_by_run(db: Any, task_id: str) -> dict[int, str]:
    """``{run_id: role}`` for a card (``""`` where no role was recorded). Diagnostics."""
    out: dict[int, str] = {}
    if not task_id:
        return out
    try:
        con, owned = _as_connection(db)
    except sqlite3.Error:
        return out
    try:
        for row in con.execute(
            "SELECT id, run_role FROM task_runs WHERE task_id = ? ORDER BY id", (str(task_id),)
        ).fetchall():
            out[int(row["id"])] = normalise_run_role(row["run_role"])
    except sqlite3.Error:
        return out
    finally:
        _close(con, owned)
    return out


def roles_of(runs: Iterable[Any]) -> list[str]:
    """Roles of an iterable of run rows/dicts, normalised (``""`` when unrecorded)."""
    out: list[str] = []
    for run in runs:
        try:
            value = run["run_role"]
        except (KeyError, IndexError, TypeError):
            value = None
        out.append(normalise_run_role(value))
    return out
