"""SHA-5761: ``is_reviewer_run`` decides from ONE machine-written claim-time field.

RED witness -> GREEN, in this repository, on a real board:

* ``_retired_is_reviewer_run`` is the pre-fix heuristic verbatim -- the card's current
  status, then "newer than the newest ``review_requested``". On the card sequence measured
  in production (``t_5b6fe308``) it calls the BUILDER's rework run a reviewer run. That
  is the defect, reproduced.
* ``kanban_run_role.is_reviewer_run`` reads ``task_runs.run_role`` and nothing else, and
  answers False for the same run: the rework was CLAIMED out of ``ready``.

The remaining tests pin the direction of every other answer (fail closed): a role-less
row, an unknown role, an unreadable board and an unmatched session are NOT reviewers;
only a claim out of the review column is.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from hermes_cli import kanban_db as kb
from hermes_cli import kanban_db_connect as kbc
from hermes_cli import kanban_run_role as kbr


@pytest.fixture
def board(tmp_path, monkeypatch):
    """Isolated HERMES_HOME with an empty kanban DB; yields ``(conn, db_path)``."""
    home = tmp_path / ".hermes"
    home.mkdir()
    monkeypatch.setenv("HERMES_HOME", str(home))
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    kb.init_db()
    conn = kbc.connect()
    db_path = Path(conn.execute("PRAGMA database_list").fetchone()["file"])
    try:
        yield conn, db_path
    finally:
        conn.close()


def _current_run(conn: sqlite3.Connection, task_id: str) -> int:
    row = conn.execute("SELECT current_run_id FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return int(row["current_run_id"])


def _retired_is_reviewer_run(conn: sqlite3.Connection, task_id: str, run_id: int) -> bool:
    """The pre-SHA-5761 heuristic, verbatim (``review_independence.is_reviewer_run``).

    Kept here only as the RED witness: it is what the gate used to answer, and it is
    wrong for the builder's own rework run.
    """
    task = conn.execute("SELECT status FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if task is not None and task["status"] == "review":
        return True
    handoffs = conn.execute(
        "SELECT kind, run_id FROM task_events WHERE task_id = ? "
        "AND kind IN ('review_requested', 'changes_requested') ORDER BY id DESC",
        (task_id,),
    ).fetchall()
    if not handoffs:
        return False
    latest = handoffs[0]
    if latest["kind"] != "review_requested":
        return False
    return run_id > (latest["run_id"] or 0)


def _time_out_run(conn: sqlite3.Connection, task_id: str) -> None:
    """End the current run the way the measured card did: the review run timed out.

    t_5b6fe308's review runs ended ``timed_out`` / reclaimed, which leaves the card in
    ``review`` with no claim lock -- the state the dispatcher reopens from.
    """
    now = int(time.time())
    conn.execute(
        "UPDATE task_runs SET status = 'timed_out', outcome = 'timed_out', ended_at = ? "
        "WHERE task_id = ? AND ended_at IS NULL",
        (now, task_id),
    )
    conn.execute(
        "UPDATE tasks SET status = 'review', current_run_id = NULL, "
        "claim_lock = NULL, claim_expires = NULL WHERE id = ?", (task_id,)
    )
    conn.commit()


def _t_5b6fe308_sequence(conn: sqlite3.Connection, task_id: str) -> dict[str, int]:
    """The measured card order: build, review, review reopened, build again.

    Matches t_5b6fe308 (runs 104 / 109 / --- review_reopened --- / 118): the newest
    hand-off stays ``review_requested`` at run 104, so "newer than the hand-off" is the
    signal that misfired.
    """
    assert kb.claim_task(conn, task_id) is not None
    builder_run = _current_run(conn, task_id)
    assert kb.request_review(conn, task_id, summary="done, please review", force=True)
    assert kb.claim_review_task(conn, task_id) is not None
    reviewer_run = _current_run(conn, task_id)
    _time_out_run(conn, task_id)
    assert kb.reopen_review_task(conn, task_id)
    assert kb.claim_task(conn, task_id) is not None
    rework_run = _current_run(conn, task_id)
    return {"builder": builder_run, "reviewer": reviewer_run, "rework": rework_run}


def test_retired_heuristic_called_the_builders_rework_run_a_reviewer(board):
    """RED: the old answer is True for a run that was claimed out of ``ready``.

    GREEN: the recorded role says builder, so the fix answers False for the same run --
    and the reviewer run either side of it is still True.
    """
    conn, db = board
    tid = kb.create_task(conn, title="[FIX] builder rework must not review itself", assignee="cc")
    runs = _t_5b6fe308_sequence(conn, tid)

    # The exact trigger the production card hit: the rework is newer than the hand-off.
    latest_handoff = conn.execute(
        "SELECT run_id FROM task_events WHERE task_id = ? AND kind = 'review_requested' "
        "ORDER BY id DESC LIMIT 1",
        (tid,),
    ).fetchone()["run_id"]
    assert runs["rework"] > latest_handoff

    assert _retired_is_reviewer_run(conn, tid, runs["rework"]) is True          # the defect
    assert kbr.is_reviewer_run(db, tid, run_id=runs["rework"]) is False         # the fix
    assert kbr.is_reviewer_run(db, tid, run_id=runs["reviewer"]) is True
    assert kbr.is_reviewer_run(db, tid, run_id=runs["builder"]) is False


def test_a_card_sitting_in_review_does_not_make_its_builder_a_reviewer(board):
    """The old short-circuit: ``card.status == 'review'`` was True for every run of the
    card. The field is per RUN, so the builder's run stays False while the card waits."""
    conn, db = board
    tid = kb.create_task(conn, title="awaiting review", assignee="cc")
    assert kb.claim_task(conn, tid) is not None
    builder_run = _current_run(conn, tid)
    assert kb.request_review(conn, tid, summary="ready for review", force=True)
    assert conn.execute("SELECT status FROM tasks WHERE id = ?", (tid,)).fetchone()["status"] == "review"

    assert _retired_is_reviewer_run(conn, tid, builder_run) is True
    assert kbr.is_reviewer_run(db, tid, run_id=builder_run) is False


def test_only_a_review_lane_claim_records_reviewer(board):
    conn, _db = board
    tid = kb.create_task(conn, title="lane roles", assignee="cc")
    runs = _t_5b6fe308_sequence(conn, tid)
    roles = kbr.roles_by_run(_db, tid)
    assert roles == {
        runs["builder"]: "builder",
        runs["reviewer"]: "reviewer",
        runs["rework"]: "builder",
    }


def test_a_run_with_no_recorded_role_is_not_a_reviewer(board):
    """Fail closed: legacy row, synthetic run, or a board that predates the column."""
    conn, db = board
    tid = kb.create_task(conn, title="legacy card", assignee="cc")
    now = int(time.time())
    conn.execute(
        "INSERT INTO task_runs (task_id, profile, status, started_at, ended_at, outcome) "
        "VALUES (?, 'cc', 'done', ?, ?, 'completed')",
        (tid, now, now),
    )
    conn.commit()
    legacy_run = conn.execute(
        "SELECT id FROM task_runs WHERE task_id = ? ORDER BY id DESC LIMIT 1", (tid,)
    ).fetchone()["id"]

    assert kbr.run_role(db, legacy_run) == ""
    assert kbr.is_reviewer_run(db, tid, run_id=legacy_run) is False
    assert kbr.is_reviewer_run(db, tid, run_id=legacy_run, session_id="whoever") is False


def test_unrecognised_role_values_are_not_facts(board):
    conn, db = board
    tid = kb.create_task(conn, title="junk roles", assignee="cc")
    assert kb.claim_task(conn, tid) is not None
    run = _current_run(conn, tid)
    for junk in ("", "  ", "true", "yes", "1", "approved", "Builder!", None):
        conn.execute("UPDATE task_runs SET run_role = ? WHERE id = ?", (junk, run))
        conn.commit()
        assert kbr.normalise_run_role(junk) == ""
        assert kbr.run_role(db, run) == ""
        assert kbr.is_reviewer_run(db, tid, run_id=run) is False
    # A writer that uppercases the same role still means the same role.
    conn.execute("UPDATE task_runs SET run_role = ' REVIEWER ' WHERE id = ?", (run,))
    conn.commit()
    assert kbr.run_role(db, run) == "reviewer"


def test_session_resolution_reads_machine_written_traces_only(board):
    conn, db = board
    tid = kb.create_task(conn, title="session resolution", assignee="rcx")
    runs = _t_5b6fe308_sequence(conn, tid)
    conn.execute(
        "UPDATE task_runs SET metadata = ? WHERE id = ?",
        (json.dumps({"worker_session_id": "sess-reviewer"}), runs["reviewer"]),
    )
    conn.execute(
        "UPDATE task_runs SET metadata = ? WHERE id = ?",
        (json.dumps({"worker_session_id": "sess-builder"}), runs["rework"]),
    )
    conn.commit()

    assert kbr.run_id_for_session(db, tid, "sess-reviewer") == runs["reviewer"]
    assert kbr.is_reviewer_run(db, tid, "sess-reviewer") is True
    assert kbr.is_reviewer_run(db, tid, "sess-builder") is False
    assert kbr.run_id_for_session(db, tid, "sess-unknown") is None
    assert kbr.is_reviewer_run(db, tid, "sess-unknown") is False
    assert kbr.is_reviewer_run(db, tid, "") is False

    # An owner_admitted event is the second machine-written trace.
    conn.execute(
        "INSERT INTO task_events (task_id, kind, run_id, payload, created_at) "
        "VALUES (?, 'owner_admitted', ?, ?, ?)",
        (tid, runs["reviewer"], json.dumps({"session_id": "sess-admitted"}), int(time.time())),
    )
    conn.commit()
    assert kbr.run_id_for_session(db, tid, "sess-admitted") == runs["reviewer"]


def test_the_reader_never_creates_or_mutates_a_board(tmp_path):
    missing = tmp_path / "nope" / "kanban.db"
    assert kbr.is_reviewer_run(missing, "t_absent", "sess") is False
    assert kbr.run_role(missing, 1) == ""
    assert kbr.roles_by_run(missing, "t_absent") == {}
    assert not missing.exists()

    broken = tmp_path / "broken.db"
    broken.write_bytes(b"this is not a database")
    assert kbr.is_reviewer_run(broken, "t_broken", "sess") is False
    assert kbr.run_role(broken, 1) == ""
