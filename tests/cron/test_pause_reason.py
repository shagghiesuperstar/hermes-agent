"""A cron pause always records WHY it happened, and that trail outlives the resume.

SHA-5686: a critical scheduler was paused with ``paused_reason=None`` and nothing
alarmed — 25 minutes of a fresh window were lost, with no audit trail and no pauser
to name. A reasonless pause is therefore itself a defect: it must be impossible to
create one, and the reason must survive the resume that clears it.
"""
from cron import jobs


def test_pause_without_reason_records_an_attributed_default(tmp_path):
    """No stated reason must still leave an attributable trail — never None."""
    with jobs.use_cron_store(tmp_path / "cron"):
        job = jobs.create_job(prompt="report", schedule="every 1h", deliver="local")
        paused = jobs.pause_job(job["id"])
        assert paused is not None
        assert paused["state"] == "paused"
        assert paused["enabled"] is False
        reason = paused.get("paused_reason")
        assert reason, "a pause with no stated reason must still record an attributed reason"
        assert "no reason stated" in reason
        assert "caller_pid=" in reason


def test_pause_with_reason_stores_it_verbatim(tmp_path):
    """A stated reason lands unchanged — the audit trail is the caller's words."""
    with jobs.use_cron_store(tmp_path / "cron"):
        job = jobs.create_job(prompt="report", schedule="every 1h", deliver="local")
        paused = jobs.pause_job(job["id"], reason="deploy window")
        assert paused is not None
        assert paused["paused_reason"] == "deploy window"


def test_resume_archives_the_pause_trail(tmp_path):
    """Resume clears the live fields but must not erase the record of the pause."""
    with jobs.use_cron_store(tmp_path / "cron"):
        job = jobs.create_job(prompt="report", schedule="every 1h", deliver="local")
        jobs.pause_job(job["id"], reason="deploy window")
        resumed = jobs.resume_job(job["id"])
        assert resumed is not None
        assert resumed["paused_reason"] is None
        history = resumed.get("pause_history") or []
        assert len(history) == 1, "resume must archive exactly one pause record"
        assert history[0]["paused_reason"] == "deploy window"
        assert history[0]["paused_at"]
        assert history[0]["resumed_at"]


def test_pause_history_is_bounded(tmp_path):
    """The trail keeps the last 10 pauses — it must not grow without bound."""
    with jobs.use_cron_store(tmp_path / "cron"):
        job = jobs.create_job(prompt="report", schedule="every 1h", deliver="local")
        for i in range(12):
            jobs.pause_job(job["id"], reason=f"pause {i}")
            jobs.resume_job(job["id"])
        saved = jobs.get_job(job["id"])
        assert saved is not None
        history = saved.get("pause_history") or []
        assert len(history) == 10
        assert history[-1]["paused_reason"] == "pause 11"
