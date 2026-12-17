"""Veto same-family AR verdicts via the Hermes plugin API.

Enable (plugins are opt-in): `hermes plugins enable <name>`
https://hermes-agent.nousresearch.com/docs/developer-guide/plugins
Veto: pre_tool_call may return {"action": "block", "message": "..."} to block
a tool before execution.
https://hermes-agent.nousresearch.com/docs/developer-guide/observer-hooks
tools.override deny does not skip this hook: plugin.yaml provides_hooks only.
Any exception blocks the verdict tool (fail closed).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

_SCRIPTS = Path.home() / ".hermes" / "scripts"
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import review_independence as ri  # noqa: E402


def on_pre_api_request(model: str = "", provider: str = "", session_id: str = "", **_kwargs):
    """Record the served (model, provider) -> family for this session."""
    if not session_id:
        return None
    try:
        ri.record_served(session_id, model or "", provider or "")
    except Exception:
        try:
            ri.log_exception()
        except Exception:
            pass
    return None


def on_pre_tool_call(tool_name: str = "", args=None, session_id: str = "", **_kwargs):
    """Block verdict tools on review cards when the served family is not independent."""
    if tool_name not in ri.VERDICT_TOOLS:
        return None
    task_id = os.environ.get("HERMES_KANBAN_TASK") or ""
    if not task_id:
        return None
    try:
        card = ri.load_card(task_id)
        if card is None:
            return {
                "action": "block",
                "message": "verdict refused: cannot load card (fail closed). Block the card with kind=capability ENGINE-TRUTH.",
            }
        fams = ri.session_families(session_id)
        reviewer = ri.is_reviewer_run(task_id, session_id)
        if tool_name in ri.IMPLEMENTER_TOOLS and not reviewer:
            reason = ri.rework_refuse(fams, ri.last_request_changes_families(task_id))
            if reason:
                return {"action": "block", "message": reason}
        if not ri.is_review_title(card["title"]) and not reviewer:
            return None
        forbidden = ri.forbidden_families(task_id)
        implementer_known = True
        if reviewer:
            implementers = ri.implementer_families(task_id)
            forbidden |= implementers
            # A bound, measured, gap-free lineage (the resolver's "measured" source) is a
            # known implementer even though implementer_families does not walk parents.
            # A body/declared `BUILDER:` line is source "declared" and never counts here.
            fams_measured, source, gap = ri.authoritative_builder_families(task_id)
            measured_known = source == "measured" and bool(fams_measured) and not gap
            implementer_known = bool(implementers) or measured_known
        reason = ri.refuse_reason(
            served=fams, forbidden=forbidden, served_known=bool(fams), implementer_known=implementer_known
        )
        if reason:
            return {"action": "block", "message": reason}
        return None
    except Exception:
        try:
            ri.log_exception()
        except Exception:
            pass
        return {
            "action": "block",
            "message": "verdict refused: plugin exception (fail closed). Block the card with kind=capability ENGINE-TRUTH.",
        }


def on_pre_llm_call(model: str = "", provider: str = "", session_id: str = "", **_kwargs):
    """First turn of a reviewer card with no BUILDER: token: warn before the review.

    The gate parses tasks.body only, and this profile has no tool that edits a
    body, so discovering the missing token after the review is a deadlock.
    Once per session. A present token, or a non-review card, injects nothing.
    """
    task_id = (os.environ.get("HERMES_KANBAN_TASK") or "").strip()
    if not task_id or not session_id:
        return None
    try:
        card = ri.load_card(task_id)
    except Exception:
        return None
    if not card:
        return None
    warning = ri.missing_builder_warning(
        card.get("title") or "", card.get("body") or "", card.get("assignee") or "",
        card=card,
    )
    if not warning:
        return None
    marker = ri.state_dir() / f"{session_id}.builder-warned"
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(marker), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    except FileExistsError:
        return None
    except Exception:
        return None
    os.close(fd)
    return {"context": warning}


def register(ctx) -> None:
    ctx.register_hook("pre_api_request", on_pre_api_request)
    ctx.register_hook("pre_llm_call", on_pre_llm_call)
    ctx.register_hook("pre_tool_call", on_pre_tool_call)
