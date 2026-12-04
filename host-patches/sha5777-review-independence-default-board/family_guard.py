#!/usr/bin/env python3
"""family_guard.py — stop an auto-repin from placing a card in its own builder/reviewer family.

Why this exists (2026-11-09): SHA-4652 and SHA-4654 are AR-VERIFY cards whose body says
    "Builder synthetic, reviewer grok; if served either family, BLOCK."
A later "engine is live, just use it" repin moved both to engine:grok — the REVIEWER family —
so the verification would have been the reviewer confirming its own findings (VOID). Two grok
runs were burned before it was caught.

Rule: a repin is only legal if the target engine's FAMILY is neither the builder's nor the
reviewer's. Independence is about families, not "which engine happens to be live".

Usage:
    from family_guard import forbidden_families, repin_ok
    forb = forbidden_families(issue_description)          # e.g. {"deepseek", "xai"}
    ok, why = repin_ok("grok", forb)                      # -> (False, "grok family xai is a forbidden ...")

2026-12-03 t_1a1f6742 (P0): the Synthetic LANE is not a family. Its aliases serve
four families (syn:large:text -> DeepSeek-V4.1-Flash, syn:large:vision -> Kimi-K3.1-Pro,
syn:small:text -> GLM-4.7-Flash, syn:small:vision -> Inkling-2-Mini), so `synthetic`
as a FAMILY tag both (a) let engine:synthetic — served by syn:large:text, i.e.
DEEPSEEK — be repinned onto a deepseek-built card as "a different family", and
(b) matched nothing when a body named the lane. Both spellings now resolve to the
family the lane's own alias serves (fleet_family: alias -> hf id -> family), and a
lane word forbids every family the lane can serve.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from fleet_family import lane_families, provider_family
except Exception:  # pragma: no cover - keep the guard usable without the module
    provider_family = None
    lane_families = None

# engine label -> (provider, model) used only for family lookup
ENGINE_PROVIDER = {
    "grok": ("xai-oauth", "grok-4.7"),
    "minimax": ("minimax", "MiniMax-M3"),
    "deepseek": ("nous", "deepseek/deepseek-v4.1-flash-1017"),
    "codex": ("openai-codex", "gpt-6.1-sol"),
    "ocgo-gpt": ("openai-codex", "gpt-6.1-sol"),
    "claude": ("anthropic", "claude-sonnet-5-5"),
    "haiku": ("anthropic", "claude-haiku-5-5"),
    "ocgo-haiku": ("anthropic", "claude-haiku-5-5"),
    # The lane's DEFAULT alias: what the puller posts as ENGINES["synthetic"] and what
    # a repin to engine:synthetic actually runs on. It is DeepSeek-V4.1-Flash.
    "synthetic": ("custom", "syn:large:text"),
    "ocgo-kimi": ("minimax", "MiniMax-M3"),
    "opencode": ("nous", "deepseek/deepseek-v4.1-flash-1017"),
    "cursor": ("xai-oauth", "grok-4.7"),
}

# words used in card bodies -> family
# "synthetic"/"syn" name the LANE. A lane word resolves to the family of the lane's own
# alias (fleet_family.ROUTER_ALIAS_HF_ID: syn:large:text -> DeepSeek-V4.1-Flash), never to
# a lane tag: until 12-03 the tag value "synthetic" was a family no model can produce, so
# a body that named the lane forbade nothing the lane actually serves, and a deepseek-built
# card could be repinned to engine:synthetic = DEEPSEEK and call it a different family.
# forbidden_families() additionally expands a lane word to EVERY family the lane can serve.
WORD_FAMILY = {
    "synthetic": "deepseek", "syn": "deepseek",
    "grok": "xai", "xai": "xai",
    "minimax": "minimax",
    "deepseek": "deepseek",
    "codex": "openai", "gpt": "openai", "openai": "openai", "luna": "openai",
    "claude": "anthropic", "sonnet": "anthropic", "haiku": "anthropic", "anthropic": "anthropic",
    # 11-26 t_fe29bb77: "BUILDER: ..., moonshot" was silently dropped (no entry), so review-trap-guard repinned a
    # Critic onto a moonshot reviewer. Kimi via Synthetic serves as moonshot.
    "moonshot": "moonshot", "kimi": "moonshot",
}

# lanes whose aliases serve more than one family
LANE_WORDS = ("synthetic", "syn")

_RULE = re.compile(
    r"builder\s*[=:]?\s*(?P<b>[A-Za-z0-9_.:\-]+).{0,40}?reviewer\s*[=:]?\s*(?P<r>[A-Za-z0-9_.:\-]+)",
    re.I | re.S,
)

_FAM_LINE = re.compile(
    r"\b(?:builder|reviewer)s?\s+famil(?:y|ies)\s*[=:]\s*(?P<v>[^.\n;]{1,80})",
    re.I,
)


def _families_for(word):
    """-> set of families a body/engine word forbids. A lane word forbids the whole lane."""
    # A trailing period is sentence punctuation, not part of the token: "BUILDER: deepseek."
    # matched `[A-Za-z0-9_.:\-]+` as "deepseek." and resolved to NO family, so a card that
    # wrote the builder as a sentence forbade nothing (found by t_1a1f6742's GREEN run).
    w = str(word or "").strip().strip(".").lower()
    out = set()
    if w in LANE_WORDS:
        fams = lane_families("synthetic") if lane_families else frozenset()
        out |= set(fams) or {WORD_FAMILY.get(w)}
    fam = WORD_FAMILY.get(w) or engine_family(w)
    if fam:
        out.add(fam)
    return {f for f in out if f}


def engine_family(engine):
    """Family of an engine label, via fleet_family when available.

    No lane special case: engine:synthetic is served by syn:large:text, which is
    DeepSeek-V4.1-Flash, so its family is `deepseek` (2026-12-03 t_1a1f6742). While this
    returned the tag "synthetic", a repin of a deepseek-built card onto engine:synthetic
    passed repin_ok() and the reviewer was the builder's own model.
    """
    e = str(engine).lower()
    p = ENGINE_PROVIDER.get(e)
    if not p:
        return None
    if provider_family:
        try:
            return provider_family(p[1], p[0])
        except Exception:
            pass
    return WORD_FAMILY.get(str(engine).lower())


def forbidden_families(description, default=None):
    """Families a verifier must NOT be served in, read from the card body.

    Returns a set. When the body has no explicit builder/reviewer line, returns `default`
    (a set or None = nothing known).
    """
    txt = description or ""
    out = set()
    m = _RULE.search(txt)
    if m:
        for tok in (m.group("b"), m.group("r")):
            out |= _families_for(tok)
    # 11-21 10:5x Scooby: merge-forward template wrote "Builder family: deepseek. Prior reviewer family: synthetic."
    # _RULE read "family" as the builder token -> empty set -> SHA-5517 verified deepseek findings ON deepseek.
    for seg in _FAM_LINE.finditer(txt):
        for w in re.findall(r"[A-Za-z0-9_.:\-]+", seg.group("v")):
            out |= _families_for(w)
    # explicit "if served either family, BLOCK" with named engines anywhere nearby
    if re.search(r"if served (?:either|any)[^.]{0,40}family[^.]{0,20}block", txt, re.I):
        for word, fam in WORD_FAMILY.items():
            if re.search(r"\b%s\b" % re.escape(word), txt, re.I) and fam in (
                WORD_FAMILY.get((m.group("b") if m else "").strip().lower()),
                WORD_FAMILY.get((m.group("r") if m else "").strip().lower()),
            ):
                out.add(fam)
    return out if out else (set(default) if default else set())


def repin_ok(engine, forbidden):
    """(allowed, reason) for repinning a card to `engine` given its forbidden families."""
    fam = engine_family(engine)
    if not fam:
        return True, f"{engine}: unknown family, not in the forbidden set"
    if fam in forbidden:
        return False, (f"{engine} family `{fam}` is a forbidden builder/reviewer family "
                       f"({sorted(forbidden)}) -> self-review")
    return True, f"{engine} family `{fam}` is outside {sorted(forbidden)}"


if __name__ == "__main__":
    body = """ENGINE: minimax (MiniMax-M3). Builder synthetic, reviewer grok; if served either family, BLOCK."""
    forb = forbidden_families(body)
    print("forbidden:", sorted(forb))
    for e in ("grok", "synthetic", "deepseek", "minimax", "codex"):
        print(" ", e, repin_ok(e, forb))
