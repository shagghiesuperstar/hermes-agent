#!/usr/bin/env python3
"""fleet_family.py - ONE canonical model-family resolver for the Hermes fleet.

Single source of truth for the served-model -> family map used by:
  * linear-fleet-pull-v2.py   (family_of  : AR independence proof -> VOID vs APPROVE)
  * card-custody-watchdog.py  (provider_family : self-review detection)
  * engine-truth.py           (family    : engine-truth report)

2026-10-30 (Scooby): the map had drifted into three copies, and each copy was
broken in the same three ways, so the puller VOIDED every Synthetic AR review:
  1. the SERVED model was matched by PREFIX only. The Synthetic route serves
     repo-qualified ids (`hf:moonshotai/Kimi-K3`, `hf:deepseek-ai/DeepSeek-V4.1-Flash`),
     so no prefix ever matched -> family None.
  2. the router provider `custom` was absent from the provider map (only
     `custom:synthetic` was there) -> family None.
  3. `custom:synthetic -> moonshot` was WRONG for the DeepSeek route: one router
     serves TWO families (moonshot AND deepseek), so a provider->family entry
     for a router is always wrong.
Result: 87 issues carried an AR void, 1 hit the void cap, and merges stalled.

TWO POLICIES, ONE MAP (do not collapse them):
  * provider_family(model, provider) - STRICT. The puller uses it to PROVE that
    the AR reviewer ran on a different family than the builder. Unknown, or a
    model/provider contradiction, returns None -> the puller fails closed and
    VOIDs the review. Never guess.
  * served_family(model, provider) - PERMISSIVE. The custody watchdog and
    engine-truth use it to DETECT same-provider self-review, where "unknown"
    must NOT read as "different". Unknown falls back to the RAW provider tag
    (e.g. "custom"), so two runs on the same unresolved provider still trip the
    same-provider check.

Resolution rules:
  1. MODEL decides the family. A served id may be repo-qualified
     (`hf:owner/Model`) or namespaced (`deepseek/deepseek-v4.1-flash`), so the id
     is split into tokens and each token is matched against the family tokens -
     never a plain prefix test.
  2. The PROVIDER map holds DIRECT providers only. `custom`, `custom:synthetic`,
     `opencode-go` and `nous` are ROUTERS that serve more than one model family,
     so a provider->family entry for them is always wrong. A router contributes
     no family; it can only be ignored.
  3. ROUTER ALIASES are resolved EXACTLY, alias -> hugging_face_id -> family, from
     ROUTER_ALIAS_HF_ID. An alias is a NAME, not a family: never a token of the alias
     string (`syn` is a lane name). An alias absent from that map is UNKNOWN -> None
     (fail closed). See ROUTER_ALIAS_HF_ID for the 2026-12-03 t_1a1f6742 incident.
"""
import re

# model token -> family (TOKEN match, not prefix)
MODEL_FAMILY = (
    ("claude", "anthropic"),
    ("gpt", "openai"),
    ("o1", "openai"),
    ("o3", "openai"),
    ("minimax", "minimax"),
    ("grok", "xai"),
    ("glm", "zai"),
    ("gemini", "google"),
    ("kimi", "moonshot"),
    ("moonshot", "moonshot"),
    ("moonshotai", "moonshot"),
    ("deepseek", "deepseek"),
    # 11-12: Nodecode Cyber v1 (provider `custom`, api.nodecode.ai) is the fleet's
    # uncensored AR/security engine; operator-confirmed deepseek family. Without a
    # token here the strict resolver returns None and every verdict on a nodecode
    # reviewer run is refused with "cannot prove what answered".
    ("nodecode", "deepseek"),
)

# DIRECT providers only. Routers are deliberately absent (rule 2).
PROVIDER_FAMILY = {
    "anthropic": "anthropic",
    "claude": "anthropic",
    "openai-codex": "openai",
    "openai": "openai",
    "openai-api": "openai",
    "minimax": "minimax",
    "minimax-oauth": "minimax",
    "minimax-cn": "minimax",
    "xai-oauth": "xai",
    "xai": "xai",
}

FAMILY_TOKENS = dict(MODEL_FAMILY)
_TOKEN_RE = re.compile(r"[a-z0-9]+")

# ---------------------------------------------------------------------------
# ROUTER ALIASES - an alias is resolved EXACTLY: alias -> hf id -> family.
#
# 2026-12-03 t_1a1f6742 (P0). A router alias is a NAME the router answers to, not a
# family. `syn:large:text` is served by DeepSeek-V4.1-Flash, `syn:large:vision` by
# Kimi-K3.1-Pro, `syn:small:text` by GLM-4.7-Flash and `syn:small:vision` by
# Inkling-2-Mini, all four through the ONE Synthetic lane. The old map carried
# `("syn", "moonshot")` and matched it as a TOKEN, so every syn:* id resolved to
# moonshot. Consequence: a DeepSeek run's AR verdict on a DeepSeek-built card
# (t_0f9fefc0, t_c3bf30b4) resolved as "moonshot != deepseek" and passed the
# independence proof as a different family. Same-family review, reported as
# independent. The alias string itself now contributes NO family token.
#
# Source of truth: the Synthetic hop's own catalogue --
#     curl -s http://127.0.0.1:18791/v1/models
# checks/fleet-alias-drift.py re-reads that endpoint and exits non-zero on any
# mismatch; it runs inside the daily check cron 60b949a0789a (see
# checks/family-map-drift-check.sh). The map is deliberately STATIC: this module is
# imported by every cron consumer (puller, custody watchdog, engine-truth), and a
# resolver that performs network I/O at import time turns a hop outage into a
# fleet-wide failure.
#
# An alias that is not in this map is UNKNOWN -> None (fail closed). An alias that
# IS here but whose hf id names no known family (syn:small:vision -> Inkling-2-Mini)
# is also None: we cannot prove what answered, so we refuse to certify it.
ROUTER_ALIAS_HF_ID = {
    "syn:large:text": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
    "syn:large:vision": "moonshotai/Kimi-K3.1-Pro",
    "syn:small:text": "zai-org/GLM-4.7-Flash",
    "syn:small:vision": "thinkingmachines/Inkling-2-Mini",
    "infinite:small:vision": "deepseek-ai/DeepSeek-V4.1-Flash-1017",
}

# A router LANE is not a family either: the aliases of one lane serve several
# families. Used by family_guard to forbid every family a lane word can hide.
LANE_ALIAS_PREFIXES = {"synthetic": ("syn:", "infinite:")}


def alias_hf_id(model):
    """-> hf id | None. The model an EXACT router alias serves, else None.

    Accepts a provider-qualified name (`custom/syn:large:text`). NEVER a token
    match, so an unknown alias stays None instead of borrowing a neighbouring
    family's token.
    """
    m = str(model or "").strip().lower()
    if not m:
        return None
    for key in (m, m.rsplit("/", 1)[-1]):
        hf = ROUTER_ALIAS_HF_ID.get(key)
        if hf:
            return hf
    return None


def alias_family(model):
    """-> family | None. Family of an EXACT router alias = family of the id it serves."""
    hf = alias_hf_id(model)
    return _token_family(hf) if hf else None


def lane_families(lane):
    """-> frozenset of families the aliases of a LANE can serve. Unknown lane -> empty."""
    pre = LANE_ALIAS_PREFIXES.get(str(lane or "").strip().lower())
    if not pre:
        return frozenset()
    out = set()
    for alias, hf in ROUTER_ALIAS_HF_ID.items():
        if alias.startswith(pre):
            fam = _token_family(hf)
            if fam:
                out.add(fam)
    return frozenset(out)


def _token_family(served_id):
    """-> family | None. Token match over a served id (repo-qualified ids included)."""
    for tok in _TOKEN_RE.findall(str(served_id or "").lower()):
        fam = FAMILY_TOKENS.get(tok)
        if fam:
            return fam
    return None


_ALIAS_RE = re.compile(r"^\s*(?:hf:)?(?:[a-z0-9_.-]+/)?(syn|infinite):[a-z0-9:_.-]+\s*$")


def _alias_like(model):
    """True when the id is shaped like a router alias (`syn:x`, `custom/syn:x`)."""
    return bool(_ALIAS_RE.match(str(model or "").lower()))


def model_family(model):
    """-> family | None. Family of a SERVED model id.

    Router alias first: exact alias -> hf id -> family (rule 3). Otherwise a family
    token is matched over the whole id (repo-qualified ids included). An alias-shaped
    id that is NOT in the map returns None instead of falling through to the token
    loop, so an unknown alias can never borrow a family from its own name.
    """
    m = str(model or "").strip().lower()
    if not m:
        return None
    alias = alias_family(m)
    if alias:
        return alias
    if _alias_like(m):
        return None          # unlisted alias -> fail closed, never a token guess
    return _token_family(m)


def provider_family(model, provider):
    """STRICT -> family | None. Model first, then the DIRECT provider. None = cannot be proven.

    Router providers (custom / custom:synthetic / opencode-go / nous) carry no
    family: they serve several model families, so the model decides.
    A model/provider contradiction also returns None (fail closed).
    """
    mf = model_family(model)
    pf = PROVIDER_FAMILY.get(str(provider or "").strip().lower())
    if mf and pf and mf != pf:
        return None          # contradiction -> fail closed
    return mf or pf         # unknown -> None


def served_family(model, provider):
    """PERMISSIVE -> family | raw-provider-tag | None. For DETECTION, never for proof.

    Model token match wins. Otherwise the DIRECT provider family. Otherwise the
    RAW provider tag (so two runs on the same unresolved provider still read as
    the same provider). None only when there is nothing at all to compare.
    """
    fam = model_family(model)
    if fam:
        return fam
    p = str(provider or "").strip().lower()
    return PROVIDER_FAMILY.get(p, p or None)


# the puller's historical name for the strict resolver
family_of = provider_family
