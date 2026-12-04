#!/usr/bin/env python3
"""SHA-5795 F11 hygiene audit of the public-fork payload files.

Reports COUNTS and PRESENCE only. Does not echo card body text, card ids
beyond the file's own keys, or local user paths. Scans for credential-looking
strings and reports only the count and the field path, never the value.
"""
from __future__ import annotations

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
#: Resolve the PR-head package directory by walking up to the
#: `host-patches/sha5790-jev-gate-human-keyword` folder, so these probes run
#: from wherever they are copied inside the repository.
#: The PR head under review. The package these probes measure lives only on
#: that branch, not on ``main``, so when it is not present in the working tree
#: it is extracted from git into scratch.
REVIEWED_HEAD = "a6e377aad9c4ffcc4f6c6baebb100e902afb1cb5"
_PKG_RELPATH = "host-patches/sha5790-jev-gate-human-keyword"


def _find_pkg(start: str) -> str:
    cur = os.path.abspath(start)
    for _ in range(8):
        cand = os.path.join(cur, _PKG_RELPATH)
        # Require the measured module itself, not just the directory: on the
        # evidence branch the directory exists but holds only verification/.
        if os.path.isfile(os.path.join(cand, "jev_gate_sha5790_relax.py")):
            return cand
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    # Fall back to the reviewed head, extracted from git into scratch.
    import subprocess
    import tempfile

    repo = subprocess.run(["git", "rev-parse", "--show-toplevel"],
                          capture_output=True, text=True, cwd=start).stdout.strip()
    if not repo:
        raise SystemExit("cannot locate host-patches/sha5790-jev-gate-human-keyword")
    out = tempfile.mkdtemp(prefix="sha5790-pkg-")
    blob = subprocess.run(
        ["git", "archive", REVIEWED_HEAD, _PKG_RELPATH],
        capture_output=True, cwd=repo)
    if blob.returncode != 0:
        raise SystemExit(f"cannot extract {_PKG_RELPATH} @ {REVIEWED_HEAD}")
    tar = os.path.join(out, "pkg.tar")
    with open(tar, "wb") as fh:
        fh.write(blob.stdout)
    subprocess.run(["tar", "-xf", tar, "-C", out], check=True)
    return os.path.join(out, _PKG_RELPATH)


PKG = _find_pkg(HERE)

# Credential-shaped detectors (name only; values are never printed).
CRED_PATTERNS = {
    "aws_access_key_id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_pat_classic": re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    "github_pat_fine": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    "github_oauth": re.compile(r"\bgho_[A-Za-z0-9]{36}\b"),
    "openai_key": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    "anthropic_key": re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    "private_key_block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
    "zoho_refresh_token": re.compile(r"refresh[_ ]?token[\"'\s:=]{1,4}[A-Za-z0-9._\-]{20,}", re.I),
    "assigned_secret_word": re.compile(
        r"\b(api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*[\"']?[A-Za-z0-9._\-]{16,}", re.I),
}

# Local user path shapes that should not be in a public fork.
PATH_PATTERNS = {
    "posix_home_userpath": re.compile(r"/(?:Users|home)/[A-Za-z0-9._\-]+/"),
    "macos_workdir": re.compile(r"/Users/[A-Za-z0-9._\-]+/HermesWorkspace"),
    "macos_cache_path": re.compile(r"/Users/[A-Za-z0-9._\-]+/\.hermes"),
    "hermes_scratch": re.compile(r"/Users/[A-Za-z0-9._\-]+/\.hermes/cache/scratch"),
    "tmp_workdir": re.compile(r"/private/tmp/[A-Za-z0-9._\-]+"),
    "abs_tool_path": re.compile(r"/usr/local/bin/[A-Za-z0-9._\-]+"),
}


def walk_texts(obj, path=""):
    """Yield (path, text) for every string in a JSON structure."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_texts(v, f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_texts(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj


def audit_file(fname: str) -> dict:
    full = os.path.join(PKG, fname)
    raw = open(full).read()
    data = json.loads(raw)
    cred_hits = []
    path_hits = []
    n_strings = 0
    n_body_strings = 0
    for p, s in walk_texts(data):
        n_strings += 1
        if re.search(r"body|description|text|content", p, re.I):
            n_body_strings += 1
        for name, rx in CRED_PATTERNS.items():
            if rx.search(s):
                cred_hits.append({"file": fname, "json_path": p, "detector": name})
        for name, rx in PATH_PATTERNS.items():
            for m in rx.finditer(s):
                path_hits.append({"file": fname, "json_path": p, "detector": name})
    return {
        "file": fname,
        "bytes": len(raw),
        "sha256": __import__("hashlib").sha256(raw.encode()).hexdigest(),
        "json_top_level_type": type(data).__name__,
        "json_top_level_keys": list(data) if isinstance(data, dict) else None,
        "n_top_level_entries": len(data) if isinstance(data, (dict, list)) else 0,
        "n_strings_total": n_strings,
        "n_body_like_strings": n_body_strings,
        "n_credential_hits": len(cred_hits),
        "credential_hits": cred_hits,
        "n_absolute_path_hits": len(path_hits),
        "absolute_path_hits_by_detector": sorted({h["detector"] for h in path_hits}),
        "absolute_path_hit_count": len(path_hits),
    }


def main() -> int:
    targets = ["issue_texts.json", "issue_comments.json"]
    reports = [audit_file(f) for f in targets]

    print("=" * 78)
    print("F11 hygiene audit — public-fork payload files (counts only)")
    print("=" * 78)
    for r in reports:
        print()
        print(f"file          : {r['file']}")
        print(f"bytes         : {r['bytes']}")
        print(f"sha256        : {r['sha256']}")
        print(f"json type     : {r['json_top_level_type']}")
        print(f"top-level keys: {r['json_top_level_keys']}")
        print(f"n entries     : {r['n_top_level_entries']}")
        print(f"n strings     : {r['n_strings_total']} "
              f"(body-like: {r['n_body_like_strings']})")
        print(f"credential hits          : {r['n_credential_hits']}")
        for h in r["credential_hits"]:
            print(f"    detector={h['detector']} at json_path={h['json_path']}")
        print(f"absolute-path hits       : {r['n_absolute_path_hits']}")
        print(f"  detectors seen         : {r['absolute_path_hits_by_detector']}")

    # repo-wide scan for the same two classes, counts only
    print()
    print("=" * 78)
    print("repo-wide scan of the PR's added files (counts only)")
    print("=" * 78)
    added = []
    for root, _dirs, files in os.walk(PKG):
        for fn in files:
            added.append(os.path.join(root, fn))
    tot_cred = 0
    tot_path = 0
    per_file = []
    for full in sorted(added):
        try:
            raw = open(full, "rb").read().decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        c = sum(len(rx.findall(raw)) for rx in CRED_PATTERNS.values())
        p = sum(len(rx.findall(raw)) for rx in PATH_PATTERNS.values())
        if c or p:
            rel = os.path.relpath(full, PKG)
            per_file.append((rel, c, p))
            tot_cred += c
            tot_path += p
    for rel, c, p in per_file:
        print(f"  {rel:52} cred_hits={c:3} abs_path_hits={p:3}")
    print(f"TOTAL credential-shaped hits across PR files: {tot_cred}")
    print(f"TOTAL absolute-user-path hits across PR files: {tot_path}")

    out = {
        "files": reports,
        "repo_scan": {
            "files_scanned": len(added),
            "per_file": [{"file": f, "credential_hits": c, "abs_path_hits": p}
                         for f, c, p in per_file],
            "total_credential_hits": tot_cred,
            "total_abs_path_hits": tot_path,
        },
    }
    path = os.path.join(HERE, "results_f11_hygiene.json")
    with open(path, "w") as fh:
        json.dump(out, fh, indent=2)
    print()
    print("wrote", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
