"""Run a copy of the gate the way the service runs it, and answer its FIRST request.

WHY THIS FILE EXISTS (AR finding F9)
====================================
The live gate is started as ``python jev_gate.py``, i.e. with ``__name__ ==
"__main__"``. A splicer that appends the new ``_human_hit`` wrapper after the module's
``if __name__ == "__main__":`` block produces a file that imports fine and dies on the
first real request with ``NameError: name '_human_hit' is not defined``. Importing the
module can never see that, so the installer needs to *run* a copy.

This harness runs the copy as ``__main__`` and answers the first request itself:

* ``server_bind`` / ``server_activate`` are neutralised, so no socket is opened and the
  live ``:8755`` service is never disturbed;
* ``serve_forever`` (stdlib ``socketserver``, which ``http.server``, Flask/Werkzeug and
  ``ThreadingHTTPServer`` all inherit) and ``uvicorn.run`` are replaced by a hook that
  calls ``_human_hit`` on the supplied rows and exits 0;
* if the module's entry point never reaches a serve loop, the module globals are probed
  after ``runpy`` returns instead.

Exit codes: 0 rows measured, 2 usage, 3 startup failed / no usable ``_human_hit``.

    python3 first_request_probe.py /path/to/copy_of_jev_gate.py '[["Publish now.", true]]'
"""

from __future__ import annotations

import json
import runpy
import socketserver
import sys
import traceback


def _probe(module_globals: dict, rows) -> dict:
    fn = module_globals.get("_human_hit")
    if not callable(fn):
        return {"error": "no callable _human_hit defined once the module started as __main__"}
    out = []
    for row in rows:
        text = row[0] if isinstance(row, (list, tuple)) else row
        try:
            result = fn(text)
        except Exception as exc:  # noqa: BLE001
            out.append({"text": text, "error": f"{type(exc).__name__}: {exc}"})
            continue
        match = ""
        if isinstance(result, dict):
            match = str(result.get("match") or "")
        elif isinstance(result, str):
            match = result
        out.append({"text": text, "hit": bool(result), "match": match})
    return {"rows": out, "entry_point": "serve_forever"}


def main(argv) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    gate_path = argv[1]
    rows = json.loads(argv[2]) if len(argv) > 2 else []
    collected: dict = {}

    def _answer_first_request(*_args, **_kwargs):
        module = sys.modules.get("__main__")
        collected.update(_probe(vars(module) if module is not None else {}, rows))
        raise SystemExit(0)

    # No sockets: the copy must never compete with the running service.
    socketserver.TCPServer.server_bind = lambda self, *a, **k: None
    socketserver.TCPServer.server_activate = lambda self, *a, **k: None
    socketserver.BaseServer.serve_forever = _answer_first_request
    try:  # ASGI servers: uvicorn.run(...) is the equivalent entry point
        import uvicorn  # type: ignore

        uvicorn.run = _answer_first_request  # type: ignore[assignment]
    except Exception:  # noqa: BLE001 - uvicorn simply is not installed
        pass

    try:
        globals_after_run = runpy.run_path(gate_path, run_name="__main__")
    except SystemExit as exc:
        if collected.get("rows") is not None or collected.get("error"):
            print(json.dumps(collected))
            return 0 if collected.get("rows") is not None else 3
        print(json.dumps({"error": f"the gate exited during startup: SystemExit({exc.code!r})"}))
        return 3
    except Exception:  # noqa: BLE001
        traceback.print_exc(file=sys.stderr)
        print(json.dumps({"error": "the gate raised during startup, before any request"}))
        return 3

    collected.update(_probe(globals_after_run or {}, rows))
    collected.setdefault("entry_point", "module-level")
    if collected.get("error"):
        print(json.dumps(collected))
        return 3
    print(json.dumps(collected))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
