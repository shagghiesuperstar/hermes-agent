"""Build a scratch gate module that reproduces the LIVE jev_gate.py shape.

The live file is not readable from this lane (the :8755 listener is a reverse
forward; /health reports host=scooby and there is no jev_gate.py under any home
directory here). This builds the nearest honest stand-in:

* the measured live predicate, returning the live contract (``str | None``);
* the live layout: the predicate near the top, a request handler below it, and the
  module-level ``if __name__ == "__main__":`` guard at the END of the file, which is
  how the service is started (``python jev_gate.py``).

Point ``patch/apply_sha5790.py --file`` at the result to exercise the installer on
the real contract and the real ordering constraint. It is a scratch artifact: never
copied onto the gate host.

Usage: python3 patch/build_live_scratch.py <out-dir>
"""

from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PATCH_DIR = os.path.dirname(HERE)
REFERENCE = os.path.join(PATCH_DIR, "live_reference.py")

ADAPTER = '''

def _human_hit(text):
    """Live contract: the matched term, or None."""
    return live_human_hit(
        text, live_keywords(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "live_keywords.json"))
    )
'''

TAIL = '''

def _classify(text):
    hit = _human_hit(text)
    return {"decision": "DENY" if hit else "ALLOW",
            "match": hit or "",
            "labels": ["human_only"] if hit else []}


def serve(port=None):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("content-length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            out = json.dumps(_classify(body.get("text") or "")).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *args):
            pass

    HTTPServer(("127.0.0.1", int(port or os.environ.get("PORT", "8755"))), Handler).serve_forever()


if __name__ == "__main__":
    serve()
'''


def main() -> int:
    out_dir = os.path.abspath(sys.argv[1])
    os.makedirs(out_dir, exist_ok=True)
    with open(REFERENCE) as fh:
        reference = fh.read()
    target = os.path.join(out_dir, "jev_gate.py")
    with open(target, "w") as fh:
        fh.write(reference + ADAPTER + TAIL)
    import shutil

    shutil.copy2(
        os.path.join(PATCH_DIR, "live_keywords.json"),
        os.path.join(out_dir, "live_keywords.json"),
    )
    lines = (reference + ADAPTER + TAIL).splitlines()
    fn = next(i for i, line in enumerate(lines, 1) if line.startswith("def _human_hit("))
    guard = next(
        i for i, line in enumerate(lines, 1) if line.startswith('if __name__ == "__main__":')
    )
    print(f"wrote {target}")
    print(f"layout: def _human_hit at line {fn}, __main__ guard at line {guard}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
