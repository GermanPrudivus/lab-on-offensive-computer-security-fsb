#!/usr/bin/env python3
"""Normal HTTP :80 -> HTTPS redirect for the normal API in demo-lab."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="10.0.0.1")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--domain", default="api-lab.tera-finance.io")
    args = ap.parse_args()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(308)
            self.send_header("Location", f"https://{args.domain}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET
        do_PUT = do_GET
        do_PATCH = do_GET
        do_DELETE = do_GET

        def log_message(self, fmt: str, *values) -> None:  # noqa: A003
            print(f"[http-redirect] {fmt % values}", flush=True)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"[http-redirect] {args.host}:{args.port} -> https://{args.domain}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
