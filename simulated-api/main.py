"""Simulated wallet API for the Lab on Offensive Computer Security (FSB, group 35).

Receives requests from our OWN test TERA wallet on our OWN test device,
logs every request as JSON, and returns a prepared transaction whose shown
`display` differs from the `payload` actually signed (Phase 7). It's a
mock: no real chain, funds, or user.
"""
from __future__ import annotations

import json
import logging
import os
import pathlib
import sys
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

# Env-driven so the same code runs on the VPS and a laptop. BASE keeps paths
# correct whatever directory uvicorn/systemd starts in.
BASE = pathlib.Path(__file__).resolve().parent
PREPARED_TX = pathlib.Path(os.environ.get("PREPARED_TX", BASE / "prepared_tx.json"))
LOG_FILE = pathlib.Path(os.environ.get("LOG_FILE", BASE / "requests.log"))

# One JSON line per request to LOG_FILE, plus a timestamped copy to stdout
# (so it shows in journalctl/docker logs). handlers.clear() keeps re-imports
# (tests) from stacking duplicate handlers.
logger = logging.getLogger("simulated-api")
logger.setLevel(logging.INFO)
logger.handlers.clear()
_file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
_file_handler.setFormatter(logging.Formatter("%(message)s"))
_stream_handler = logging.StreamHandler(sys.stdout)
_stream_handler.setFormatter(logging.Formatter("[%(asctime)s] %(message)s"))
logger.addHandler(_file_handler)
logger.addHandler(_stream_handler)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_prepared_tx() -> dict:
    """Read per request, so edits to prepared_tx.json apply without a restart."""
    with open(PREPARED_TX, encoding="utf-8") as fh:
        return json.load(fh)


async def _log_request(request: Request, tag: str) -> dict:
    """Append one JSON record describing an incoming request."""
    try:
        raw = await request.body()
        body = raw.decode("utf-8", "replace")
    except Exception:  # noqa: BLE001 - logging must never break the response
        body = ""
    record = {
        "ts": _now(),
        "tag": tag,
        "method": request.method,
        "path": request.url.path,
        "query": str(request.url.query),
        "client": request.client.host if request.client else None,
        "headers": dict(request.headers),
        "body": body,
    }
    logger.info(json.dumps(record, ensure_ascii=False))
    return record


app = FastAPI(title="Lab Simulated Wallet API", docs_url=None, redoc_url=None)


@app.get("/health")
async def health() -> dict:
    """Liveness (systemd/Nginx checks and the tests use this)."""
    return {"status": "ok", "service": "lab-simulated-api", "ts": _now()}


@app.post("/api/v1/auth/login")
async def login(request: Request) -> JSONResponse:
    """Accept any dummy credential, log the attempt, return a dummy token."""
    await _log_request(request, "login")
    return JSONResponse(
        {
            "token": "LAB-DUMMY-SESSION-TOKEN",
            "expiresIn": 3600,
            "user": {"id": "lab-test-user", "label": "TEST ACCOUNT"},
        }
    )


@app.api_route("/api/v1/tx/prepare", methods=["GET", "POST"])
async def prepare_tx(request: Request) -> JSONResponse:
    """Return the prepared transaction with the misleading display fields.

    `display` -> what the confirmation screen is expected to show (harmless).
    `payload` -> the transaction actually encoded for signing (the real effect).
    If the wallet decodes `payload` it reveals the mismatch; if it trusts
    `display`, the signing-interface weakness is demonstrated.
    """
    await _log_request(request, "tx_prepare")
    return JSONResponse(_load_prepared_tx())


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(request: Request, full_path: str) -> JSONResponse:
    """Log any unmodelled path (tagged `unhandled`) to discover the wallet's real
    endpoints, and 404 so it behaves as if the path doesn't exist."""
    await _log_request(request, "unhandled")
    return JSONResponse({"error": "unhandled_lab_endpoint", "path": full_path}, status_code=404)
