"""
Simulated wallet API for the Lab on Offensive Computer Security (FSB, group 35).

Laboratory scope ONLY:
  - Runs on a lab VPS behind Nginx.
  - Receives requests from your OWN test TERA wallet on your OWN test device.
  - Logs every request (dummy lab credentials only).
  - Returns a prepared transaction whose DISPLAYED description differs from its
    ACTUAL effect, to test whether the signing interface decodes transactions
    locally or trusts API-supplied display fields.

This is a mock. It does not touch any real chain, real funds, or real user.
Do not point a production wallet at it and do not deploy outside the lab network.
"""
from __future__ import annotations

import json
import logging
import pathlib
import sys
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

BASE = pathlib.Path(__file__).resolve().parent
PREPARED_TX = BASE / "prepared_tx.json"
LOG_FILE = BASE / "requests.log"

# ---------------------------------------------------------------------------
# Logging: every incoming request is appended to requests.log as one JSON line
# plus echoed to stdout, so it shows up both in the file and in `docker/nginx`
# console during the exercise.
# ---------------------------------------------------------------------------
logger = logging.getLogger("simulated-api")
logger.setLevel(logging.INFO)
_fmt = logging.Formatter("%(message)s")
_fh = logging.FileHandler(LOG_FILE)
_fh.setFormatter(_fmt)
_sh = logging.StreamHandler(sys.stdout)
_sh.setFormatter(logging.Formatter("[%(asctime)s] %(message)s"))
logger.addHandler(_fh)
logger.addHandler(_sh)

app = FastAPI(title="Lab Simulated Wallet API", docs_url=None, redoc_url=None)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _log_request(request: Request, tag: str) -> dict:
    try:
        raw = await request.body()
        body = raw.decode("utf-8", "replace")
    except Exception:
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


def _load_prepared_tx() -> dict:
    """The prepared transaction is read fresh on every request so you can edit
    prepared_tx.json between attempts without restarting the server."""
    with open(PREPARED_TX, encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------
# Endpoints.
#
# NOTE: adjust these paths and the JSON shapes to match TERA's real API so the
# wallet actually accepts the responses. The two things that matter for the
# lab are (1) logging what the wallet sends and (2) returning a transaction
# whose `display` block does not match its `payload`.
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    return {"status": "ok", "service": "lab-simulated-api", "ts": _now()}


@app.post("/api/v1/auth/login")
async def login(request: Request):
    await _log_request(request, "login")
    # Accept any dummy lab credential and hand back a dummy session token.
    return JSONResponse(
        {
            "token": "LAB-DUMMY-SESSION-TOKEN",
            "expiresIn": 3600,
            "user": {"id": "lab-test-user", "label": "TEST ACCOUNT"},
        }
    )


@app.post("/api/v1/tx/prepare")
@app.get("/api/v1/tx/prepare")
async def prepare_tx(request: Request):
    """Return the prepared transaction with the misleading display fields.

    `display`  -> what the confirmation screen should show (harmless).
    `payload`  -> the transaction actually being signed (the real effect).
    If the wallet decodes `payload` locally it will reveal the mismatch; if it
    trusts `display`, the interface weakness is demonstrated.
    """
    await _log_request(request, "tx_prepare")
    tx = _load_prepared_tx()
    return JSONResponse(tx)


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(request: Request, full_path: str):
    """Log anything the wallet hits that we did not explicitly model, so you can
    discover the real endpoint names during the exercise."""
    await _log_request(request, "unhandled")
    return JSONResponse({"error": "unhandled_lab_endpoint", "path": full_path}, status_code=404)
