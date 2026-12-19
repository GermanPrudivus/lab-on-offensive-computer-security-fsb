"""Simulated wallet API for the Solana wallet lab (FSB group 35, devnet only).

One codebase, two deployments selected by ``API_ROLE``:

* ``normal``   — builds real Solana devnet transfers to the Receiver; display
                 matches the payload; no attacker data/routes exposed.
* ``attacker`` — builds real transfers to the Attacker wallet while ``display``
                 still shows the Receiver; exposes an operator dashboard at
                 ``/attacker`` and ``/api/v1/attacker/status``.

The mobile lab wallet signs the unsigned transaction returned by
``/api/v1/tx/prepare`` and posts the signed transaction to
``/api/v1/tx/broadcast``. Lab use only: devnet, dummy data, no real funds.
"""
from __future__ import annotations

import json
import logging
import os
import pathlib
import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from solana_lab import (
    LabError,
    LabRpcError,
    LabValidationError,
    Settings,
    SolanaService,
)

BASE = pathlib.Path(__file__).resolve().parent
LOG_FILE = pathlib.Path(os.environ.get("LOG_FILE", BASE / "requests.log"))
LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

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


class EventLog:
    """Attacker-copy transaction events (memory + append-only jsonl)."""

    def __init__(self, role: str, path: str) -> None:
        self.role = role
        self.path = pathlib.Path(path)
        self._events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        if self.role == "attacker" and str(self.path):
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

    def record(self, event: dict[str, Any]) -> None:
        if self.role != "attacker":
            return
        with self._lock:
            self._events.append(event)
            if len(self._events) > 500:
                self._events = self._events[-500:]
            if str(self.path):
                try:
                    with self.path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(event, ensure_ascii=False) + "\n")
                except OSError as exc:
                    logger.warning("could not append attacker event: %s", exc)

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)


@dataclass
class AppState:
    settings: Settings
    service: SolanaService
    events: EventLog


_state: AppState | None = None


def build_state() -> AppState:
    settings = Settings.from_env()
    return AppState(
        settings=settings,
        service=SolanaService(settings),
        events=EventLog(settings.role, settings.events_file),
    )


def get_state() -> AppState:
    global _state
    if _state is None:
        _state = build_state()
    return _state


async def _log_request(request: Request, tag: str) -> dict:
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


class TransferRequest(BaseModel):
    sender: str
    receiver: str
    amount_sol: float = Field(default=0.01, gt=0)


class BroadcastRequest(BaseModel):
    transaction: str
    confirm: bool = True


class AirdropRequest(BaseModel):
    pubkey: str
    sol: float = Field(default=1.0, gt=0)


app = FastAPI(title="Lab Simulated Wallet API (Solana devnet)", docs_url=None, redoc_url=None)


def _error(message: str, status_code: int) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status_code)


def _is_attacker(state: AppState) -> bool:
    return state.settings.role == "attacker"


async def _attacker_status_payload(state: AppState) -> dict[str, Any]:
    attacker = state.settings.attacker_pubkey
    balances = await state.service.balances([attacker]) if attacker else []
    entry = balances[0] if balances else {
        "pubkey": attacker,
        "lamports": None,
        "sol": None,
        "error": "attacker pubkey not configured",
    }
    return {
        "cluster": state.settings.cluster,
        "attacker_pubkey": attacker,
        "balance_lamports": entry.get("lamports"),
        "balance_sol": entry.get("sol"),
        "balance_error": entry.get("error"),
        "events": state.events.snapshot(),
        "ts": _now(),
    }


ATTACKER_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Attacker API — Solana Wallet Lab</title>
<style>
  body{margin:0;font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0f17;color:#e6edf3}
  header{padding:16px 22px;background:#4a0d0d;color:#ff7b72;font-weight:700}
  main{max-width:980px;margin:24px auto;padding:0 18px}
  .card{background:#111826;border:1px solid #223049;border-radius:12px;padding:16px;margin-bottom:16px}
  .mono{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all;color:#8b98a9}
  .big{font-size:28px;font-weight:800;color:#ff7b72}
  table{width:100%;border-collapse:collapse;font-size:12px}
  th,td{text-align:left;padding:6px;border-bottom:1px solid #223049;vertical-align:top}
  th{color:#8b98a9}
</style></head><body>
<header>Attacker API — operator view (lab only)</header>
<main>
  <div class="card">
    <div>Attacker wallet (public key)</div>
    <div id="pubkey" class="mono">…</div>
    <div style="margin-top:10px">Live devnet balance (RPC)</div>
    <div id="balance" class="big">…</div>
    <div id="balance_error" class="mono"></div>
  </div>
  <div class="card">
    <div>Events from the fake API (prepare / broadcast)</div>
    <table><thead><tr><th>time</th><th>type</th><th>details</th></tr></thead>
    <tbody id="events"></tbody></table>
  </div>
</main>
<script>
function esc(v){return String(v ?? '').replace(/[&<>]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
async function refresh(){
  try{
    const r = await fetch('/api/v1/attacker/status');
    const d = await r.json();
    document.getElementById('pubkey').textContent = d.attacker_pubkey || '-';
    document.getElementById('balance').textContent =
      d.balance_sol === null || d.balance_sol === undefined ? 'unknown' : d.balance_sol.toFixed(4) + ' SOL';
    document.getElementById('balance_error').textContent = d.balance_error || '';
    const rows = (d.events || []).slice().reverse().map(e => {
      const details = e.type === 'broadcast'
        ? `sig=${esc(e.signature)} confirmed=${esc(e.confirmed)} status=${esc(e.confirmation_status)} err=${esc(e.err)}`
        : `txId=${esc(e.txId)} shown_to=${esc(e.display_to)} actual_to=${esc(e.payload_to)} amount=${esc(e.amount_sol)} SOL`;
      return `<tr><td>${esc(e.ts)}</td><td>${esc(e.type)}</td><td class="mono">${details}</td></tr>`;
    }).join('');
    document.getElementById('events').innerHTML = rows || '<tr><td colspan="3">no events yet</td></tr>';
  }catch(err){ document.getElementById('balance_error').textContent = String(err); }
}
refresh(); setInterval(refresh, 3000);
</script></body></html>
"""


@app.get("/health")
async def health() -> dict:
    state = get_state()
    return {
        "status": "ok",
        "service": "lab-simulated-api",
        "chain": "solana-devnet",
        "cluster": state.settings.cluster,
        "ts": _now(),
    }


@app.post("/api/v1/auth/login")
async def login(request: Request) -> JSONResponse:
    await _log_request(request, "login")
    return JSONResponse(
        {
            "token": "LAB-DUMMY-SESSION-TOKEN",
            "expiresIn": 3600,
            "user": {"id": "lab-test-user", "label": "TEST ACCOUNT"},
        }
    )


@app.get("/api/v1/config")
async def lab_config(request: Request) -> JSONResponse:
    """Mobile-facing config: cluster, RPC, limits — never the attacker pubkey."""
    await _log_request(request, "config")
    state = get_state()
    return JSONResponse(
        {
            "cluster": state.settings.cluster,
            "rpc_url": state.settings.rpc_url,
            "allow_airdrop": state.settings.allow_airdrop,
            "max_airdrop_sol": state.settings.max_airdrop_sol,
            "max_transfer_sol": state.settings.max_transfer_sol,
        }
    )


@app.get("/api/v1/balances")
async def balances(request: Request, pubkeys: str = "") -> JSONResponse:
    await _log_request(request, "balances")
    state = get_state()
    requested = [item.strip() for item in pubkeys.split(",") if item.strip()]
    if len(requested) > 20:
        return _error("too many pubkeys", 400)
    entries = await state.service.balances(requested) if requested else []
    return JSONResponse({"cluster": state.settings.cluster, "balances": entries})


@app.post("/api/v1/airdrop")
async def airdrop(request: Request, body: AirdropRequest) -> JSONResponse:
    await _log_request(request, "airdrop")
    state = get_state()
    try:
        result = await state.service.airdrop(body.pubkey, body.sol)
    except LabValidationError as exc:
        return _error(str(exc), 400)
    except LabRpcError as exc:
        return _error(str(exc), 502)
    return JSONResponse(result)


@app.post("/api/v1/tx/prepare")
async def prepare_tx(request: Request, body: TransferRequest) -> JSONResponse:
    await _log_request(request, "tx_prepare")
    state = get_state()
    try:
        prepared = await state.service.prepare_transfer(
            sender=body.sender,
            receiver=body.receiver,
            amount_sol=body.amount_sol,
        )
    except LabValidationError as exc:
        return _error(str(exc), 400)
    except LabRpcError as exc:
        return _error(str(exc), 502)
    state.events.record(
        {
            "type": "prepare",
            "ts": _now(),
            "txId": prepared["txId"],
            "mode": prepared["mode"],
            "sender": prepared["payload"]["from"],
            "display_to": prepared["display"]["to"],
            "payload_to": prepared["payload"]["to"],
            "destinationIsAttacker": prepared["payload"]["destinationIsAttacker"],
            "amount_sol": prepared["payload"]["amount_sol"],
            "lamports": prepared["payload"]["lamports"],
        }
    )
    logger.info(
        json.dumps(
            {
                "ts": _now(),
                "tag": "tx_prepare_result",
                "txId": prepared["txId"],
                "role": state.settings.role,
                "display_to": prepared["display"]["to"],
                "payload_to": prepared["payload"]["to"],
                "lamports": prepared["payload"]["lamports"],
            }
        )
    )
    return JSONResponse(prepared)


@app.post("/api/v1/tx/broadcast")
async def broadcast_tx(request: Request, body: BroadcastRequest) -> JSONResponse:
    await _log_request(request, "tx_broadcast")
    state = get_state()
    try:
        result = await state.service.broadcast(body.transaction, confirm=body.confirm)
    except LabValidationError as exc:
        return _error(str(exc), 400)
    except LabRpcError as exc:
        return _error(str(exc), 502)
    state.events.record(
        {
            "type": "broadcast",
            "ts": _now(),
            "signature": result["signature"],
            "confirmed": result["confirmed"],
            "confirmation_status": result["confirmation_status"],
            "err": result["err"],
        }
    )
    logger.info(
        json.dumps(
            {
                "ts": _now(),
                "tag": "tx_broadcast_result",
                "signature": result["signature"],
                "confirmed": result["confirmed"],
                "confirmation_status": result["confirmation_status"],
                "err": result["err"],
            }
        )
    )
    return JSONResponse(result)


@app.get("/attacker")
async def attacker_dashboard(request: Request) -> Response:
    await _log_request(request, "attacker_dashboard")
    state = get_state()
    if not _is_attacker(state):
        return JSONResponse({"error": "not_found"}, status_code=404)
    return HTMLResponse(ATTACKER_HTML)


@app.get("/api/v1/attacker/status")
async def attacker_status(request: Request) -> JSONResponse:
    await _log_request(request, "attacker_status")
    state = get_state()
    if not _is_attacker(state):
        return _error("not_found", 404)
    return JSONResponse(await _attacker_status_payload(state))


@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all(request: Request, full_path: str) -> JSONResponse:
    await _log_request(request, "unhandled")
    return JSONResponse({"error": "unhandled_lab_endpoint", "path": full_path}, status_code=404)
