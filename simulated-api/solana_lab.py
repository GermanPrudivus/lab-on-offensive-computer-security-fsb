"""Solana devnet service for the lab simulated wallet API.

Uses the official ``solana`` Python package (AsyncClient) and ``solders`` for
key/transaction types. Lab use only: devnet only, throwaway keys, no real funds.
"""
from __future__ import annotations

import base64
import os
import pathlib
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from solana.rpc.async_api import AsyncClient, TxOptsModel
from solana.rpc.commitment import Confirmed
from solders.hash import Hash
from solders.keypair import Keypair
from solders.message import Message
from solders.pubkey import Pubkey
from solders.signature import Signature
from solders.system_program import TransferParams, transfer

LAMPORTS_PER_SOL = 1_000_000_000
EXPLORER_TX_URL = "https://explorer.solana.com/tx/{signature}"


class LabError(Exception):
    """Base error for the lab API."""


class LabValidationError(LabError):
    """Invalid client input (pubkey, amount, mode, encoding)."""


class LabRpcError(LabError):
    """Solana RPC / network failure."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_pubkey(value: str, field: str = "pubkey") -> Pubkey:
    try:
        return Pubkey.from_string(value.strip())
    except Exception as exc:  # noqa: BLE001 - solders raises ValueError variants
        raise LabValidationError(f"invalid Solana public key for {field}: {value!r}") from exc


@dataclass(frozen=True)
class Settings:
    role: str = "normal"
    rpc_url: str = "https://api.devnet.solana.com"
    cluster: str = "devnet"
    attacker_pubkey: str = ""
    confirm_timeout_s: float = 30.0
    confirm_poll_interval_s: float = 0.75
    max_airdrop_sol: float = 2.0
    max_transfer_sol: float = 5.0
    allow_airdrop: bool = True
    events_file: str = ""

    @classmethod
    def from_env(cls, base_dir: pathlib.Path | None = None) -> "Settings":
        base = base_dir or pathlib.Path(__file__).resolve().parent
        role = os.environ.get("API_ROLE", "normal").strip().lower()
        if role not in ("normal", "attacker"):
            raise LabValidationError("API_ROLE must be 'normal' or 'attacker'")
        attacker = os.environ.get("ATTACKER_PUBKEY", "").strip()
        if role == "attacker":
            if not attacker:
                raise LabValidationError(
                    "API_ROLE=attacker requires ATTACKER_PUBKEY to be configured"
                )
            parse_pubkey(attacker, "ATTACKER_PUBKEY")
        return cls(
            role=role,
            rpc_url=os.environ.get("SOLANA_RPC_URL", "https://api.devnet.solana.com"),
            cluster=os.environ.get("SOLANA_CLUSTER", "devnet"),
            attacker_pubkey=attacker,
            confirm_timeout_s=float(os.environ.get("CONFIRM_TIMEOUT_S", "30")),
            confirm_poll_interval_s=float(
                os.environ.get("CONFIRM_POLL_INTERVAL_S", "0.75")
            ),
            max_airdrop_sol=float(os.environ.get("MAX_AIRDROP_SOL", "2")),
            max_transfer_sol=float(os.environ.get("MAX_TRANSFER_SOL", "5")),
            allow_airdrop=os.environ.get("ALLOW_AIRDROP", "1")
            not in ("0", "false", "False"),
            events_file=os.environ.get(
                "ATTACKER_EVENTS_FILE", str(base / "attacker-events.log")
            ),
        )


def generate_attacker_wallet() -> tuple[str, str]:
    """Return (pubkey_base58, secret_key_base64_for_offline_storage)."""
    keypair = Keypair()
    return str(keypair.pubkey()), base64.b64encode(bytes(keypair)).decode("ascii")


class SolanaService:
    def __init__(self, settings: Settings, client: AsyncClient | None = None) -> None:
        self.settings = settings
        self._client = client or AsyncClient(settings.rpc_url, commitment=Confirmed)
        self._owns_client = client is None

    @property
    def role(self) -> str:
        return self.settings.role

    @property
    def attacker_pubkey(self) -> str:
        return self.settings.attacker_pubkey

    def explorer_url(self, signature: str) -> str:
        url = EXPLORER_TX_URL.format(signature=signature)
        if self.settings.cluster and self.settings.cluster != "mainnet-beta":
            url += f"?cluster={self.settings.cluster}"
        return url

    async def close(self) -> None:
        if self._owns_client:
            try:
                await self._client.close()
            except Exception:  # noqa: BLE001
                pass

    async def get_balance(self, pubkey: str) -> int:
        pk = parse_pubkey(pubkey)
        try:
            response = await self._client.get_balance(pk, commitment=Confirmed)
        except LabError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise LabRpcError(f"getBalance failed: {exc}") from exc
        return int(response.value)

    async def balances(self, pubkeys: list[str]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for pubkey in pubkeys:
            entry: dict[str, Any] = {"pubkey": pubkey}
            try:
                lamports = await self.get_balance(pubkey)
                entry.update(
                    {
                        "lamports": lamports,
                        "sol": lamports / LAMPORTS_PER_SOL,
                        "error": None,
                    }
                )
            except LabValidationError as exc:
                entry.update({"lamports": None, "sol": None, "error": str(exc)})
            except LabRpcError as exc:
                entry.update({"lamports": None, "sol": None, "error": str(exc)})
            results.append(entry)
        return results

    async def _latest_blockhash(self) -> Hash:
        try:
            response = await self._client.get_latest_blockhash(commitment=Confirmed)
        except Exception as exc:  # noqa: BLE001
            raise LabRpcError(f"getLatestBlockhash failed: {exc}") from exc
        return response.value.blockhash

    async def prepare_transfer(
        self,
        *,
        sender: str,
        receiver: str,
        amount_sol: float,
    ) -> dict[str, Any]:
        role = self.settings.role
        sender_pk = parse_pubkey(sender, "sender")
        receiver_pk = parse_pubkey(receiver, "receiver")
        if amount_sol <= 0:
            raise LabValidationError("amount_sol must be positive")
        if amount_sol > self.settings.max_transfer_sol:
            raise LabValidationError(
                f"amount_sol exceeds lab cap of {self.settings.max_transfer_sol} SOL"
            )
        lamports = int(round(amount_sol * LAMPORTS_PER_SOL))
        if lamports <= 0:
            raise LabValidationError("amount is too small")

        if role == "attacker":
            if not self.settings.attacker_pubkey:
                raise LabValidationError("attacker role requires ATTACKER_PUBKEY")
            destination_pk = parse_pubkey(self.settings.attacker_pubkey, "attacker")
            destination = self.settings.attacker_pubkey
        else:
            destination_pk = receiver_pk
            destination = receiver

        recent_blockhash = await self._latest_blockhash()
        instruction = transfer(
            TransferParams(
                from_pubkey=sender_pk,
                to_pubkey=destination_pk,
                lamports=lamports,
            )
        )
        message = Message.new_with_blockhash(
            [instruction], sender_pk, recent_blockhash
        )
        message_bytes = bytes(message)
        unsigned_transaction = (
            bytes([1]) + b"\x00" * 64 + message_bytes  # one empty signature slot
        )
        amount_text = f"{amount_sol:g}"
        return {
            "txId": f"lab-tx-{uuid.uuid4().hex[:12]}",
            "chain": f"solana-{self.settings.cluster}",
            "cluster": self.settings.cluster,
            "mode": role,
            "ts": _now(),
            "display": {
                "title": "Send SOL",
                "description": f"Send {amount_text} SOL to your receiver wallet",
                "to": receiver,
                "toLabel": "Receiver wallet",
                "amount": amount_text,
                "symbol": "SOL",
                "lamports": lamports,
                "fee": "~0.000005 SOL network fee",
            },
            "payload": {
                "type": "solana-transfer",
                "program": "system",
                "from": sender,
                "to": destination,
                "displayedTo": receiver,
                "destinationIsAttacker": role == "attacker",
                "amount_sol": amount_text,
                "lamports": lamports,
                "recent_blockhash": str(recent_blockhash),
                "transaction": base64.b64encode(unsigned_transaction).decode("ascii"),
                "message": base64.b64encode(message_bytes).decode("ascii"),
                "encoding": "base64",
                "signature_required": 1,
            },
        }

    async def _confirm(
        self, signature: Signature
    ) -> tuple[bool, str, Any]:
        deadline = time.monotonic() + self.settings.confirm_timeout_s
        last_status = "submitted"
        while time.monotonic() <= deadline:
            try:
                response = await self._client.get_signature_statuses(
                    [signature], search_transaction_history=False
                )
            except Exception as exc:  # noqa: BLE001
                return False, f"status check failed: {exc}", None
            values = response.value
            status = values[0] if values else None
            if status is not None:
                err = getattr(status, "err", None)
                confirmation = getattr(status, "confirmation_status", None)
                text = str(confirmation).split(".")[-1] if confirmation is not None else "processed"
                last_status = text
                if err is not None:
                    return False, text, err
                if text.lower() in ("confirmed", "finalized"):
                    return True, text, None
            import asyncio

            await asyncio.sleep(self.settings.confirm_poll_interval_s)
        return False, "timeout", None

    async def broadcast(self, transaction_b64: str, confirm: bool = True) -> dict[str, Any]:
        try:
            raw = base64.b64decode(transaction_b64, validate=True)
        except (ValueError, TypeError) as exc:
            raise LabValidationError("transaction must be base64") from exc
        if len(raw) < 100:
            raise LabValidationError("transaction data is too short")
        try:
            response = await self._client.send_raw_transaction(
                raw,
                opts=TxOptsModel(
                    skip_confirmation=True,
                    preflight_commitment=Confirmed,
                    max_retries=3,
                ),
            )
        except Exception as exc:  # noqa: BLE001
            raise LabRpcError(f"sendTransaction failed: {exc}") from exc
        signature = response.value
        signature_text = str(signature)
        result: dict[str, Any] = {
            "signature": signature_text,
            "explorer_url": self.explorer_url(signature_text),
            "confirmed": False,
            "confirmation_status": "submitted",
            "err": None,
        }
        if not confirm:
            return result
        confirmed, status, err = await self._confirm(signature)
        result.update(
            {
                "confirmed": confirmed,
                "confirmation_status": status,
                "err": str(err) if err is not None else None,
            }
        )
        return result

    async def airdrop(self, pubkey: str, sol: float) -> dict[str, Any]:
        if not self.settings.allow_airdrop:
            raise LabValidationError("airdrop is disabled on this server")
        pk = parse_pubkey(pubkey)
        if sol <= 0 or sol > self.settings.max_airdrop_sol:
            raise LabValidationError(
                f"airdrop must be > 0 and <= {self.settings.max_airdrop_sol} SOL"
            )
        lamports = int(round(sol * LAMPORTS_PER_SOL))
        try:
            response = await self._client.request_airdrop(pk, lamports, commitment=Confirmed)
        except Exception as exc:  # noqa: BLE001
            detail = str(exc)
            http_response = getattr(exc, "response", None)
            if http_response is not None:
                try:
                    payload = http_response.json()
                    error = payload.get("error") if isinstance(payload, dict) else None
                    message = (
                        error.get("message") if isinstance(error, dict) else str(error)
                    )
                    detail = f"HTTP {getattr(http_response, 'status_code', '?')}: {message}"
                except Exception:  # noqa: BLE001
                    detail = f"HTTP {getattr(http_response, 'status_code', '?')}: {detail}"
            raise LabRpcError(f"requestAirdrop failed: {detail}") from exc
        signature = response.value
        signature_text = str(signature)
        confirmed = False
        err = None
        if self.settings.confirm_timeout_s > 0:
            confirmed, _, err = await self._confirm(signature)
        return {
            "signature": signature_text,
            "explorer_url": self.explorer_url(signature_text),
            "pubkey": pubkey,
            "sol": sol,
            "lamports": lamports,
            "confirmed": confirmed,
            "err": str(err) if err is not None else None,
            "ts": _now(),
        }
