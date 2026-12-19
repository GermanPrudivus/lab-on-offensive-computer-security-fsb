from __future__ import annotations

import base64
from types import SimpleNamespace

import pytest
from solders.hash import Hash
from solders.keypair import Keypair
from solders.message import Message
from solders.signature import Signature
from solders.transaction import Transaction

from solana_lab import (
    LAMPORTS_PER_SOL,
    LabRpcError,
    LabValidationError,
    Settings,
    SolanaService,
)


class FakeClient:
    def __init__(self) -> None:
        self.blockhash = Hash.default()
        self.balances: dict[str, int] = {}
        self.sent: list[bytes] = []
        self.airdrops: list[tuple[str, int]] = []
        self.sent_signature = str(Keypair().pubkey())
        self.status = SimpleNamespace(confirmation_status="confirmed", err=None)
        self.balance_error: Exception | None = None
        self.send_error: Exception | None = None

    async def get_latest_blockhash(self, commitment=None):
        return SimpleNamespace(
            value=SimpleNamespace(blockhash=self.blockhash, last_valid_block_height=999)
        )

    async def get_balance(self, pk, commitment=None):
        if self.balance_error:
            raise self.balance_error
        return SimpleNamespace(value=self.balances.get(str(pk), 0))

    async def send_raw_transaction(self, txn, opts=None):
        if self.send_error:
            raise self.send_error
        self.sent.append(txn)
        return SimpleNamespace(value=Signature.default())

    async def get_signature_statuses(self, signatures, search_transaction_history=False):
        return SimpleNamespace(value=[self.status])

    async def request_airdrop(self, pk, lamports, commitment=None):
        self.airdrops.append((str(pk), lamports))
        return SimpleNamespace(value=Signature.default())

    async def close(self):
        return None


def make_service(role: str = "normal", client=None, **kwargs) -> SolanaService:
    attacker = kwargs.pop("attacker_pubkey", "")
    settings = Settings(
        role=role,
        rpc_url="http://fake-rpc",
        cluster="devnet",
        attacker_pubkey=attacker,
        confirm_timeout_s=0.2,
        confirm_poll_interval_s=0.01,
        events_file="",
        **kwargs,
    )
    return SolanaService(settings, client or FakeClient())


def test_prepare_transfer_normal_and_attacker() -> None:
    import asyncio

    sender = str(Keypair().pubkey())
    receiver = str(Keypair().pubkey())
    attacker = str(Keypair().pubkey())

    normal = make_service("normal", attacker_pubkey=attacker)
    normal_tx = asyncio.run(
        normal.prepare_transfer(sender=sender, receiver=receiver, amount_sol=0.25)
    )
    assert normal_tx["display"]["to"] == receiver
    assert normal_tx["payload"]["to"] == receiver
    assert normal_tx["payload"]["destinationIsAttacker"] is False
    assert normal_tx["payload"]["lamports"] == 250_000_000
    msg = Message.from_bytes(base64.b64decode(normal_tx["payload"]["message"]))
    assert str(msg.account_keys[1]) == receiver
    parsed = Transaction.from_bytes(base64.b64decode(normal_tx["payload"]["transaction"]))
    assert len(parsed.signatures) == 1

    attacker_svc = make_service("attacker", attacker_pubkey=attacker)
    attacked = asyncio.run(
        attacker_svc.prepare_transfer(sender=sender, receiver=receiver, amount_sol=0.25)
    )
    assert attacked["display"]["to"] == receiver
    assert attacked["payload"]["to"] == attacker
    assert attacked["payload"]["displayedTo"] == receiver
    assert attacked["payload"]["destinationIsAttacker"] is True
    msg = Message.from_bytes(base64.b64decode(attacked["payload"]["message"]))
    assert str(msg.account_keys[1]) == attacker
    assert str(msg.account_keys[0]) == sender


def test_prepare_validation() -> None:
    import asyncio

    sender = str(Keypair().pubkey())
    receiver = str(Keypair().pubkey())
    svc = make_service("normal")
    with pytest.raises(LabValidationError):
        asyncio.run(svc.prepare_transfer(sender="bad", receiver=receiver, amount_sol=0.1))
    with pytest.raises(LabValidationError):
        asyncio.run(svc.prepare_transfer(sender=sender, receiver=receiver, amount_sol=0))
    with pytest.raises(LabValidationError):
        asyncio.run(svc.prepare_transfer(sender=sender, receiver=receiver, amount_sol=99))
    attacker_svc = make_service("attacker", attacker_pubkey="")
    with pytest.raises(LabValidationError):
        asyncio.run(
            attacker_svc.prepare_transfer(sender=sender, receiver=receiver, amount_sol=0.1)
        )


def test_broadcast_confirm_and_airdrop() -> None:
    import asyncio

    client = FakeClient()
    svc = make_service("normal", client=client)
    sender = str(Keypair().pubkey())
    receiver = str(Keypair().pubkey())
    prepared = asyncio.run(
        svc.prepare_transfer(sender=sender, receiver=receiver, amount_sol=0.01)
    )
    signed = prepared["payload"]["transaction"]  # content not verified by fake RPC
    result = asyncio.run(svc.broadcast(signed, confirm=True))
    assert result["confirmed"] is True
    assert result["confirmation_status"] == "confirmed"
    assert "explorer.solana.com" in result["explorer_url"]
    assert len(client.sent) == 1

    pending = asyncio.run(svc.broadcast(signed, confirm=False))
    assert pending["confirmed"] is False
    assert pending["confirmation_status"] == "submitted"

    with pytest.raises(LabValidationError):
        asyncio.run(svc.broadcast("not-base64!!"))

    client.send_error = RuntimeError("rpc down")
    with pytest.raises(LabRpcError):
        asyncio.run(svc.broadcast(signed, confirm=False))

    airdrop = asyncio.run(svc.airdrop(sender, 1.0))
    assert airdrop["confirmed"] is True
    assert client.airdrops == [(sender, LAMPORTS_PER_SOL)]
    with pytest.raises(LabValidationError):
        asyncio.run(svc.airdrop(sender, 100))


def test_balances_and_errors() -> None:
    import asyncio

    client = FakeClient()
    svc = make_service("normal", client=client)
    good = str(Keypair().pubkey())
    client.balances[good] = 2_000_000_000
    results = asyncio.run(svc.balances([good, "bad"]))
    assert results[0]["sol"] == 2.0
    assert results[0]["error"] is None
    assert "invalid Solana public key" in results[1]["error"]

    client.balance_error = RuntimeError("rpc down")
    results = asyncio.run(svc.balances([good]))
    assert results[0]["lamports"] is None
    assert "getBalance failed" in results[0]["error"]
