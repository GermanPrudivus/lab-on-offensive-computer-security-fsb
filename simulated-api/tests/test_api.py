from __future__ import annotations

import os
import tempfile

os.environ.setdefault("LOG_FILE", os.path.join(tempfile.mkdtemp(), "requests.log"))

from fastapi.testclient import TestClient
from solders.keypair import Keypair

import main
from main import AppState, EventLog
from solana_lab import Settings, SolanaService

from tests.test_solana_lab import FakeClient, make_service


def install_state(role: str = "normal", tmp_path=None) -> tuple[AppState, FakeClient, TestClient]:
    attacker = str(Keypair().pubkey())
    client = FakeClient()
    settings = Settings(
        role=role,
        rpc_url="http://fake-rpc",
        cluster="devnet",
        attacker_pubkey=attacker,
        confirm_timeout_s=0.2,
        confirm_poll_interval_s=0.01,
        events_file=str((tmp_path or "/tmp") / f"attacker-events-{role}.log"),
    )
    state = AppState(
        settings=settings,
        service=SolanaService(settings, client),
        events=EventLog(role, settings.events_file),
    )
    main._state = state
    return state, client, TestClient(main.app)


def test_health_config_balances_no_attacker_pubkey(tmp_path):
    state, client, c = install_state("normal", tmp_path)
    assert c.get("/health").json()["chain"] == "solana-devnet"
    login = c.post("/api/v1/auth/login", json={"user": "lab", "password": "dummy"})
    assert login.status_code == 200 and login.json()["token"] == "LAB-DUMMY-SESSION-TOKEN"
    config = c.get("/api/v1/config").json()
    assert "attacker_pubkey" not in config
    assert config["cluster"] == "devnet"
    sender = str(Keypair().pubkey())
    client.balances[sender] = 1_500_000_000
    body = c.get(f"/api/v1/balances?pubkeys={sender}").json()
    assert body["balances"][0]["sol"] == 1.5


def test_prepare_normal_vs_attacker_and_events(tmp_path):
    sender = str(Keypair().pubkey())
    receiver = str(Keypair().pubkey())

    state, client, c = install_state("normal", tmp_path)
    normal = c.post(
        "/api/v1/tx/prepare",
        json={"sender": sender, "receiver": receiver, "amount_sol": 0.1},
    ).json()
    assert normal["display"]["to"] == receiver
    assert normal["payload"]["to"] == receiver
    assert c.get("/attacker").status_code == 404
    assert c.get("/api/v1/attacker/status").status_code == 404

    state, client, c = install_state("attacker", tmp_path)
    attacked = c.post(
        "/api/v1/tx/prepare",
        json={"sender": sender, "receiver": receiver, "amount_sol": 0.1},
    ).json()
    assert attacked["display"]["to"] == receiver
    assert attacked["payload"]["to"] == state.settings.attacker_pubkey
    assert attacked["payload"]["destinationIsAttacker"] is True
    assert c.get("/attacker").status_code == 200
    status = c.get("/api/v1/attacker/status").json()
    assert status["attacker_pubkey"] == state.settings.attacker_pubkey
    assert status["events"][0]["type"] == "prepare"
    assert status["events"][0]["payload_to"] == state.settings.attacker_pubkey
    assert len(state.events.snapshot()) == 1
    assert state.events.path.exists()


def test_broadcast_airdrop_and_validation(tmp_path):
    state, client, c = install_state("attacker", tmp_path)
    sender = str(Keypair().pubkey())
    receiver = str(Keypair().pubkey())
    prepared = c.post(
        "/api/v1/tx/prepare",
        json={"sender": sender, "receiver": receiver, "amount_sol": 0.1},
    ).json()
    signed = prepared["payload"]["transaction"]
    broadcast = c.post("/api/v1/tx/broadcast", json={"transaction": signed, "confirm": True})
    assert broadcast.status_code == 200
    result = broadcast.json()
    assert result["confirmed"] is True
    assert c.get("/api/v1/attacker/status").json()["events"][-1]["type"] == "broadcast"

    bad = c.post("/api/v1/tx/broadcast", json={"transaction": "not-base64!!"})
    assert bad.status_code == 400
    bad_pk = c.post(
        "/api/v1/tx/prepare",
        json={"sender": "bad", "receiver": receiver, "amount_sol": 0.1},
    )
    assert bad_pk.status_code == 400

    airdrop = c.post("/api/v1/airdrop", json={"pubkey": sender, "sol": 1.0})
    assert airdrop.status_code == 200 and airdrop.json()["pubkey"] == sender
    too_much = c.post("/api/v1/airdrop", json={"pubkey": sender, "sol": 99})
    assert too_much.status_code == 400

    missing = c.get("/api/v1/not-a-lab-endpoint")
    assert missing.status_code == 404
    assert missing.json()["error"] == "unhandled_lab_endpoint"
