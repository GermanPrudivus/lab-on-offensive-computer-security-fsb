# Simulated wallet API — Solana devnet (lab)

FastAPI wallet backend for the Solana wallet lab (FSB group 35). One codebase,
two deployments selected by `API_ROLE`:

| `API_ROLE` | Deployment | Behavior |
| --- | --- | --- |
| `normal` | VPS (`https://api-lab.tera-finance.io`, real Let's Encrypt cert behind Nginx) | `/tx/prepare` builds a real Solana devnet transfer to the **receiver**; `display` matches. No attacker routes/pubkey exposed. |
| `attacker` | Kali (`https://<kali-ip>:443`, direct uvicorn TLS with self-signed cert behind the SSL-strip proxy) | `/tx/prepare` builds a real transfer to the **attacker** while `display` shows the receiver. Exposes `/attacker` + `/api/v1/attacker/status`. |

Lab/devnet only: no real funds. Sender/Receiver keys stay on the phone; the
phone signs the transaction, this API only builds and broadcasts it. The
attacker wallet is identified by `ATTACKER_PUBKEY` (shared env value on both
copies; the seed is not needed server-side and stays offline/attacker host).

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | liveness |
| `POST` | `/api/v1/auth/login` | dummy lab login token |
| `GET` | `/api/v1/config` | cluster, RPC URL, limits — **never** attacker pubkey |
| `GET` | `/api/v1/balances?pubkeys=a,b` | live devnet balances via RPC |
| `POST` | `/api/v1/airdrop` | devnet faucet helper `{pubkey, sol}` (capped) |
| `POST` | `/api/v1/tx/prepare` | `{sender, receiver, amount_sol}` → real transaction + misleading `display`/`payload` |
| `POST` | `/api/v1/tx/broadcast` | `{transaction: "<signed base64>", confirm: true}` |
| `GET` | `/attacker` | attacker copy only: operator HTML dashboard |
| `GET` | `/api/v1/attacker/status` | attacker copy only: attacker pubkey, live RPC balance, events |

Normal copy returns 404 for `/attacker` and `/api/v1/attacker/status`.
`/tx/prepare` returns both `payload.message` (base64 legacy message the mobile
wallet signs) and `payload.transaction` (base64 unsigned legacy transaction with
one zero signature placeholder), plus `display` and decoded `payload` fields.
Attacker events are kept in memory and appended to `ATTACKER_EVENTS_FILE`
(default `attacker-events.log`, git-ignored); attacker balance is always read
live from devnet RPC.

## Local run

```bash
cd simulated-api
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # set API_ROLE, ATTACKER_PUBKEY
bash run.sh                 # http://0.0.0.0:8000
```

Generate the attacker devnet wallet once:

```bash
.venv/bin/python scripts/generate_attacker_wallet.py
# prints ATTACKER_PUBKEY=... and writes git-ignored attacker-wallet.json (chmod 600)
```

Put the printed `ATTACKER_PUBKEY` into both deployment `.env` files.
Sender funding: the mobile app calls `/api/v1/airdrop` (devnet faucet, capped by
`MAX_AIRDROP_SOL`); sender needs SOL for amount + ~0.000005 SOL fee.

> **Devnet faucet note:** the public devnet RPC `requestAirdrop` endpoint may be
> closed/rate-limited (`The RPC faucet is closed on this cluster`). If `/airdrop`
> returns 502, fund the sender pubkey manually at https://faucet.solana.com
> (devnet) and retry; the rest of the flow is unchanged.


## Normal VPS deployment (real TLS)

Prerequisites: DNS A record `api-lab.tera-finance.io` → VPS (set TTL 30–60s
for the demo and clear the phone DNS cache before the attack), ports 80/443
publicly reachable. HTTP :80 uses a 308 redirect to HTTPS (preserves POST).

```bash
cp .env.example .env && nano .env      # API_ROLE=normal, ATTACKER_PUBKEY=...
sudo bash deploy/setup-normal-vps.sh   # installs nginx/certbot, obtains Let's Encrypt cert, starts systemd
```

- Nginx :80 redirects to https://api-lab.tera-finance.io (:443 with
  `/etc/letsencrypt/live/api-lab.tera-finance.io/{fullchain,privkey}.pem`),
  proxies to uvicorn on 127.0.0.1:8000.
- `deploy/install-service.sh` runs the systemd unit `lab-simulated-api`
  (`API_ROLE=normal`).
- Docker alternative: `docker compose -f deploy/docker-compose.yml up -d --build`.

## Attacker copy on Kali (self-signed, behind strip proxy)

```bash
cp .env.example .env && nano .env      # API_ROLE=attacker, ATTACKER_PUBKEY=...
sudo bash deploy/run-attacker-api.sh
```

- Generates a self-signed cert for `api-lab.tera-finance.io` under
  `simulated-api/certs/` (git-ignored) and runs uvicorn direct HTTPS on :443.
- The phone never trusts this cert. The attack program's strip proxy (iptables
  :80 → :10000) fetches this upstream over TLS with `verify_upstream=False` and
  serves stripped plain HTTP to the phone.
- Operator view: `https://<kali-ip>/attacker` (accept the self-signed warning or
  `curl -k https://127.0.0.1/api/v1/attacker/status`).

## Tests

```bash
.venv/bin/python -m pytest -q
```

Uses mocked RPC (no devnet network required) for transaction construction,
signed/broadcast flow, roles, balances/airdrop, events/dashboard, validation.
Unit tests cover `SolanaService` + all API endpoints.

## Lab limitations

- Devnet only; faucet rate limits apply.
- Do not expose real keys, seeds, or funds; `attacker-wallet.json`, `.env`,
  `certs/`, event logs are git-ignored.
- Attacker events only cover this API process run + its append-only log; no
  database.
