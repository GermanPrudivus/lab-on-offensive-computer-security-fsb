# Simulated wallet API (VPS)

Mock API for the lab. It logs every request from the test TERA wallet and
returns a prepared transaction whose shown `display` block does **not** match
the `payload` actually encoded for signing. Lab use only — no real chain, no real
funds. The paths/shapes are placeholders — we don't yet know TERA's real API.

## Run locally (foreground, for testing)
```bash
bash run.sh                 # creates .venv, installs deps, serves on :8000
```

## Run persistently on the VPS (start once, survives reboot + crashes)
**systemd (recommended):**
```bash
sudo bash deploy/install-service.sh    # enables + starts on boot, auto-restart
journalctl -u lab-simulated-api -f     # live logs
```
**Docker:**
```bash
docker compose -f deploy/docker-compose.yml up -d --build   # restart: unless-stopped
```
Then put Nginx (`nginx/wallet-api.conf`) in front and TLS-terminate with a cert
the test device trusts (see **Lab TLS** below).

## Endpoints (placeholders — match them to TERA's real API)
| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | liveness |
| `POST` | `/api/v1/auth/login` | accepts dummy creds, returns a dummy token |
| `GET\|POST` | `/api/v1/tx/prepare` | returns the misleading `prepared_tx.json` |
| `*` | any other path | logged as `unhandled` so you can discover real endpoints |

The exact paths/JSON shapes are guesses. During a live session the wallet hits
its real endpoints; those show up in `requests.log` tagged `unhandled`, and you
rename/add routes in `main.py` to match.

## The core of the experiment: `prepared_tx.json`
- `display` — the harmless description the confirmation screen is expected to show.
- `payload` — the transaction actually encoded for signing (the real effect).

The sample scenario is an EVM `transfer(address,uint256)`: `payload.to` is the
**token contract**, while the real recipient + amount are hidden in
`payload.data`. Shown: *0.01 TEST to your own account*; the bytes actually send
*9999 TEST to `0xdead…beef`*. `main.py` returns this file verbatim (it makes no
assumptions about the chain). Edit it between attempts — it is re-read per request
(no restart). Replace `payload`/shapes to match your target wallet; the attack
idea (shown ≠ signed) is unchanged.

Config via environment variables (sane defaults, no file needed): `HOST`, `PORT`
(read by `run.sh`), `PREPARED_TX`, `LOG_FILE` (read by `main.py`). `requests.log`
is one JSON object per line (dummy lab creds only).

## Lab TLS (for the HTTPS fallback)
SSL stripping (Phase 6) is expected to fail against HTTPS/HSTS/pinning. To still
test the signing-interface weakness over real HTTPS, generate a lab CA + server
cert and trust the CA on **your own** test device only:
```bash
bash deploy/gen-lab-cert.sh api.example-lab.test 203.0.113.10
```
Outputs `lab-tls/{lab-ca.pem,fullchain.pem,privkey.pem}` (git-ignored). This is
not a transport-security bypass — it works solely because you installed the CA
on a device you control. Record that distinction in the evidence log.

## Test client (watch a transaction without the phone)
`client.py` stands in for the wallet so you don't need the real device. Start the
server, then run it:
```bash
bash run.sh         # terminal 1: start the API
python3 client.py   # terminal 2: acts as the wallet, prints the flow
```
It calls health → login → tx/prepare and prints what the screen *would* show vs
what is actually signed. Stdlib only (no extra deps). `--url https://…` points it
at the live server instead of localhost.

## Tests
```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
```
They assert the key invariant (shown `display` ≠ signed `payload`) and the
request surface (health, login, tx/prepare, catch-all). `tests/test_api.py`.
