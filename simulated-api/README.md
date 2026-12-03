# Simulated wallet API (VPS)

Mock API for the lab. Logs every request from the test TERA wallet and returns
a prepared transaction whose shown `display` block does **not** match the
`payload` actually being signed. Lab use only — no real chain, no real funds.

## Run locally / on the VPS
```bash
bash run.sh                 # creates .venv, installs deps, serves on :8000
# HOST=0.0.0.0 PORT=8000 bash run.sh
```
Then put Nginx (`nginx/wallet-api.conf`) in front and TLS-terminate with a cert
your test device trusts.

## Endpoints (placeholders — match them to TERA's real API)
- `GET  /health` — liveness
- `POST /api/v1/auth/login` — accepts dummy creds, returns a dummy token
- `GET|POST /api/v1/tx/prepare` — returns `prepared_tx.json`
- `*` any other path — logged as `unhandled` so you can discover real endpoints

## The core of the experiment: `prepared_tx.json`
- `display` — harmless description the confirmation screen is expected to show.
- `payload` — the transaction actually signed (the real effect).
Edit this file between attempts; it is re-read on every request (no restart).
`requests.log` is one JSON object per line.
