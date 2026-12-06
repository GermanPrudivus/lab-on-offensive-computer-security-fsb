# lab-on-offensive-computer-security-fsb
Project for the Lab on Offensive Computer Security course created by FSB (group 35).

> Authorized laboratory exercise only: a controlled MITM scenario against our
> own test **TERA** wallet, on our own test devices, on an isolated network,
> with dummy credentials. Not for use against anyone else's device or network.

## Layout
- [`SPEC.md`](SPEC.md) — agreed requirements for network pinning, discovery, supervision, packet-based observation, and restoration.
- [`documented-attack-setup-and-execution.md`](documented-attack-setup-and-execution.md) — the 7-phase plan.
- [`simulated-api/`](simulated-api/) — Python/FastAPI mock API for the lab VPS. Logs
  requests and returns a transaction whose displayed description differs from
  its actual effect (the signing-interface weakness). See `simulated-api/README.md`.
- [`attacker/`](attacker/) — Kali-side attack program. One entry point:
  [`attacker/attack`](attacker/attack), implementation in
  [`attacker/attack/`](attacker/attack/). No config files; defaults in
  `attack/config.py` and optional `attacker/.env`.
- [`evidence/ACCEPTANCE.md`](evidence/ACCEPTANCE.md) — acceptance record; not run yet.

## Quick start
1. VPS: `cd simulated-api && bash run.sh`, then Nginx + lab TLS cert.
2. Kali:
   ```bash
   cd attacker
   cp .env.example .env             # optional: ATTACK_DOMAIN, ATTACK_VPS_IP, ATTACK_STATE_DIR
   python3 attack network            # auto-detected interface IP/MAC/gateway
   python3 attack discover           # read-only: all devices on the local subnet
   sudo python3 attack fingerprint --authorized   # optional nmap hints
   sudo python3 attack check         # read-only lifecycle check
   sudo python3 attack run --authorized   # poison/DNS-spoof all found devices
   ```
   The attack auto-detects the internet-facing interface and local subnet,
   discovers all devices there, applies and journals forwarding/NAT, supervises
   a multi-target ARP/DNS worker, and restores on Ctrl+C/SIGTERM. `SIGHUP`
   re-arms an exhausted attack.
   Tests: `python3 -m unittest discover -s tests -t .`
3. Phone: run the test wallet flow; check `simulated-api/requests.log` and the
   confirmation screen; compare signed `payload` vs shown `display`. Only
   devices that actually use the spoofed API domain are affected.
4. Stop explicitly. Confirm `status.json` / `change-journal.json` restoration
   items in the state dir. A hard crash may need `sudo python3 attack restore`.

Service installation is `sudo python3 attack service install --authorized`.
