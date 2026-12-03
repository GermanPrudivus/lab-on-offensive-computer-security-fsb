# lab-on-offensive-computer-security-fsb
Project for the Lab on Offensive Computer Security course created by FSB (group 35).

> Authorized laboratory exercise only: a controlled MITM scenario against our
> own test **TERA** wallet, on our own test device, on an isolated network,
> with dummy credentials. Not for use against anyone else's device or network.

## Layout
- [`documented-attack-setup-and-execution.md`](documented-attack-setup-and-execution.md) — the 7-phase plan.
- [`simulated-api/`](simulated-api/) — Python/FastAPI mock API for the lab VPS. Logs
  requests and returns a transaction whose displayed description differs from
  its actual effect (the signing-interface weakness). See `simulated-api/README.md`.
- [`attacker/`](attacker/) — Kali-side tooling: `mitm.py` (scapy ARP+DNS spoof in one
  process), NAT/forwarding and cleanup scripts. See `attacker/README.md`.
- [`evidence/`](evidence/) — `TEMPLATE.md` for recording per-phase outcomes and artifacts.

## Quick start
1. VPS: `cd simulated-api && bash run.sh`, then Nginx + lab TLS cert.
2. Kali: `cd attacker && cp lab.env.example lab.env` (fill in), `source lab.env`,
   `sudo -E bash 01_forward_nat.sh`, then `sudo -E bash 02_run_mitm.sh`.
3. Phone: run the test wallet flow; check `simulated-api/requests.log` and the
   confirmation screen; compare signed `payload` vs shown `display`.
4. Cleanup: `sudo -E bash attacker/90_cleanup.sh`.
