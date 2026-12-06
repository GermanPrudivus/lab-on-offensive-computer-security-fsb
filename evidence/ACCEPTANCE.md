# Acceptance demonstration record

Status: **NOT RUN.** The implementation and tests are complete, but the
ten-minute owned-device demonstration in `SPEC.md` §7 has not been performed.
Do not claim acceptance from configuration, unit tests, readiness, or mock-API
responses.

## Environment

| Field | Value |
| --- | --- |
| Date / operator | _not recorded_ |
| Discovered target set (IP + MAC) | _not recorded_ |
| Pinned interface / prefix / subnet / gateway | _not recorded_ |
| Gateway MAC (from ARP/neighbor table) | _not recorded_ |
| Host pre-attack `net.ipv4.ip_forward` | _not recorded_ |
| Pre-attack NAT/redirect rules | _not recorded_ |
| Test traffic source (app/flow) | _not recorded_ |
| Session id / state dir | _not recorded_ |

## Demonstration checklist (SPEC.md §7)

| # | Step | Required evidence | Outcome |
| --- | --- | --- | --- |
| 1 | Record pinned network, auto-discovered target set, original host settings, traffic source | Completed environment table; `attack --preview` output; `status.json` pre-attack values | Blocked: not run |
| 2 | Ten-minute attack run with known target traffic and ordinary ARP refresh | Terminal log, observation-correlated forwarding evidence, idle periods reported separately | Blocked: not run |
| 3 | Target disconnect/reconnect or IP/MAC reassignment while running | Terminal log showing Waiting, target add/remove/address update, resumption, worker replacement without overlap | Blocked: not run |
| 4 | Controlled worker failure with bounded recovery, no overlapping workers | Terminal log showing Degraded, recovery attempt count, worker replacement | Blocked: not run |
| 5 | Explicit stop, before/after settings comparison, attack workers and rules gone | `status.json`, `change-journal.json`, post-stop rule/sysctl output | Blocked: not run |
| 6 | Phone ARP restoration marked honestly | `Unverified` phone-cache status plus separately observed connectivity | Blocked: not run |

## Evidence to attach

- [ ] Terminal logs (timestamped run id) covering steps 2–5.
- [ ] `status.json` and `change-journal.json` from the attack state dir.
- [ ] `attack --preview` output (target IP/MAC set) before and during the run.
- [ ] Optional packet capture / screenshots (packet bodies and credentials must
  not be published).
- [ ] Pre/post `sysctl net.ipv4.ip_forward` and `iptables -t nat -S` comparison.
- [ ] Phone wallet confirmation screenshot and the prepared-transaction
  `display` vs `payload` comparison (only if the wallet flow reaches the
  simulated API; otherwise record the blocked outcome).

## Known unverified claims

- No SSL-strip result; an HTTPS-enforcing wallet is expected to reject the
  substituted API connection.
- No valid wallet-signing demonstration; the signing-interface hypothesis is
  untested on the device.
- Phone ARP cache contents are not inspectable from the host, so exact phone
  restoration remains `Unverified`.
- IPv4 only; no IPv6/Neighbor-Discovery coverage.
- nmap OS/vendor/port hints are heuristic and do not prove a device is a phone.
- Packet observations establish the path only during the observed window; they
  do not prove all-traffic coverage.

## How to fill this in

1. Complete the environment table from `attack --preview` and the terminal
   run id.
2. Run `attack --authorized` for at least ten minutes with known phone traffic.
3. Perform the disconnect/reconnect or target reassignment while the attack is
   running; keep the terminal output.
4. Trigger one controlled worker failure and record Degraded -> recovery -> Running.
5. Stop explicitly and copy `status.json` + `change-journal.json` with the log.
6. Replace every "Blocked: not run" with the actual result. A failed or blocked
   step stays visible; it must not be rewritten as a success.
