# Attacker machine (Kali) — lab tooling

There is **no JSON/TOML config file**. Attack values come from `attacker/.env`
(optional) with fallbacks in [`attack/config.py`](attack/config.py).
The attack configures the network itself from the attacker machine:

- internet-facing interface (default IPv4 route)
- its local IP, prefix/subnet, and MAC
- gateway IP and gateway MAC (ARP/neighbor table)
- every device on that local subnet via ARP scan

Nothing about the attacked device is configured. It does not know which device
runs the app; it poisons **all devices on the local subnet**, and the wallet
trick only succeeds on devices that actually use the spoofed API domain.

## Scope and authorization

- ARP/DNS poisoning applies to the **local IPv4 subnet** of the internet-facing
  interface. Never public internet addresses and never another network.
- IPv6: AAAA queries for the target domain are answered with Kali's routable
  IPv6 when the pinned interface has one (else NOERROR/NODATA); attacker API +
  strip proxy bind dual-stack. No IPv6 NDP poisoning/forwarding is implemented,
  so other IPv6 traffic can bypass the IPv4 MITM — documented and reported.
- `attack` (attack) and `service install` require the explicit `--authorized` flag.
  Use it only on an isolated local network you own or are explicitly authorized
  to test.
- The gateway, Kali's own IP/MAC, and broadcast/network addresses are excluded.

## Usage

```bash
cd attacker
cp .env.example .env                 # optional lab values (domain, state dir)

python3 attack network                # auto-detected interface IP/MAC/gateway
python3 attack discover               # read-only: all devices on the local subnet
sudo python3 attack fingerprint --authorized   # optional nmap hints
sudo python3 attack check             # read-only lifecycle check
sudo python3 attack run --authorized  # poison/DNS-spoof all found devices
```

Only `run` starts the attack; `network`, `discover`, `fingerprint`, and `check`
are safe read-only diagnostics. `--preview` is a shortcut for a one-shot
network + discovery report.

## Environment file

Attack values live in `attacker/.env` (gitignored) with fallbacks in
`attack/config.py`:

| Variable | Meaning |
| --- | --- |
| `ATTACK_DOMAIN` | wallet API hostname to spoof (default `api-lab.tera-finance.io`) |
| `ATTACK_VPS_IP` | optional override; default = auto-detected pinned interface IPv4 |
| `ATTACK_STATE_DIR` | status/journal/lock directory |
| `ATTACK_NAME` | attack label |

`ATTACK_ENV_FILE=/path/to/file` selects a different env file. Precedence:
CLI flags > real environment variables > `.env` > code fallback. No target
device information is configured here.

Optional one-run overrides (defaults come from the env file/code):

```bash
sudo python3 attack --authorized \
  --domain api-lab.tera-finance.io \
  --max-targets 32

# SSL strip (ARP + DNS spoof + HTTPS->HTTP downgrade for an HTTP-first client):
sudo python3 attack --authorized --ssl-strip
# Optional test override (normal default is auto-detected Kali IP):
#   --vps-ip 10.0.0.3
```

Operations only:

```bash
sudo python3 attack restore              # restore a crash journal
sudo python3 attack service install --authorized
sudo systemctl start arp-attack
journalctl -u arp-attack -f
sudo systemctl stop arp-attack
```

`run` prints timestamped lines with run id, state transitions, target
add/remove/address updates, worker health, observation age, retries, failures,
and cleanup outcomes. `SIGHUP` re-arms an exhausted attack; Ctrl+C/SIGTERM
stops and restores.

## Architecture

```
attacker/
  attack/                    package; run with `python3 attack ...`
  attack/
    cli.py                   run / network / discover / check / restore / service
    service.py               systemd unit install/uninstall
    config.py                ALL defaults (domain, VPS IP, limits, state dir)
    clock.py  errors.py  util.py
    core/                    states.py, controller.py (lifecycle)
    net/                     probe.py (IP/MAC/gateway), pinning.py, discovery.py
    targets/                 base.py, discovered.py (all local devices)
    observe/                 packets.py (bounded metadata + verdicts)
    state/                   host.py (iptables/sysctl), journal.py, lock.py
    workers/                 base.py, supervisor.py, forwarding.py,
                             arp_dns.py, scapy_engine.py,
                             ssl_strip.py, strip_engine.py
    ui/                      reporter.py
  tests/                     stdlib unittest suite
```

## How targeting works

1. `net/probe.py` reads the default route and interface address/MAC. Hosts:
   Linux `ip -j`, macOS/BSD `route`/`ifconfig`.
2. `net/discovery.py` ARP-scans the pinned subnet (scapy; passive neighbor-table
   fallback) and returns IP/MAC/source for every device.
3. `targets/discovered.py` keeps a bounded target set (`discovery.max_targets`,
   default 32) and reports added/removed/IP-reassigned devices.
4. `workers/arp_dns.py` + `scapy_engine.py` poison all current targets and
   answer the wallet API domain for all of them. `A` queries get Kali's IPv4;
   `AAAA` gets Kali's routable IPv6 if present else NOERROR/NODATA. Devices
   without the app simply ignore it; the request path only changes for devices
   that use that domain.
5. With `--ssl-strip`, `workers/strip_engine.py` is a transparent HTTP proxy
   (:10000 with iptables :80 REDIRECT) that fetches the upstream over TLS
   (`verify_upstream=False`) and rewrites `https://`→`http://` redirects/bodies
   and strips HSTS/Secure cookies, keeping an HTTP-first client on cleartext.
6. If the target set changes, the old worker is stopped and joined first, then a
   new worker is started for the current set. Removed devices get their gateway
   mapping restored by the old worker's exit path.

## Lifecycle and safety

| State | Behavior |
| --- | --- |
| Preflight | Dependencies, single-instance lock, unresolved journal, pinned network, pre-attack host snapshot. No mutations. |
| Identify | Bounded ARP discovery of the local subnet. |
| Ready | Network + at least one target. Readiness is not forwarding proof. |
| Running | Journalled forwarding/NAT, supervised multi-target worker, network/target revalidation, packet verdicts. |
| Waiting | No targets, scan failure, retry exhaustion, or network not pinned; spoofing suspended. |
| Degraded | Worker failure or observations contradicting the path; workers stopped, bounded recovery with network+target revalidation. |
| Stopping | Stop recovery, join workers within a deadline, restore attack-owned changes, report each item. |
| Stopped | Workers gone; unresolved restoration sets exit 5 and keeps the journal. |

- Actual prefix is preserved (no `/24` assumption).
- Network context change initiates cleanup; it never continues on another network.
- Retry/recovery exhaustion is sticky and visible; `SIGHUP` re-arms.
- Dry-run (`--dry-run`, `check`) makes zero mutations and starts no workers.
- Worker health is independent of the main process; restarts join the old
  instance first; overlap is refused and reported.
- Restoration removes only attack-created rules, restores forwarding to its
  prior value, reports concurrent operator changes instead of overwriting them,
  and marks phone ARP cache state `Unverified` (observed connectivity is
  reported separately).

## Observation and terminal status

Only metadata attributable to a current target counts. Kali's own addresses/MACs
are excluded; packet bodies are never stored or printed. Target traffic counts as
forwarded only when a correlated forwarded copy appears on the expected interface.

| Printed | Meaning |
| --- | --- |
| `maintenance=active` | All supervised workers healthy. |
| `observe=forwarding_observed` | Recent correlated target traffic on the expected path. |
| `observe=idle_unverified` | No recent qualifying traffic; silence is not success. |
| `state=Degraded` | Worker failure, or target traffic observed but not forwarded. |
| `state=Waiting` | No targets, retry exhausted, or network not pinned. |

## Status and recovery

`state_dir` (default `/var/lib/arp-attack`, override with `--state-dir`) contains
`status.json`, `change-journal.json`, and `attack.lock`. A resolved journal is
archived on the next start; an unresolved journal blocks startup. After a hard
crash:

```bash
sudo python3 attack restore
```

A hard crash (SIGKILL) can leave a target's gateway mapping stale until it
refreshes; this is reported as unverified, never as success.

## Tests

```bash
cd attacker
python3 -m unittest discover -s tests -t . -v
```

93 stdlib tests with a controlled clock and injected host/discovery/worker
fixtures: discovery filters, target add/remove/MAC reassignment, retry
exhaustion, dry-run zero mutations, multi-target worker replacement, worker
failure/bounded recovery, overlap refusal, idle shutdown, bounded retention,
pre-existing forwarding/rule preservation, concurrent-change reporting,
unresolved-journal startup blocking, auto attack IP, DNS A/AAAA handling,
IPv6 parsing and dual-stack strip listener.

## Honest limitations

- SSL stripping only works against a client that starts on `http://` and follows
  redirects without HSTS preload/certificate pinning. An HTTPS-first wallet
  defeats it; record that as a blocked result. No wallet-signing success is
  demonstrated by the tool itself.
- IPv4 ARP; DNS AAAA is handled as above, but no IPv6 Neighbor Discovery/NDP
  poisoning or forwarding is implemented. Attacker API defaults to IPv4
  (0.0.0.0); IPv6 binds require `HOST=::` with `net.ipv6.bindv6only=0`, and the
  iptables :80 REDIRECT is IPv4-only (no ip6tables redirect); test and report
  what IPv6 traffic is/isn't intercepted.
- Forwarding-consistency checks ignore intercepted DNS (UDP/TCP 53) and
  stripped HTTP (TCP 80) traffic; all other target IPv4 traffic is expected to be
  forwarded and missing forwarded copies cause Degraded.
- Discovery targets every device on the local subnet. Optional nmap hints
  (`--fingerprint`) can suggest OS/vendor/ports, but they do not prove a
  device is a phone, own it, or run the app.
- Packet observations do not prove the exact target ARP cache or all-traffic
  coverage.
- The ten-minute owned-device acceptance run is recorded in
  [`../evidence/ACCEPTANCE.md`](../evidence/ACCEPTANCE.md) and remains **not
  demonstrated** until performed.
