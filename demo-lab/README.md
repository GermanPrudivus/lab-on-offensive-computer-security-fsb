# demo-lab — strippable victim + runnable SSL-strip demo

**Authorized, isolated lab use only.** Follow the steps below to run the full
**ARP poisoning → DNS spoofing → SSL strip** chain against a deliberately
strippable mock wallet, entirely inside one Kali box (no external hosts).

- **Path A — Kali full chain** (Steps 0–7): the real attack chain in Linux
  network namespaces. This is the one to record for the demo.
- **Path B — local quick look** (one command, no root): just the strip engine
  against the mock wallet, for a fast sanity check off Kali.

Files: `server.py` (mock wallet), `victim.py` (scripted victim client),
`netns_lab_up.sh` / `netns_lab_down.sh` (build/tear down the Kali lab),
`arp_responder.py` (lab helper), `make_certs.sh`, `strip_runner.py` +
`run_local_demo.sh` (Path B). Runtime output (`certs/`, `*.log`) is gitignored.

---

## Path A — full chain on Kali, step by step

Topology (all on one L2 bridge `labbr0`):

```
labbr0  = "LAN" switch + gateway 10.0.0.1 + wallet server :443
victim ns    lab0 10.0.0.2  default → 10.0.0.1   (runs victim.py)
attacker ns  lab0 10.0.0.3  default → 10.0.0.1   (runs `attack run`)
```

### Step 0 — prerequisites (once)

- Kali (or any Linux), everything below as **root** (`sudo`).
- `python3` + **scapy**, and `iptables`, `arptables`, `tcpdump`, `openssl`
  (all stock on Kali; scapy via `apt install python3-scapy` if missing).
- This repo cloned. The lab auto-finds the attacker tool at `../attacker`;
  override with `REPO_ATTACKER=/path/to/attacker` only if your layout differs.
- Confirm the attacker tool has SSL strip:
  ```bash
  cd attacker && python3 -m attack run --help | grep ssl-strip
  ```
  You should see the `--ssl-strip` flag. If not, you're on an older build.

Open **three terminals** on Kali. Run Step 1 in terminal 1, Step 3 in
terminal 2, Steps 4–5 in terminal 3.

### Step 1 — build the lab (terminal 1), from the repo root

```bash
sudo bash demo-lab/netns_lab_up.sh
```

It tears down any previous lab, builds this one, starts the wallet server, and
prints a ready-to-paste command sheet. Re-run it any time to reset.

### Step 2 — read the printed command sheet

`netns_lab_up.sh` ends with `LAB IS UP` and the exact commands for Steps 3–5,
with absolute paths filled in. You can copy from there or from below.

### Step 3 — start the attack (terminal 2)

```bash
cd attacker
sudo env ATTACK_LAB_IGNORE_FORWARDING_CHECK=1 ip netns exec attacker \
    python3 -m attack run --authorized --ssl-strip \
    --domain wallet.lab.test --vps-ip 10.0.0.1 --interface lab0 --expected-subnet 10.0.0.0/24
```

Wait ~10 seconds until the status line shows:

```
state=Running ... workers=forwarding:ok,arp_dns:ok,ssl_strip:ok
```

The `ATTACK_LAB_IGNORE_FORWARDING_CHECK=1` env var is **required** in this
isolated lab (see "Why the env flag" at the end). Leave this terminal running.

### Step 4 — run the victim (terminal 3)

```bash
sudo ip netns exec victim python3 demo-lab/victim.py http://wallet.lab.test/
```

Expected output — the attack landing:

```
[1] GET http://wallet.lab.test/
    -> 301  Location: http://wallet.lab.test/app     ← https upgrade rewritten to http
    -> HSTS header present: no                        ← HSTS stripped
[2] STRIPPED: the https:// upgrade was rewritten to http://
...
    *** SIGNED TRANSACTION != WHAT THE USER SAW ***
```

If you see `TLS HELD` or a DNS error instead, the attack (Step 3) isn't running
— restart it and retry.

### Step 5 — prove / record it on the wire (terminal 3)

Start the capture, then re-run the victim (Step 4) in another terminal:

```bash
sudo ip netns exec victim tcpdump -i lab0 -An 'tcp port 80 or udp port 53'
```

In the capture you should see, in **cleartext**:
- the DNS query and the forged answer `A 10.0.0.1` (DNS spoof);
- `GET / HTTP/1.1`;
- `301 ... Location: http://...` with **no** `Strict-Transport-Security` header
  (SSL strip);
- the `/api/tx` JSON where `display` ≠ `payload`.

**Readable wallet traffic on port 80 is the proof** — had TLS held it would be
encrypted on port 443 and unreadable.

Optional extra confirmations:
```bash
sudo ip netns exec victim ip neigh show 10.0.0.1   # gateway at the ATTACKER's MAC (ARP poison)
```
and on terminal 2 the status line's `ssl_strip=N upgrades/M clients` climbs above 0.

### Step 6 — the contrast shot (optional, for the video)

Stop the attack (`Ctrl-C` in terminal 2) and re-run the victim (Step 4). It now
prints `TLS HELD` — the wallet's HTTPS upgrade survives. Attack on vs. off, side
by side, is the clearest demo.

### Step 7 — tear down

```bash
sudo bash demo-lab/netns_lab_down.sh
```

Deleting the namespaces removes all of the attacker's iptables/route/ARP state;
Kali networking returns to normal.

---

## Path B — local quick look (no root, ~10 seconds)

```bash
cd demo-lab
bash run_local_demo.sh
```

The strip proxy prints `[strip] … hsts_removed=True` and the victim narrates the
downgrade. Optionally open in a browser:
- `http://127.0.0.1:10000/app` — through the strip proxy (HTTP, red
  **CONNECTION DOWNGRADED** banner; click **Sign** to see signed ≠ shown);
- `https://127.0.0.1:8443/app` — the real wallet over TLS (self-signed cert
  warning is expected).

This exercises the real strip engine but skips the ARP/DNS/iptables plumbing,
which is Linux-only and lives in Path A.

---

## Reference

### Why the env flag

In this isolated single-victim lab the attacker's **forwarding-consistency check**
is a *false negative*: it confirms the MITM by seeing the victim's traffic
forwarded, but here the only victim traffic is spoofed DNS and stripped HTTP —
both intercepted, never forwarded — so it decides the attacker is black-holing
and drops out of `Running`. A real target has ordinary background traffic that
satisfies it. `ATTACK_LAB_IGNORE_FORWARDING_CHECK=1` makes that verdict advisory
(OFF by default; nothing changes without it).

### What `netns_lab_up.sh` works around (each commented in the script)

A live, co-located Linux gateway/victim need accommodations a real LAN does not:
an `arptables` rule so the gateway stops answering the victim's ARP; a permanent
static neighbor so the attacker isn't self-poisoned by its own ARP responder; a
steady victim→gateway background ping to feed the forwarding check; a drop of
forwarded `udp/53` (nothing listens on `10.0.0.1:53`, so forwarding the query
would draw an ICMP port-unreachable that beats the spoofed reply); and the victim
resolves IPv4-only.

### Findings for the report

- The tool's DNS spoofer answers **AAAA** queries with an **A** record; strict
  dual-stack resolvers (glibc `getaddrinfo`) reject that and fail the lookup — the
  demo victim resolves IPv4-only to sidestep it.
- The forwarding-consistency check assumes a realistic traffic mix; against a lone
  scripted victim it is a false negative (hence the env flag).

### Limitation (put this in the report)

This works **only** because the victim is strippable: it starts on HTTP, follows
the redirect, and honours neither HSTS-preload nor certificate pinning. A real,
HTTPS-first wallet defeats SSL strip outright — record that as a blocked result,
not a failure of the tool.
