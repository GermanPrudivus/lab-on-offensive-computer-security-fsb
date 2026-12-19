# Kali VM setup

Host: Apple M1 Mac running UTM.

## Install the base tools

Inside Kali, run:

```bash
sudo apt update
sudo apt install -y git curl python3 python3-venv python3-pip \
  python3-scapy nmap iptables arptables tcpdump wireshark openssl
```

For the mobile Flutter client, Flutter/Dart is needed on the development machine
(not necessarily inside the Kali VM). For the lab runtime on Kali you need
Python 3.11+ (the `simulated-api` venv installs `solana==0.42.0` /
`solders==0.29.0`; `manylinux_2_28_aarch64` wheels exist for ARM Kali).

## Verified environment

```text
PRETTY_NAME="Kali GNU/Linux Rolling"
Architecture: aarch64
Kernel: 7.1.5+kali-arm64
Repository revision checked: fbd61fd
curl	8.23.0-2	install ok installed
git	1:2.53.0-1	install ok installed
python3	3.14.7-3	install ok installed
python3-pip	26.3+dfsg-1	install ok installed
python3-venv	3.14.7-3	install ok installed
tcpdump	4.99.7-2	install ok installed
wireshark	4.6.10-1	install ok installed
```

## Network requirement for the demo

Kali must be on the same L2 segment as the test phone (bridged/shared UTM
adapter; AP client isolation disabled). The attacker API/venv needs internet
access to reach Solana devnet RPC. The normal API copy runs on the VPS at
`https://api-lab.tera-finance.io` with a real Let's Encrypt certificate
(DNS A record → VPS, ports 80/443 reachable).
