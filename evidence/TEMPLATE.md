# Evidence log — <date>

## Environment
- Test phone (device / OS / version):
- TERA wallet build / version:
- Attacker machine (Kali version, interface):
- Lab network (SSID / subnet / gateway):
- VPS (IP, OS, Nginx version):

## Per-phase outcome (passed / failed / blocked)
| Phase | Outcome | Notes |
| ----- | ------- | ----- |
| 2 Simulated API deployed |  |  |
| 3 Forwarding + NAT |  |  |
| 4 ARP spoofing |  |  |
| 5 DNS spoofing |  |  |
| 6 SSL stripping |  | (likely blocked by HTTPS — record honestly) |
| 7 Induced signature |  |  |

## Artifacts
- [ ] Packet capture showing forwarding (.pcap)
- [ ] DNS lookup from phone returning VPS IP (screenshot / capture)
- [ ] `simulated-api/requests.log` excerpt (dummy creds only)
- [ ] HTTPS result / any certificate validation errors
- [ ] Screenshot of wallet confirmation screen (shows `display` fields)
- [ ] Decoded signed transaction (shows `payload` effect) vs displayed description

## Success criterion
Did the wallet sign a transaction whose actual effect (`payload`) differed from
what the confirmation screen showed (`display`)?  yes / no — evidence:
