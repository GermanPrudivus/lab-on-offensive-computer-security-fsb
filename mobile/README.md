# Mobile lab wallet (Flutter, Solana devnet)

Deliberately vulnerable lab wallet for the Solana wallet lab (FSB group 35).
Devnet only; no real funds. Shows only **Sender** and **Receiver** wallets with
live devnet balances and signs the transaction built by the simulated API.

## Run

```bash
cd mobile
flutter pub get
flutter run --dart-define=API_BASE_URL=http://api-lab.tera-finance.io
```

- Default API URL: `http://api-lab.tera-finance.io` (HTTP entry URL so the
  normal VPS redirect can be stripped by the attack).
- A `https://` override is possible via `--dart-define` and is expected to fail
  certificate validation during the attack (TLS held -> blocked result).
- The app auto-connects on launch and displays the API URL, cluster and RPC URL; use `--dart-define=API_BASE_URL=...` to override the URL for local development.
- **Reconnect / fresh DNS** closes keep-alive connections and re-resolves the API hostname by querying the lab DNS server directly (`--dart-define=LAB_DNS_SERVER=...`, default `192.168.88.1`), bypassing the phone OS DNS cache. During the attack the poisoned gateway routes this DNS query to Kali's spoofer, so it returns the attacker IP.

## Platform config (both configured)

- **Android** (`android/app/src/main/AndroidManifest.xml`): INTERNET permission
  and `android:usesCleartextTraffic="true"` for the HTTP lab domain. Android is
  the preferred live-test device because `../scripts/flush_phone_dns.sh` (adb) can
  help evict the phone DNS cache. Disable Private DNS on the phone.
- **iOS** (`ios/Runner/Info.plist`): ATS exception for
  `api-lab.tera-finance.io` (`NSExceptionAllowsInsecureHTTPLoads`) and local
  network usage description. Disable Private Relay/encrypted DNS; accept the
  local-network permission prompt when the domain resolves to Kali during the
  attack.

## Lab flow

1. On first launch the app generates **Sender** and **Receiver** keypairs
   locally and stores them in SharedPreferences (`Ed25519HDKeyPair`). Reset
   wallets action available.
2. Both wallets show live balances polled from `GET /api/v1/balances` every 5s.
3. Copy the full Sender public key (tap the copy icon on the Sender card) and
   fund it at https://faucet.solana.com (devnet). There is no in-app airdrop
   button (the public devnet RPC faucet is closed).
> **Devnet faucet note:** the public devnet RPC `requestAirdrop` endpoint may be
> closed/rate-limited (`The RPC faucet is closed on this cluster`). If `/airdrop`
> returns 502, fund the sender pubkey manually at https://faucet.solana.com
> (devnet) and retry; the rest of the flow is unchanged.

4. Enter amount and **Request transaction from API** (`POST /api/v1/tx/prepare`).
5. Confirmation screen shows only the API `display` (Receiver, amount).
6. **Confirm & sign** signs the API-provided legacy message with the Sender key
   (`solana` Dart package) and posts the signed transaction to
   `/api/v1/tx/broadcast`; shows status + signature text only.
7. Receiver/Sender balances refresh. During the attack the display says
   Receiver but the encoded payload pays the attacker wallet: Receiver stays
   unchanged, Sender decreases. The app never shows the attacker wallet/pubkey,
   payload destination, or explorer link — the attacker operator view on the
   attacker API shows events + live RPC attacker balance.

## Notes / limitations

- The app intentionally does **not** decode/verify the payload destination
  before signing — that is the signing-interface weakness being demonstrated.
- Sender and Receiver secrets never leave the device.
- Devnet only; faucet rate limits apply.
- DNS cache: low TTL (30–60s) + toggle Wi-Fi/airplane mode or restart the app;
  Android adb helper: `../scripts/flush_phone_dns.sh`.

## Tests

```bash
flutter analyze
flutter test
```
`test/signing_test.dart` verifies deterministic key restoration and signs a
message fixture produced by `simulated-api`; `test/widget_test.dart` checks the
two-wallet UI.
