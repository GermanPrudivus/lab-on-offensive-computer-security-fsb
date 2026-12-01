# Documented Attack Setup and Execution Steps

## Purpose and Laboratory Scope

Document a controlled laboratory scenario in which a test phone's wallet application is directed to a simulated API that returns an intentionally misleading transaction-signing request.

## Phase One: Laboratory Topology and Prerequisites

| Component | Role and requirements |
| --- | --- |
| Attacker machine | Linux machine, with Kali as the proposed choice, connected to the same Layer 2 network as the test phone. |
| VPS | Server with a public IP hosting the simulated API, receiving test requests and returning prepared test transactions. |
| Target phone | Your own test device with your own crypto wallet application installed. |
| Application prerequisite | The signature confirmation interface deliberately does not decode transactions locally, or takes its displayed transaction description from API response fields. |

**Intended traffic path:** Test phone → attacker machine → simulated API on the VPS.

**Key assumption:** The application accepts the simulated API response. DNS redirection alone does not establish that an HTTPS connection will be accepted.

## Phase Two: VPS Deployment of the Simulated API

1. Deploy the API service on the VPS using Nginx and a backend application.
2. Configure the service to record incoming requests using dummy laboratory credentials.
3. Prepare a test transaction whose actual effects differ from the harmless description presented in the application.
4. Configure the service to return that transaction and its misleading display fields in the API response.
5. Identify the application API domain whose DNS response will be redirected to the VPS IP during the exercise.

**Verification:** Confirm that the simulated API receives a direct test request and returns the expected laboratory response.

## Phase Three: Attacker Machine Network Configuration

1. Enable IP forwarding so the attacker machine can forward the phone's traffic.
2. Configure NAT using MASQUERADE on the attacker machine's uplink so return traffic follows the intended path.
3. Verify that the phone retains normal internet connectivity.
4. Use Wireshark to confirm that the phone's traffic is visible on the attacker machine.

**Verification:** Record connectivity results and a packet capture showing the intended forwarding path.

## Phase Four: ARP Spoofing

1. Use a laboratory tool such as arpspoof or bettercap to send spoofed ARP messages to the test phone.
2. Present the attacker machine's MAC address as the gateway's MAC address.
3. Evaluate the proposed one-way spoofing arrangement with NAT handling the return path.

**Verification:** Confirm that the phone's gateway mapping points to the attacker machine and that traffic continues to flow.

## Phase Five: DNS Spoofing

1. Redirect the phone's UDP port 53 traffic to the attacker machine's DNS responder using iptables.
2. Configure the responder to return the VPS IP for the application's API domain.
3. Forward other DNS requests normally.

**Verification:** Confirm that a DNS lookup from the test phone returns the VPS IP for the selected API domain. Record separately whether the application uses that DNS path.

## Phase Six: SSL Stripping — Conditional Experiment

**Proposed tools:** sslstrip, or sslstrip2 with dns2proxy.

The proposed experiment redirects eligible HTTP traffic to the SSL-stripping service and checks whether the application can be induced to use an unencrypted connection. For this laboratory scenario, SSL stripping would be an enabling step for delivering the substituted API response. The signing-interface weakness is what allows that response to mislead the user into signing.

**Interpretation of results:** If HTTPS blocks substitution, record that the network delivery path failed. If the test application already accepts HTTP, SSL stripping is unnecessary. If the application is deliberately configured to use the simulated API, the signing-interface weakness can be tested independently; that result does not demonstrate a successful SSL-stripping attack.

**Limitation:** Treat this phase as an unverified hypothesis. It must not be assumed to bypass an application's enforced HTTPS connection, certificate validation, or HSTS. The original notes identify iOS as a likely failure point but provide no supporting results.

**Verification:** Record whether the application reaches the simulated API, rejects the connection, or remains on HTTPS. If transport protections block the request, record that outcome and mark the following phase as blocked for this configuration.

## Phase Seven: Inducing a Test Signature

Proceed only if the application has been shown to accept responses from the simulated API.

1. Open the wallet application on the test phone and initiate a laboratory login or transaction flow.
2. Confirm that the request reaches the simulated API on the VPS.
3. Return the prepared test transaction with the misleading display description.
4. Observe the wallet's confirmation interface and record whether it shows the harmless description without independently decoding the transaction.
5. Confirm the request using the test wallet.
6. Inspect the signed transaction to determine whether its actual effects differ from the displayed description.

**Success criterion:** Evidence shows that the wallet signed a transaction whose actual effects differed from those presented in its confirmation interface.

**The phases address different barriers:**

| Mechanism | Intended role |
| --- | --- |
| ARP spoofing | Place the attacker machine on the phone's traffic path. |
| DNS spoofing | Direct the API hostname to the simulated server's IP address. |
| SSL stripping | Attempt to keep an eligible client connection on HTTP so transport encryption and server authentication do not protect that exchange. |
| Misleading signing interface | Cause the user to approve transaction effects that the interface does not accurately describe. |


## Evidence to Record

- Device, operating system, and application versions.
- Laboratory network topology and relevant test IP addresses.
- Packet captures demonstrating forwarding and DNS redirection.
- Simulated API logs with dummy credentials only.
- HTTPS connection results and any validation errors.
- Screenshots of the wallet confirmation interface.
- Decoded transaction contents and the resulting test signature.
- Outcome for each phase: passed, failed, or blocked.

## Laboratory Cleanup

1. Stop the ARP spoofing, DNS responder, and any SSL-stripping services.
2. Restore the original forwarding, NAT, and traffic-redirection settings.
3. Restore normal network resolution and gateway mappings on the test phone.
4. Stop the simulated API when the exercise is complete.
5. Retain the laboratory evidence and remove temporary test credentials.
