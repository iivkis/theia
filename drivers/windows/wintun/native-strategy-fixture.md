# Independent F-20 native strategy matrix

Run in a disposable Windows guest and an isolated Linux origin with no
external uplink. Use the same reviewed client executable digest for all
48 cases. This is not a public DPI measurement or an extra CI gate.
Requires Python 3.11+, pinned aioquic from the existing independent QUIC
fixture environment, h2 for the independent DoH server, and trusted
fixture certificates for exact names. Do not disable certificate checks.

## Matrix

For each ingress (proxy/tun), strategy (tcp_header, tcp_middle,
tcp_balanced, quic_v1_initial_split, quic_v2_initial_split,
stun_fingerprint), address family (4/6), and phase (direct/modify),
use a new run ID (32 lowercase hex characters) as a label in a unique
fixture DNS name. Use an isolated, locally assigned public-class origin
address of the selected family; no real Internet destination. Configure
routing and the isolated resolver bootstrap without NAT. The only rule
in the reviewed config is full:<name>, action direct_via_client for
Direct or direct_via_client_anti_dpi for Modify. Enable direct_egress
explicitly; direct_dpi only for Modify, and direct_dpi_stun only for
STUN Modify. Select system_proxy or tun in the reviewed config.
Use the normal enrollment/Connect and confirmation flow; no test-only
permission or strategy selection is inserted into the product.

Configure owner-doh.py with --only-family 4 or 6, the matching origin
address, the unique --domain and trusted resolver hostname/certificate.
The other family returns NODATA, so Proxy cannot silently pick IPv4
during an IPv6 test. Both DNS question types still need independent
evidence. The peer filter is the same in Direct and Modify: it only
accepts the exact named transformed first-flight shape.

Start native-ingress-strategy.py peer on the independent Linux origin
with --isolated-fixture --run --phase --ingress --strategy --family
--name --origin --guest-source --log --cert --key --stop-file
--capture-interface --packet-log and a bounded --seconds deadline.
The exact assigned source address must be observed at the origin.
Use a certificate valid for the unique target name. Wait for readiness
of both peer and DoH before invoking the application.

Start native-ingress-strategy.py app on Windows with matching case
parameters, --isolated-fixture, --image, --sha256, --config, the exact
reviewed --policy-sha256, --ca, --log and optional --http-port and
--socks-port (matching the configuration). Proxy must run under the
same Windows user as the actual per-user owner. TUN must use the actual
installed owner/config. App verifies the owner instance/revision/digest
before and after exchange. TCP uses real HTTP CONNECT or a virtual DNS
alias through Wintun; UDP uses SOCKS5 UDP ASSOCIATE or a native socket
with the Wintun source address. WinINet proxy settings are read back;
UDP is not claimed to be a WinINet transport.

Stop peer and DoH after the application finishes. Perform the ordinary
reviewed Disconnect and confirm restoration before the next case.
Store the logs from each case as app.json, peer.jsonl, packets.jsonl,
and doh.jsonl in <ingress>-<strategy>-v<family>-<phase> directories.
The single-case verifier is native-ingress-strategy.py verify
--directory <case> --sha256 <image-digest>. The combined verifier is
native-ingress-strategy.py verify-matrix --directory <matrix>
--sha256 <image-digest>.

## Acceptance and limits

The verifier binds actual application transcript, observed origin shape,
authenticated TLS/H3 and exact application receipt (STUN: transaction and
mapped source, not identity authentication), physical capture and protected
DoH. It rejects mixed image or case IDs, missing receipts, direct success,
a missing required transformed application first flight, or capture loss.
No silent fallback to Pass is considered a successful Modify case.
The fresh QUIC Initial fixture observes CRYPTO frame boundaries; the
existing independent coalesced 0-RTT split tests remain separate.

These scripts are unexecuted native scenarios until a real run supplies
complete logs; synthetic oracle regression tests are not native evidence.
They do not certify a third interface's hotplug or the pre-BFE boot-time
interval, nor prove arbitrary egress isolation. A full unattended native
VM runner, all-phase policy revoke cases and early boot capture remain
separate work. Do not claim F-20 accepted before the required evidence.
