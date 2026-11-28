# Windows F-20 TUN feasibility (Gate B, partial)

This harness is **not a product backend or acceptance**. It is an isolated
native application-to-Wintun UDP roundtrip on both IP families. No default
routes, resolver changes, WFP permits, production users or internet targets.

Candidate: official Wintun 0.14.1 archive from https://www.wintun.net/;
the wrapper checks its published SHA-256 and DLL signature. No vendor binary
is committed, and the runner never downloads a driver. The candidate ring
size (2 MiB) is a lab value, not an accepted production limit.

Run in a disposable isolated Windows 10/11 x64 VM, elevated x64 Visual
Studio Native Tools PowerShell, with the original official ZIP:

    .\run-ring-lab.ps1 -Archive C:\path\wintun-0.14.1.zip -IsolatedVm

The harness creates a fresh adapter/session, configures only documentation
prefixes after checking routes, pins an application UDP socket to the new
interface, verifies the original L3 datagram and returns a checksum-correct
response through Wintun. Both families must complete, and adapter removal
must be observed. Save native stdout and OS/driver identity with the SHA.
Failure means no proof; inspect/reset the disposable VM if cleanup is uncertain.

Remaining Gate B: chosen TCP/IP stack and independent TCP peer, fragments,
PMTU, loss/reorder, backpressure, saturation, cancellation, pinned numeric
limits. Gates C/D/E and independent strategies are separate. No activation
in the production CLI/TUI until required evidence exists.
