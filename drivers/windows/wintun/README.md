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

## Candidate TCP/IP stack (separate Gate B harness)

Use the same isolated disposable Windows x64 VM and official Wintun ZIP,
with MSVC, Rust >=1.91 (MSVC x64 target), and an offline Cargo cache prepared
for the isolated `stack-lab` crate. Run:

    .\run-ring-lab.ps1 -Archive C:\path\wintun-0.14.1.zip -IsolatedVm -Stack

The candidate is smoltcp =0.13.1, 0BSD, MSRV 1.91; see
https://github.com/smoltcp-rs/smoltcp/releases. This choice is provisional,
not a product dependency. Preserve the generated Cargo.lock and native logs
with the tested SHA; transitive dependencies are not yet frozen in git.
The fixture creates a single L3 endpoint for each family and tests
simultaneous UDP echo and a multi-segment TCP byte-exact echo with native
Winsock and half-close. MTU 1500, 32 RX and TX packets, 16 KiB TCP buffers,
8 UDP metadata slots in each direction are lab limits only. No raw egress,
default route, DNS, WFP, production policy, or product activation.
Only the two fixed documentation-prefix endpoints are recognized. Failure
is terminal; no fallback to another path. Still missing: arbitrary targets,
multiple TCP flows per target, sustained zero-window, loss/reorder,
fragmentation/PTB, ring pressure recovery, and independent physical capture.

The stack candidate now exposes a reusable `FlowStack` Rust API in the same
isolated crate; the Wintun echo harness uses it rather than a fixed single
TCP socket. It reserves a slot by original transport tuple, uses a monotonic
flow incarnation, preserves UDP boundaries and TCP half-close, and retains
a stable output ticket until Wintun allocation+send succeeds. Candidate cap
128 slots, 32 RX/TX packets per slot, MTU 1500; no silent eviction. Per-flow
userspace interfaces preserve destination identity even for arbitrary
unicast targets, but do not modify any OS interface or open carrier sockets.
The native harness remains fixed to documentation-prefix addresses. The
Rust tests exercise multiple TCP streams to one destination over IPv4 and
IPv6 with a peer stack, zero-length UDP and output backpressure. These tests
are not independent native acceptance; no production dependency was added.
Fragment/PTB, TCP loss/reorder/zero-window measurement, memory sizing, runtime
actor integration and physical Windows acceptance remain open.
