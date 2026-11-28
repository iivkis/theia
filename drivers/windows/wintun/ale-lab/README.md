# F-20 Gate C: scoped ALE composition experiment

This is **not the production Guard**. It uses only dynamic BFE objects and a
fixed non-public documentation endpoint: TCP/UDP port 49003, IPv4
192.0.2.10 or IPv6 2001:db8:7468:6569::10. It does not change default routes,
DNS or global firewall defaults. Controller death removes the baseline too;
persistent/boot-time protection is still a separate open gate.

Run only from the local console of a disposable, isolated Windows x64 VM,
with a separate controlled peer on an isolated test network, no unrelated
interfaces or traffic. Build in elevated x64 Visual Studio Native Tools:

    cl /nologo /std:c++17 /EHsc /W4 ale-guard-lab.cpp
    cl /nologo /std:c++17 /EHsc /W4 carrier-probe.cpp

Stage the probe in a protected absolute directory (test users may execute,
not write/replace), record executable SHA256, OS build, interface GUID,
test user SID and current git SHA. Configure the remote fixture host with
the fixed documentation address and a return route; run its independent
Python standard-library peer and packet capture. No production service,
kernel driver, or publicly routed target is used.

    python peer.py --isolated-fixture --family 4
    ale-guard-lab.exe --isolated-vm 4 {interface-guid} C:\protected\carrier-probe.exe S-1-5-21-...

Use a non-admin test account corresponding to the specified SID. From that
account invoke the pinned probe, separately in TCP and UDP mode:

    carrier-probe.exe --isolated-fixture 4 {interface-guid} tcp

The probe queries an explicit LUID route, pins the native interface, checks
readback, binds exclusively before connect and repeatedly exchanges unique
fixture nonces over the same socket. Repeat with IPv6, a different
unprivileged user, a copied executable path, and a second interface if
available. No reconnect or fallback after failure.

Required observations (use the independent peer log **and packet capture**):

1. Before the controller: exact native positive control.
2. Baseline: all tested processes fail, no target traffic at peer.
3. `permit`: only the exact app path + SID + interface succeeds;
   copied executable, another user and alternate interface are blocked.
4. `foreign-block`: a separate sublayer veto must block even the
   authorized worker. `foreign-remove` removes only that fixture session.
5. During an active native TCP/UDP probe, `revoke` closes the permit
   session. Baseline remains; observe both existing and new flows.
6. `quit`: dynamic objects close; native positive control should return.
   If a command fails or a capture is ambiguous, mark the candidate failed.

The first Gate C question is whether dynamic permit filters can safely
compose with the baseline sublayer at ALE_AUTH_CONNECT and RECV_ACCEPT
for each family. Exact tuple matching, a path identity, and a test SID
are not production service identity. This fixture intentionally does not
claim persistent deny on BFE restart/reboot/controller death, host scope,
control-plane exceptions, route/DNS integration, or boot handoff. The
older packet-layer persistent BLOCK fixture is **not** composable with
these ALE permits without separate proof. Do not combine them and do not
enable product TUN based on this lab.
