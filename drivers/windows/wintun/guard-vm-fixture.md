# Windows Guard isolated reboot fixture

This fixture is not a hosted-runner operation. It intentionally connects a
machine-wide Guard, terminates the SCM owner, leaves the recovery journal and
persistent filters active, and expects a real guest reboot. Use a disposable
Windows 10/11 x64 guest with an out-of-band console and no external network
uplink. Never run this on a workstation or CI controller.

## Topology and inputs

- Install the exact current client EXE and official signed Wintun archive;
  enroll the reviewed TUN policy without connecting. The owner service must
  be Manual and Stopped, and the recovery journal absent.
- Provide two independent physical guest adapters, each with a distinct
  stable IPv4 and IPv6 source address. Both must reach the same controlled
  peer address pair through the isolated topology without NAT. Configure
  routes so the explicitly pinned sockets are valid on both paths. The
  peer's capture interface must observe traffic from both physical paths.
- The peer addresses and any public-class fixture addresses must belong to
  the isolated lab; never use real public hosts. No external traffic or
  DNS resolution is required for this echo fixture.
- Use an existing local standard account with a password, not a filtered
  administrator or SYSTEM account. The controller is elevated. The worker
  checks the actual SID, absence of the Administrators group, and medium
  integrity. Credentials are supplied as a PSCredential on each invocation,
  not written to the checkpoint. Keep the fixture scripts, checkpoint and
  evidence in an administrator-controlled directory; the worker script
  must be readable by the standard account.
- Run a separate peer instance for this matrix, not the earlier echo/DNS
  lifecycle fixture. Start the Linux peer with --isolated-fixture, its
  assigned --ipv4 and --ipv6, an unused --port above 1023, new --log and
  --packet-log paths, --capture-interface, a fresh --stop-file, and a
  deadline sufficient for the reboot (up to 900 seconds).

## Stages

1. Invoke test-guard-vm.ps1 with -IsolatedVm -Stage prepare, exact
   -TheiaSha256, new -EvidencePath and -CheckpointPath, -StandardUser
   (Get-Credential for the local standard account), arrays -InterfaceIndex,
   -Source4, -Source6 (same order), -Peer4, -Peer6, -Port and an unused
   -SourcePortBase. The controller starts both standard-user workers
   for each phase; per-family TCP/UDP attempts share time slots.
2. The prepare stage observes baseline allow, connected deny and owner
   hard-kill deny. It saves a checkpoint bound to the evidence hash,
   image hash, worker hash, interface settings and OS boot identity.
   Do not disconnect or recover at this point.
3. Reboot the disposable guest normally using its out-of-band console.
   Keep the external packet observer running uninterrupted. After login,
   invoke the same script with -Stage resume and identical parameters
   (supply the credential again). The resume stage requires a changed
   OS boot identity, running BFE, stopped manual owner and pending journal.
4. The post-boot and rejected-recovery phases must remain blocked. An old
   live-owner release token and a wrong offline recovery confirmation
   must fail. Exact reviewed recovery must remove only owned state and
   restore the two adapters' GUID, addresses, DNS and default routes.
   Finally, both paths must exchange the original bytes again.
5. Signal the independent peer stop file only after resume completes.
   Run owner-peer.py verify-guard --guest <guest.jsonl> --peer <peer.jsonl>
   --packets <packets.jsonl> --sha256 <expected-client-sha256>.
   Only a successful combined verifier establishes the 48-probe matrix.

## Evidence boundary

The verifier requires both physical paths, independent source-address and
source-port observation, a positive TCP SYN/UDP packet and echo receipt on
every allowed tuple, and no captured packet on denied tuples. It rejects
mixed boot IDs, wrong SID/integrity, missing phases, sequential interface
attempts, capture loss and unexpected packets. It observes one controlled
peer endpoint and port; it does not establish all-interface arbitrary
egress or pre-existing socket reauthorization. The reboot observation
starts with an explicit standard-user probe after BFE is running and
before the owner starts. It is not proof of the earlier boot-time filter
interval or boot-to-persistent handoff. BFE restart, sleep/resume and network
change still require independently observed native scenarios. The existing
abort-only WFP readback tests remain useful but do not replace packet evidence.
