# Two host overlay acceptance

This procedure records the physical underlay acceptance that shared-kernel namespace tests and independent-kernel QEMU tests cannot establish. Do not mark physical multi-host support verified until both hosts complete the procedure and the evidence bundle is reviewed.

## Requirements

- Two separate Linux machines with routable IPv4 and IPv6 connectivity between their underlay addresses. Record whether the path crosses NAT, a firewall, or a VPN.
- Root access on both machines for vNET installation and privileged networking acceptance. Keep management access on a separate path from the WireGuard UDP path so tunnel-loss behavior can be observed.
- The same vNET source revision and build on both hosts. Record `git rev-parse HEAD`, `git status --short`, distro, kernel, nftables, iproute2, WireGuard tooling, and vNET version.
- A test-only controller reachable by both hosts, distinct node identities and per-network tunnel keys, plus a disposable network and workload addresses. Do not reuse production credentials or networks.

## Run

1. On each host, capture environment metadata and verify the controller URL, host underlay route, UDP listen port, and key-to-identity binding. Keep private key contents out of logs and command arguments.
2. Enroll both nodes and assign disjoint workload prefixes and explicit tunnel host addresses. Configure the same disposable network, approve peering on both sides, and configure bilateral allow policy. Start `vnetd` and `vnet-agent` on each host.
3. Confirm the agents report the intended applied revision and the WireGuard peers show a recent authenticated handshake. Save `wg show all dump` only after removing private keys and other secrets; retain public keys, endpoint addresses, allowed prefixes, handshake age, transfer counters, and listen port.
4. From a workload on host A, verify the allowed IPv4 and IPv6 flows to host B. Verify an unapproved port and reverse initiation are denied. Capture the exact probes, expected results, timestamps, and relevant agent status.
5. Revoke one bilateral policy while a TCP flow is active. Wait for both agents to acknowledge the new revision; verify the active flow stops and no new flow succeeds. Restore the policy and verify traffic recovers.
6. Stop one agent and verify its bounded lease expires and forwarding closes; restart it and verify fresh controller authority is required before traffic returns. Separately revoke its node credential and verify the peer and routes are withdrawn. Rotate the tunnel key using the supported identity workflow and verify the old key cannot re-establish the peer.
7. Block only the WireGuard UDP path while preserving controller management. Verify tunnel traffic stops and status reports degradation; restore UDP and verify a fresh handshake and traffic recovery.
8. Repeat with IPv4 and IPv6 underlay paths where available. Record MTU/PMTU behavior, including the effective WireGuard MTU and whether large IPv6 packets produce usable Packet Too Big handling.
9. Remove the disposable endpoints, peering approvals, network and credentials. Verify routes, interfaces, firewall state, and temporary test resources are cleaned up on both hosts.

## Evidence bundle

Store a timestamped bundle for each run containing host metadata, source revision and dirty state, redacted configuration, controller and agent status, before/after route and firewall snapshots, redacted WireGuard peer details, probe output, policy/credential transition timestamps, and cleanup results. Include the exact command transcript and note any manual actions. Do not include private keys, bearer tokens, enrollment tokens, client key files, or unredacted secrets.

Automated coverage remains useful and should be run before the physical session:

```sh
sudo bash tests/integration/remote_agents.sh
sudo bash tests/integration/remote_peering.sh
```

These fixtures use isolated namespaces on one kernel. `tests/integration/qemu_remote_peering.sh` uses independent guest kernels but a virtual, host-relayed underlay. Neither is a substitute for this two-machine procedure. Keep physical-host support and performance marked unverified until a complete evidence bundle from two separate machines is reviewed.
