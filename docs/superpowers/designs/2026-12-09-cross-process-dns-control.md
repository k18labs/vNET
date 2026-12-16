# Cross-Process DNS Ownership and Updates

## Goal

Let `vnet-agent` and CLI commands reconcile the same network without binding competing DNS servers. A DNS update must be confirmed by the process that owns the UDP/TCP port before dataplane reconciliation reports success or enables forwarding.

## Current behavior

`vnet-dataplane` starts an authoritative DNS listener in the router namespace and stores its registry and thread in a process-local map. A later reconcile in that process replaces the registry in place. A different process has no way to find or update that registry, so it attempts to bind port 53 and fails while the first process is running. DNS registry construction also validates full names, so it must happen before router/firewall mutation.

## Approaches considered

1. **Root-owned Unix-domain control socket (selected):** The process that owns the UDP/TCP sockets also owns a local stream socket. Other reconciler processes send a complete network-scoped registry replacement or stop request and wait for an explicit acknowledgment. This keeps one DNS listener, provides an immediate readiness boundary, and needs no new long-running service. It adds a small local protocol and stale-socket/startup coordination.
2. **Shared registry file with polling:** Reconciler processes atomically write a shared registry file; the DNS server polls and reloads it. This avoids a request protocol but makes readiness depend on polling and needs a separate status/ack file to satisfy ordering. It also expands the privileged on-disk state and crash-recovery rules.
3. **Separate `vnet-dnsd` service:** A dedicated daemon owns all network DNS listeners and exposes a control API. This gives a clean service boundary but adds a process, installation, supervision, upgrade, and shutdown work that the current self-contained agent does not require.

The Unix socket is the recommended design because an acknowledged update can fit the existing agent/CLI model and preserve direct CLI operation when no agent is running. The user delegated the architecture choice to the implementation team; this document records the selected tradeoff.

## Design

- Create a root-owned runtime directory with mode `0700`; place one socket and one startup lock per network using a stable hash of the network identifier. Socket files use mode `0600` and are validated as sockets beneath the trusted directory.
- Check Unix peer credentials on every accepted control connection. Require UID 0 and a peer network namespace matching the host root namespace; this rejects workloads running in endpoint namespaces even when `vnet run` was launched as UID 0 and dropped capabilities only. Host-root processes with UID 0 remain trusted because vNET does not provide process or filesystem isolation.
- Use `SO_PEERPIDFD` to pin the peer while checking its namespace and avoid PID reuse. This feature is available in Linux 6.5 and later, with possible backports; probe it at runtime and report the requirement through `vnet doctor`. On kernels without it, cross-process DNS updates fail closed.
- Exactly one process owns the DNS UDP/TCP listener for a router namespace. It also owns the matching control socket. The listener thread remains pinned to the router network namespace; the pathname socket is reachable by other local processes.
- The control socket handshake carries the owner's pinned namespace device and inode. The client compares those values with the current router namespace while holding the per-network writer lock. This prevents a listener that stayed alive after namespace deletion from becoming the DNS owner for a newly created namespace with the same name.
- Use a versioned, bounded JSON request containing a request ID, network name, and either a complete registry replacement (zone plus endpoint IDs, names and addresses) or a stop operation. The owner validates the message by rebuilding the registry through the existing constructors and checks the network matches the socket scope.
- Apply a registry replacement under the existing registry write lock and acknowledge the request ID only after the replacement is visible to DNS queries. Reconciliation waits for that acknowledgment before enabling forwarding.
- A stop request removes the server instance and socket in the owner process, then acknowledges completion. A local owner uses the same update/stop behavior without IPC. If the owner exits, its listener and socket disappear; the next reconciler may acquire the startup lock and become owner.
- Serialize owner discovery/startup with the existing root-owned per-network writer lock. On connection refusal, remove a stale socket only after verifying its file type and trusted parent, then recheck ownership while holding the lock before starting a listener. If a responsive owner is pinned to a replaced namespace, send it a scoped stop request, wait for socket release, then start an owner pinned to the current namespace. Never replace an active unresponsive owner.
- Malformed messages, mismatched network names, untrusted sockets, and rejected registry updates fail the reconcile without changing the live registry. They never trigger a second DNS bind. A timeout has an indeterminate result because the owner may have applied the complete replacement before its acknowledgment was lost; the caller still leaves forwarding disabled, and the next reconcile resends the full idempotent snapshot.
- DNS-disabled revisions send a stop request and remove endpoint resolver files. The owner reports stop completion before the dataplane operation continues.
- Validate and build the desired DNS registry before namespace, firewall, link, or forwarding changes. Reuse the validated registry request for both local updates and remote IPC.

## Acceptance

- A running agent owns port 53; a separate CLI reconcile updates endpoint records through the socket and receives an acknowledgment without creating a second listener.
- A CLI update whose owner rejects the registry preserves the previous registry. A timeout leaves forwarding disabled; the result may be indeterminate, and a later full replacement converges the live owner.
- A DNS-disabled revision stops the server owned by another process and removes endpoint resolver configuration.
- Simultaneous startup attempts produce one listener owner; the other process sends it an update.
- A listener pinned to a deleted/replaced namespace cannot receive updates for the new namespace; it is stopped before a replacement owner starts.
- Stale sockets after owner termination are recovered only after trusted-path checks.
- Messages over the configured size limit, malformed JSON, unsupported protocol versions, and wrong-network requests are rejected without registry changes.
- The listener continues to answer UDP and TCP A/AAAA queries from the current registry after cross-process replacement.

## License

The implementation and dependencies remain compatible with the repository's Apache-2.0 license.
