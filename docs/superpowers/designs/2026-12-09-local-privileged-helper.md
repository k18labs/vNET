# Local Privileged Helper Design

## Goal

Move local CLI network reconciliation and teardown out of the user process. The first slice covers `vnet apply` and `vnet network delete`; endpoint creation, workload launch, overlay administration, and the remote agent remain separate follow-up migrations.

## Current problem

The CLI directly calls `NetworkWriter`, which runs privileged `ip`, `sysctl`, and `nft` operations in-process. Requiring users to run the whole CLI as root gives file parsing, database access, and command dispatch the same privileges as the dataplane.

## Chosen approach

Add a small root-owned `vnet-helper` service with a fixed, versioned Unix-socket protocol. The CLI sends only a network name and request ID. The helper opens the canonical database path from its root-owned service configuration, acquires `NetworkWriter`, serializes with the existing publication lock, loads and revalidates the current desired state itself, and reconciles or removes that state. It never accepts config documents, executable paths, shell arguments, or arbitrary filesystem paths from clients.

The helper authorizes a configured set of caller UIDs from Unix peer credentials. It obtains the connected process through `SO_PEERPIDFD`, verifies the peer's network namespace matches the helper process, and checks the same pidfd again after reading the complete request. The socket lives in a root-owned runtime directory with restrictive directory and socket permissions. Requests use bounded length-prefixed JSON frames, strict schemas, a protocol version, absolute five-second socket frame read/write deadlines, and a typed operation enum. These deadlines bound socket I/O only; synchronous dataplane reconciliation can take longer. Responses acknowledge the applied revision or a stable error code.

The helper uses the root-configured canonical controller database; callers cannot select a database. Before opening SQLite it checks that the database is an existing regular non-symlink single-link file owned by an allowlisted operator UID with mode `0600`, and that its parent path is root-controlled with a root-owned, operator-group-owned setgid directory in mode `02770`. The helper uses `Store::open_existing` so it never changes the database's mode or creates a missing database. Its parent directory is writable by the operator group so SQLite can create WAL/SHM files. The helper sets umask `0007` before opening SQLite. A shared `PublicationLock::for_database_in_group` sidecar is root-owned, operator-group-owned, and mode `0660`; its parent is root:operator-group mode `02770`. The helper and operator UID therefore flock the same inode. Task 2 must configure CLI and daemon publication writers to use the same group lock; their existing private lock modes cannot open the helper's sidecar. Group members are trusted network administrators: they can edit the database directly and can replace the lock file in its group-writable parent, so this boundary does not protect against malicious operator-group members. A sticky parent is unsuitable because it can prevent the operator UID from removing helper-owned WAL/SHM sidecars. `Store::open_existing` checks for an existing regular non-symlink database and preserves its provisioned mode. The helper re-runs core config validation before applying stored state. It acquires the per-network `NetworkWriter` lock first, then the shared publication lock, matching existing endpoint and exposure CLI lock order. It loads one current desired state only after both locks are held. `NetworkWriter` continues to enforce local-versus-remote router ownership. A remote-owned network is rejected by the local helper.

## Scope and limits

- First slice migrates local `apply` reconciliation and local network teardown only.
- Remote-authority CLI operations continue to publish state for the owning agent; they do not call the local helper.
- `endpoint create/delete`, `run`, `overlay reconcile`, daemon API mutations, and the remote agent are not migrated in this slice.
- The helper does not launch arbitrary workloads or run arbitrary commands.
- This is a process boundary, not a separate kernel or container security boundary. Operators remain responsible for helper UID allowlists, service ownership, and systemd hardening.

## Acceptance

- An authorized client can request reconciliation of the current persisted revision and receive an acknowledgment containing the exact revision reconciled.
- An authorized client can request reconciliation after a persisted network removal; endpoint/router cleanup and removal acknowledgment complete through the existing writer path.
- Stale or absent desired state, remote ownership, unknown protocol versions, malformed/oversized frames, unauthorized UIDs, host-namespace mismatch, and expired peer processes fail closed.
- The helper cannot be instructed to run a command or choose a database/socket path per request; it revalidates all stored network config before applying it.
- The helper lock order matches existing paths: network writer lock, then publication lock; no CLI/API path holds the publication lock while waiting for the network writer.
- Concurrent API/CLI writes cannot cause the helper to acknowledge a different revision than the one it reconciled.
- CI tests protocol bounds and authorization; privileged Linux acceptance starts the helper and verifies reconcile, drift repair, and deletion while host forwarding/firewall state stays unchanged.

## Follow-up

After the service protocol and operational model are proven, migrate endpoint lifecycle and overlay commands. The remote agent needs a separate identity and ownership design before it can use the same helper safely.
