# WireGuard Interface Creation Crash Recovery

**Status:** Approved for implementation within the existing opt-in local overlay watcher
**Date:** 2026-12-15

## Problem

The Linux overlay backend writes the ownership receipt after creating, marking, configuring, and moving a WireGuard link. If the helper or CLI is killed after link creation but before the receipt is durable, the next reconciliation sees either a same-name link in the socket namespace or an unreceipted link in the router namespace and refuses to recover. The automatic watcher cannot repair this interruption window.

## Required behavior

- Persist a root-owned creation intent before the kernel link is created. It must identify the configured interface, owner, target and socket namespace identities, an unpredictable requested ifindex, an unpredictable nonzero link group, and an unpredictable vNET alias marker. Supply the requested ifindex and group as `ip link add` creation attributes, which the kernel applies atomically. The alias is applied immediately afterward while the interface remains in the socket namespace, before moving it to the target namespace.
- Before the alias is present, a later reconciliation may recover only a WireGuard link in the original socket namespace whose name, requested ifindex, group, and namespace inode all match the durable intent. After alias application, recovery also requires the matching kernel alias. The namespace move omits the optional ifindex argument because the iproute2 release shipped with Ubuntu 22.04 rejects it for `link set`; Linux preserves the existing ifindex when it is unused in the destination namespace. Reconciliation verifies that the ifindex, group, name, kind and alias still match in the target namespace before publishing a receipt. Foreign links, changed namespace identities, unexpected link kinds, and ambiguous objects must remain untouched and fail closed.
- Recovery must handle process death before link creation, after link creation in the socket namespace but before alias application, after the ownership alias is applied, after the link is moved into the target namespace, and after the ownership receipt is published.
- Keep every in-flight overlay mutation synchronized with retry and retirement if the utility outlives its caller, including keys, ports, MTU, link state, forwarding, peers, addresses and routes after receipt publication. A delayed peer update must finish before a later reconciliation can complete its withdrawal. A waiter must reread the current journal after atomic replacement.
- Convert a recovered creation intent into the existing verified ownership receipt atomically and durably before applying addresses, peers, routes, or bringing the interface up. Existing receipt semantics remain authoritative after conversion.
- Remove a stale intent when no interface exists in either expected namespace, then proceed with a fresh creation. Never remove unrelated interfaces based on a stale intent.
- Keep private-key material out of the intent, receipt, logs, argv, and temporary files.
- Process interruption and retry must not enable forwarding or bypass policy. Existing local and remote lease gates remain authoritative.

## Acceptance

- Privileged Linux integration injects process termination at link creation, alias publication, namespace move, and receipt publication boundaries; a subsequent reconciliation converges and allowed encrypted traffic resumes.
- Revocation after recovery removes the receipt-owned interface and routes.
- An occupied foreign same-name link, a replaced interface, and a target/socket namespace replacement are rejected and left untouched.
- A clean retry with no created link removes the abandoned intent and succeeds.
- Existing manual overlay, opt-in watcher, key rotation, and foreign same-name device behavior continue to pass.
- No new plaintext path, default route, or broader host forwarding is introduced.
