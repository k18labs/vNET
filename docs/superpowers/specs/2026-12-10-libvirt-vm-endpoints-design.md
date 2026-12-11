# vNET Libvirt VM Endpoints

## Intent

Add a first Linux virtual-machine integration so KVM/QEMU guests can join a vNET network as individually identified endpoints. Each VM should receive the same routed endpoint policy, anti-spoofing, DNS, and lifecycle handling as native and Docker workloads.

## Goals

- Attach a libvirt-managed QEMU/KVM guest using a dedicated, pre-created TAP device.
- Persist VM endpoint identity, domain UUID, MAC address, subnet, and address in vNET desired state. One domain may have several VM endpoints, distinguished by MAC address.
- Keep each VM on a distinct router-facing interface so policy and source validation remain per endpoint.
- Let vNET create, inspect, repair, and remove only TAP and link objects it can prove it owns.
- Provide operator-facing setup instructions and an acceptance path that checks allowed and denied traffic, IPv4/IPv6 where configured, DNS, restart repair, and cleanup.

## Non-goals for the first version

- VM lifecycle management, image management, guest provisioning, or guest-agent installation.
- DHCP, guest OS address configuration, guest routes, or cloud-init integration. The vNET CLI reports the endpoint address, router gateway, DNS address, and domain for guest configuration.
- VM migration between hosts, live migration, passthrough NICs, or hypervisor APIs other than libvirt's QEMU/KVM TAP interface.
- A shared L2 segment between guests.

## Approaches

1. **Per-VM TAP endpoint (selected):** vNET owns a pre-created TAP device and a dedicated host bridge plus veth path into the network router. A libvirt `interface type='ethernet'` references the TAP with `managed='no'`. Each VM therefore reaches the router through its own endpoint interface and inherits vNET's existing L3 policy and anti-spoof checks. This preserves the current endpoint model, at the cost of managing additional owned link objects and libvirt setup.
2. **Shared libvirt bridge:** Connect several guest TAP devices to a common bridge and route that bridge into vNET. This is simpler to configure but merges guest L2 attachment and weakens per-endpoint source enforcement, so it does not meet the selected isolation model.

The user selected the per-VM TAP endpoint approach. The repository currently implements namespace and Docker endpoint attachments; Docker already uses a dedicated router-side veth, persisted MAC/address mapping, and ownership-checked cleanup. The VM path should follow those lifecycle guarantees while adding the TAP and single-endpoint bridge needed by libvirt.

## Proposed interface and behavior

- Add a local Linux `vnet vm attach` operation that accepts a system-libvirt domain UUID, network, subnet, stable VM endpoint name, and MAC address, with optional requested address. It allocates and persists one VM endpoint, reconciles its dedicated host TAP/bridge/veth path, and prints the assigned address, subnet gateway, DNS settings, TAP name, and a libvirt XML example. One domain may have multiple endpoints with distinct MAC addresses.
- Add `vnet vm detach` to remove the VM endpoint only after `qemu:///system` reports its associated domain inactive and no current domain interface references its TAP/MAC pair. Never remove a device whose ownership alias, interface relationships, or persisted endpoint identity do not match. Serialize vNET VM operations and document that operators must not race them with external libvirt domain start/stop or device-edit operations.
- Represent the attachment type in versioned desired state while preserving existing records as namespace attachments. Keep endpoint policy, DNS, gateway routes, readiness checks, crash recovery, and cleanup consistent with existing attachments.
- Generate an example libvirt domain interface stanza using `type='ethernet'`, the vNET-owned target name, a fixed MAC, and `managed='no'`. Document the guest's static address, route, and DNS settings; vNET does not configure the guest OS.
- Use a per-VM isolated bridge with only that guest TAP and its dedicated host veth peer. Move the veth router-side peer into the network router namespace and retain the existing endpoint transit address and `/32` or `/128` route model. Do not bridge multiple guests together.
- Limit initial support to local Linux hosts with libvirt QEMU/KVM and the current vNET helper. Remote agent assignment may be supported only if it uses the same ownership and readiness guarantees; otherwise reject it explicitly until designed.
- Support system libvirt (`qemu:///system`) only initially. Session libvirt is out of scope because its TAP ownership and privilege path differ from the root-owned helper model.

## Constraints and risks

- Libvirt must open a pre-existing TAP without reconfiguring it; use its documented unmanaged Ethernet target behavior and validate this against supported libvirt versions ([domain XML documentation](https://libvirt.org/formatdomain#elementsNICSEthernet)).
- Attach only to an inactive domain and reject a MAC already used by another domain interface. On detach, require the domain inactive and no configured interface referencing the endpoint TAP/MAC. Operators must serialize vNET operations with external libvirt start/stop and device-edit operations.
- TAP and bridge names are limited by Linux interface name length; derive short deterministic names from endpoint identity and verify collision handling.
- A VM can forge MAC and IP traffic; enforce the persisted MAC/address and endpoint membership at the router-facing interface.
- A busy TAP blocks creation or removal when vNET cannot acquire its sole queue. Reconciliation may leave an existing guest queue open only after verifying the persistent single-queue TAP's ownership, type, bridge membership, and reciprocal router-veth topology; if any check fails, it must fail closed. A busy detach must be rejected before changing forwarding or stopping private DNS. Unexpected bridge ports or foreign link ownership always fail closed.
- VM endpoints share the host kernel and are not a VM escape or filesystem isolation boundary.
- The integration requires Linux root networking privileges for setup; libvirt/QEMU need only the permissions required to open the pre-created TAP.

## Acceptance criteria

- Unit coverage for attachment persistence/migration, deterministic interface names, XML generation, ownership validation, and cleanup refusal for active or foreign devices.
- Privileged Linux tests for TAP creation, dedicated bridge/veth wiring, endpoint route/address and firewall state, same-revision drift repair, restart recovery, and idempotent detach.
- A libvirt/QEMU acceptance test boots or attaches a guest, verifies its assigned interface and address, allows a configured flow, denies an unconfigured flow, exercises DNS, then stops the guest and confirms cleanup.
- IPv6 behavior is tested where the network has an IPv6 subnet; no unsupported family may silently bypass policy.
- Update `docs/IMPLEMENTATION_STATUS.md`, `docs/API.md` or a new VM integration guide, and CI/development setup instructions with the supported scope and observed test evidence.

## Builder decisions

- Use the existing helper and endpoint dataplane lifecycle rather than adding a separate privileged VM daemon.
- Keep VM guest address configuration static and explicit for the first version.
- Use one isolated bridge per VM to carry TAP frames to the endpoint-specific router veth; no guest-to-guest L2 adjacency is introduced.
- Implement and test local Linux/libvirt support before extending controller-assigned remote endpoint semantics.
- Require a domain UUID so endpoint state can be tied to the intended libvirt object; allow multiple endpoints per domain only with distinct MAC addresses. Use libvirt's system connection to refuse detach while that domain is active or still references the endpoint TAP/MAC.
- Keep guest address configuration outside vNET; the CLI prints the exact settings to apply in the guest and emits only host-side interface XML.
