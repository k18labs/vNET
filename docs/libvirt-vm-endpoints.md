# Local libvirt VM endpoints

A VM endpoint joins one subnet of a locally managed vNET network. The helper binds the endpoint to a persistent system-libvirt domain UUID and NIC MAC. It creates a single-queue TAP, a dedicated bridge and a veth pair leading to the network's router namespace. Each guest NIC gets its own router interface for routing, policy and source-address checks. A domain can have several endpoints with distinct MACs.

## Host setup

Use Linux with system libvirt's QEMU driver (`qemu:///system`), `/usr/bin/virsh`, a working `/dev/net/tun`, Linux bridges with VLAN filtering, network namespaces, iproute2, nftables and conntrack. Libvirt added unmanaged pre-created Ethernet targets in 5.7.0. The root helper needs permission to inspect the system domain and manage its links. The domain administrator needs libvirt permission to edit the persistent domain and start it. Libvirt must be able to open the prepared TAP for QEMU. [Libvirt Ethernet interface reference](https://libvirt.org/formatdomain.html#generic-ethernet-connection)

Provision the helper's socket, allowlisted operator UID, operator-group publication lock and database as described in the [local helper setup](API.md#local-privileged-helper). Run the CLI from the helper's host network namespace with the same database. VM attachment requires the helper even for root. Session libvirt, remotely assigned endpoints, live device changes and VM migration are outside the supported scope.

## Attach before starting the domain

Apply the vNET network and subnet, define the persistent domain, and shut it down. Serialize libvirt starts, stops and interface edits with vNET operations. The helper inspects domain state and persistent XML while holding vNET's writer locks. External libvirt administrators must coordinate their own changes.

This example uses an existing domain named `lab-vm`, network `lab` and subnet `front`. Choose a unique unicast MAC for this NIC. Omit `--address` for automatic allocation, or supply an available IPv4 or IPv6 address from the named subnet.

```sh
db=/var/lib/vnet/vnet.db
uuid=$(virsh -c qemu:///system domuuid lab-vm)
vnet --db "$db" vm attach --domain "$uuid" --network lab --subnet front \
  --name build-vm --mac 52:54:00:2a:10:01 --format json > receipt.json
jq -er '.libvirt_xml' receipt.json > interface.xml
virsh -c qemu:///system attach-device "$uuid" interface.xml --config
virsh -c qemu:///system start "$uuid"
```

Save the receipt and interface file. The default text output provides the same guest settings and XML. The generated stanza uses the assigned TAP name and MAC, as in this example. Choose a guest-supported emulated NIC model if needed, such as `<model type='virtio'/>`.

```xml
<interface type='ethernet'>
  <mac address='52:54:00:2a:10:01'/>
  <target dev='vt0123456789ab' managed='no'/>
</interface>
```

Configure the NIC inside the guest using `address/prefix_length` from the receipt. Set a route through `gateway` for the destinations the guest should reach. For a single-NIC guest using vNET as its default route, an IPv4 receipt with `10.231.1.23/24` and gateway `10.231.1.1` translates to the following Linux commands.

```sh
ip link set eth0 up
ip addr add 10.231.1.23/24 dev eth0
ip route add default via 10.231.1.1 dev eth0
```

For IPv6 use the assigned IPv6 prefix and gateway with `ip -6 addr` and `ip -6 route`. If DNS is enabled, configure the guest resolver with `dns_address` and optional search suffix `dns_domain`. Ensure that DNS address is routed through this NIC. Otherwise the JSON DNS fields are null. Configure persistence through the guest OS. vNET does not supply DHCP, provision the guest, or change its OS configuration.

## Detach after stopping the domain

Shut down the guest and wait for `virsh domstate` on the system connection to report `shut off`. Remove its persistent interface reference before detaching the endpoint.

```sh
virsh -c qemu:///system detach-device "$uuid" interface.xml --config
vnet --db "$db" vm detach --domain "$uuid" --network lab --name build-vm
```

An active domain or a remaining persistent reference to the TAP or MAC blocks detach. Cleanup also checks the persisted identity, interface aliases, bridge membership, reciprocal veth topology and TAP queue. If it reports a conflict, inspect the devices and remove the conflicting consumer or foreign bridge membership under its owner's control, then retry. A completed detach can be repeated. To recover traffic and private DNS after a helper restart, reapply the same network configuration through the helper.

## Run the guest acceptance

On a disposable privileged x86-64 Linux host, provide a working system-libvirt daemon, an installed bootable kernel under `/boot/vmlinuz-RELEASE` and matching modules under `/lib/modules/RELEASE`. The test builds a diskless initramfs with the distribution's static BusyBox and virtio drivers. Kernel, modules and BusyBox are used locally under their distribution licenses. The repository ships only the Apache-2.0 test script. The CI package list is in [the libvirt-vm job](../.github/workflows/ci.yml).

```sh
cargo build --locked -p vnet-cli -p vnet-helper
sudo bash tests/integration/libvirt_vm.sh target/debug/vnet target/debug/vnet-helper
```

The harness defaults to the running kernel release. Set `VNET_GUEST_KERNEL_RELEASE` in the root environment when testing with a different installed guest kernel. It selects KVM when `/dev/kvm` is accessible and QEMU software emulation otherwise. Set `VNET_QEMU_TYPE=qemu` to force TCG when nested virtualization is unavailable. The two runs exercise separate IPv4 and IPv6 networks. Each guest resolves a peer, connects to an allowed HTTP listener and is denied access to a second working listener. It repeats those checks after a helper restart. The harness tests active and configured-interface detach guards, a foreign bridge port, and idempotent cleanup.
