#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
export LC_ALL=C

cli=$(realpath "${1:-target/debug/vnet}")
helper=$(realpath "${2:-target/debug/vnet-helper}")
family=${3:-both}
case "$family" in
  both) bash "$0" "$cli" "$helper" 4; exec bash "$0" "$cli" "$helper" 6 ;;
  4) network_cidr=10.231.0.0/16; front=10.231.1.0/24; back=10.231.2.0/24
     address=10.231.1.23; peer=10.231.2.2; url_host=$peer; record=A ;;
  6) network_cidr=fd31:231::/48; front=fd31:231:0:1::/64; back=fd31:231:0:2::/64
     address=fd31:231:0:1::23; peer=fd31:231:0:2::1; url_host="[$peer]"; record=AAAA ;;
  *) echo 'expected address family 4, 6, or both' >&2; exit 2 ;;
esac
[[ $EUID == 0 && $(uname -m) == x86_64 && -c /dev/net/tun && -x $cli && -x $helper ]]
virsh_system() { virsh -c qemu:///system "$@"; }
virsh_system list --all >/dev/null
release=${VNET_GUEST_KERNEL_RELEASE:-$(uname -r)}
kernel="/boot/vmlinuz-$release"
[[ -r $kernel && -d /lib/modules/$release ]] || {
  echo "Set VNET_GUEST_KERNEL_RELEASE to an installed x86_64 kernel with matching modules" >&2; exit 2;
}
type=${VNET_QEMU_TYPE:-auto}
if [[ $type == auto ]]; then
  type=qemu
  if [[ -r /dev/kvm && -w /dev/kvm ]]; then type=kvm; fi
fi
[[ $type == kvm || $type == qemu ]]

uuid=$(cat /proc/sys/kernel/random/uuid)
tag=${uuid%%-*}
network="vmtest${uuid//-/}"
router=$(python3 - "$network" <<'PY'
import hashlib, sys
name = sys.argv[1].encode()
print("vnet-r-" + hashlib.sha256(len(name).to_bytes(8, "big") + name).hexdigest()[:16])
PY
)
[[ ! -e /run/netns/$router && ! -L /run/netns/$router ]] || {
  echo "Refusing to use pre-existing router $router" >&2; exit 1;
}
domain="vnet-test-$uuid"
mac="52:54:${tag:0:2}:${tag:2:2}:${tag:4:2}:${tag:6:2}"
tmp=$(mktemp -d /var/tmp/vnet-libvirt.XXXXXXXX)
guest="$tmp/guest"
db="$tmp/state/vnet.db"
export VNET_HELPER_SOCKET="$tmp/helper.sock" VNET_PUBLICATION_LOCK_GID=0
vnet() { "$cli" --db "$db" "$@"; }
detach() { vnet vm detach --network "$network" --name guest --domain "$uuid"; }
helper_pid="" server_pids=() defined=false applied=false
foreign="vf$tag"
remove_foreign() {
  if [[ -f /sys/class/net/$foreign/ifalias && $(cat "/sys/class/net/$foreign/ifalias") == "$uuid" ]]; then
    ip link del "$foreign"
  fi
}

cleanup() {
  local status=$? preserve=false
  trap - EXIT
  set +e
  if (( status )); then
    for log in "$tmp/helper.log" "$guest/serial"; do [[ ! -f $log ]] || tail -n 80 "$log" >&2; done
  fi
  for pid in "${server_pids[@]}"; do kill "$pid"; wait "$pid"; done 2>/dev/null
  remove_foreign || preserve=true
  if $defined; then
    if [[ $(virsh_system domstate "$uuid") == 'shut off' ]] || virsh_system destroy "$uuid" >/dev/null; then
      virsh_system undefine "$uuid" >/dev/null || preserve=true
    else
      preserve=true
    fi
  fi
  if $applied; then
    vnet network delete "$network" >/dev/null || preserve=true
  fi
  if [[ -n $helper_pid ]]; then kill "$helper_pid"; wait "$helper_pid"; fi
  if $preserve; then
    echo "Cleanup incomplete for $domain / $network; retained state and logs at $tmp" >&2
    status=1
  else
    rm -rf -- "$tmp"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Only the boot artifacts and serial log are traversable by the QEMU account.
chmod 711 "$tmp"
install -d -m 755 "$guest"
install -d -m 2770 "$tmp/state"
install -m 600 /dev/null "$db"
install -m 755 "$helper" "$tmp/vnet-helper"
start_helper() {
  "$tmp/vnet-helper" --database "$db" --socket "$VNET_HELPER_SOCKET" --socket-gid 0 --allow-uid 0 >>"$tmp/helper.log" 2>&1 &
  helper_pid=$!
  for _ in {1..100}; do
    kill -0 "$helper_pid" || return 1
    if ss -xlH | grep -F -- "$VNET_HELPER_SOCKET" >/dev/null; then return; fi
    sleep .1
  done
  echo 'Helper failed to listen' >&2; return 1
}
start_helper
cat >"$tmp/network.toml" <<EOF
[network]
name = "$network"
cidr = "$network_cidr"
default_policy = "deny"
encryption = "wireguard"
[[subnets]]
name = "front"
cidr = "$front"
[[subnets]]
name = "back"
cidr = "$back"
[[policies]]
name = "allowed-http"
source = "front"
destination = "back"
protocol = "tcp"
ports = [18080]
action = "allow"
[dns]
enabled = true
domain = "guest.test"
EOF
applied=true
vnet apply "$tmp/network.toml"
vnet endpoint create "$network" back service
ns=$(vnet endpoint namespace "$network" service)
for port in 18080 18081; do
  ip netns exec "$ns" python3 -m http.server "$port" --bind "$peer" --directory "$guest" >"$tmp/http-$port.log" 2>&1 &
  server_pids+=("$!")
done
echo initial >"$guest/phase"
for port in 18080 18081; do
  ip netns exec "$ns" curl --noproxy '*' -gfsS --retry 5 --retry-connrefused --max-time 3 "http://$url_host:$port/phase" | grep -qx initial
done

# No disk, firmware volume, default network, or pre-existing domain is used.
install -m 644 "$kernel" "$guest/kernel"
touch "$guest/serial" "$guest/initrd"
cat >"$tmp/domain.xml" <<EOF
<domain type='$type'>
  <name>$domain</name><uuid>$uuid</uuid><memory unit='MiB'>384</memory><vcpu>1</vcpu>
  <os><type arch='x86_64' machine='pc'>hvm</type>
    <kernel>$guest/kernel</kernel><initrd>$guest/initrd</initrd>
    <cmdline>console=ttyS0 quiet panic=-1 rdinit=/init net.ifnames=0</cmdline></os>
  <devices><serial type='file'><source path='$guest/serial'/><target port='0'/></serial></devices>
</domain>
EOF
if virsh_system dominfo "$domain" >/dev/null 2>&1 || virsh_system dominfo "$uuid" >/dev/null 2>&1; then
  echo 'Refusing to redefine an existing domain' >&2; exit 1
fi
virsh_system define "$tmp/domain.xml"
defined=true
vnet vm attach --domain "$uuid" --network "$network" --subnet front --name guest \
  --mac "$mac" --address "$address" --format json >"$tmp/receipt"
jq -e --arg address "$address" --arg mac "$mac" --arg uuid "$uuid" \
  '.address == $address and .mac == $mac and .domain_uuid == $uuid' "$tmp/receipt" >/dev/null
tap=$(jq -er .tap_name "$tmp/receipt")
owner=$(cat "/sys/class/net/$tap/ifalias")
[[ $owner == vnet-vm:* ]]
bridge=$(basename "$(readlink -e "/sys/class/net/$tap/master")")
mapfile -t owned < <(ip -j link | jq -r --arg owner "$owner" '.[] | select(.ifalias == $owner) | .ifname')
[[ ${#owned[@]} == 3 && -d /sys/class/net/$bridge/bridge ]]
router_link=$(ip -j -n "$router" link | jq -er --arg owner "$owner" '.[] | select(.ifalias == $owner) | .ifname')
jq -er .libvirt_xml "$tmp/receipt" | sed "/<\/interface>/i\  <model type='virtio'/>" >"$tmp/interface.xml"
virsh_system attach-device "$uuid" "$tmp/interface.xml" --config

root="$tmp/initramfs"
mkdir -p "$root"/{bin,dev,proc,sys,etc,modules}
install -m 755 "$(command -v busybox)" "$root/bin/busybox"
ln -s busybox "$root/bin/sh"
# Load only the guest NIC driver and its dependencies, in dependency order.
for module in virtio_pci virtio_net; do modprobe --set-version "$release" --show-depends "$module"; done >"$tmp/deps"
awk '$1 == "insmod" && !seen[$2]++ {print $2}' "$tmp/deps" | while read -r path; do
  file=${path##*/}; file=${file%%.ko*}.ko
  case "$path" in
    *.xz) xzcat "$path" ;; *.zst) zstdcat "$path" ;; *.gz) zcat "$path" ;; *.ko) cat "$path" ;; *) exit 1 ;;
  esac >"$root/modules/$file"
  echo "/modules/$file" >>"$root/modules/load"
done
touch "$root/modules/load"
cat >"$root/settings" <<EOF
address=$address/$(jq -er .prefix_length "$tmp/receipt")
gateway=$(jq -er .gateway "$tmp/receipt")
dns=$(jq -er .dns_address "$tmp/receipt")
fqdn=service.$(jq -er .dns_domain "$tmp/receipt")
mac=$mac
record=$record
peer=$peer
url_host='$url_host'
EOF
cat >"$root/init" <<'INIT'
#!/bin/sh
set -eu
/bin/busybox --install -s /bin
export PATH=/bin
mount -t devtmpfs dev /dev
exec >/dev/ttyS0 2>&1
mount -t proc proc /proc
mount -t sysfs sys /sys
while read -r module; do insmod "$module"; done </modules/load
. /settings
test "$(cat /sys/class/net/eth0/address)" = "$mac"
ip link set eth0 up
ip addr add "$address" dev eth0
ip route add default via "$gateway" dev eth0
while :; do
  if nslookup -type="$record" "$fqdn" "$dns" | grep -F "$peer" >/dev/null &&
     phase=$(timeout 5 wget -qO- "http://$url_host:18080/phase"); then
    if timeout 3 wget -qO- "http://$url_host:18081/phase"; then echo VNET_POLICY_FAILED; exit 1; fi
    echo "VNET_PASS $phase"
  fi
  sleep 1
done
INIT
chmod 755 "$root/init"
(cd "$root" && find . -print0 | cpio --quiet -0 -o -H newc | gzip -1) >"$guest/initrd"
virsh_system start "$uuid"

await_guest() {
  for _ in {1..120}; do
    if grep -Fq 'VNET_POLICY_FAILED' "$guest/serial"; then return 1; fi
    if grep -Fq "VNET_PASS $1" "$guest/serial"; then return; fi
    sleep 1
  done
  echo "Guest did not confirm $1 IPv$family traffic" >&2; return 1
}
expect_detach_error() {
  if detach >"$tmp/detach-error" 2>&1; then echo 'Unexpectedly detached guest' >&2; return 1; fi
  grep -F -- "$1" "$tmp/detach-error" || { cat "$tmp/detach-error" >&2; return 1; }
}
await_guest initial
expect_detach_error VmDomainActive
kill "$helper_pid"; wait "$helper_pid" || true
helper_pid=""
start_helper
vnet apply "$tmp/network.toml"
echo recovered >"$guest/phase"
await_guest recovered
virsh_system destroy "$uuid"
expect_detach_error VmInterfaceInUse
virsh_system detach-device "$uuid" "$tmp/interface.xml" --config
ip link add "$foreign" type dummy
ip link set "$foreign" alias "$uuid"
ip link set "$foreign" master "$bridge"
expect_detach_error ReconcileFailed
[[ $(cat "/sys/class/net/$foreign/ifalias") == "$uuid" &&
   $(basename "$(readlink -e "/sys/class/net/$foreign/master")") == "$bridge" ]]
for link in "${owned[@]}"; do [[ $(cat "/sys/class/net/$link/ifalias") == "$owner" ]]; done
ip link set "$foreign" nomaster
detach
detach
for link in "${owned[@]}"; do [[ ! -e /sys/class/net/$link ]]; done
ip -j -n "$router" link | jq -e --arg link "$router_link" 'all(.[]; .ifname != $link)' >/dev/null
[[ $(cat "/sys/class/net/$foreign/ifalias") == "$uuid" ]]
virsh_system undefine "$uuid"
defined=false
vnet network delete "$network"
applied=false
[[ ! -e /run/netns/$ns && ! -e /run/netns/$router ]]
echo "System-libvirt $type guest passed IPv$family policy, DNS, helper restart and cleanup"
