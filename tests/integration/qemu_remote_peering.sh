#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Two independent Linux guests with SSH control and an isolated UDP relay.
# The relay carries only virtual host-relayed WireGuard UDP; this is not a
# physical multi-host underlay test.
set -euo pipefail
export LC_ALL=C
umask 077

[[ $EUID == 0 ]] || { echo "run as root; this fixture builds ext4 guest images" >&2; exit 2; }
[[ $(uname -m) == x86_64 ]] || { echo "requires an x86_64 Linux host" >&2; exit 2; }
for cmd in qemu-system-x86_64 debootstrap dpkg-deb mkfs.ext4 python3 ssh ssh-keygen scp timeout ip nft sysctl openssl curl sha256sum wg tar; do
  command -v "$cmd" >/dev/null || { echo "missing prerequisite: $cmd" >&2; exit 2; }
done

repo_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
guest_check="$repo_root/tests/integration/qemu/remote_peering_guest.sh"
source "$repo_root/tests/integration/qemu/guest_distribution.sh"
guest_distribution=${VNET_QEMU_GUEST_DISTRIBUTION:-ubuntu-24.04}
vnet_qemu_guest_config "$guest_distribution"
mirror=${VNET_QEMU_MIRROR:-${VNET_UBUNTU_MIRROR:-$VNET_QEMU_DEFAULT_MIRROR}}
target_dir=${VNET_TARGET_DIR:-target}
[[ $target_dir == /* ]] || target_dir="$repo_root/$target_dir"
version=$(awk -F '"' '/^version = / { print $2; exit }' "$repo_root/Cargo.toml")
package=${VNET_QEMU_PACKAGE:-"$target_dir/packages/vnet_${version}_amd64.deb"}
[[ -r $package ]] || { echo "build the Debian package with bash packaging/deb/build.sh, or set VNET_QEMU_PACKAGE" >&2; exit 2; }
workload_family=${VNET_QEMU_WORKLOAD_FAMILY:-4}
case "$workload_family" in
  4)
    cidr_a=10.90.0.0/16; subnet_a=10.90.1.0/24; tunnel_a=172.31.2.1/32
    cidr_b=10.91.0.0/16; subnet_b=10.91.1.0/24; tunnel_b=172.31.2.2/32
    host_prefix=32
    ;;
  6)
    cidr_a=fd42:90::/32; subnet_a=fd42:90:1::/64; tunnel_a=fd42:ffff::1/128
    cidr_b=fd42:91::/32; subnet_b=fd42:91:1::/64; tunnel_b=fd42:ffff::2/128
    host_prefix=128
    ;;
  *) echo "VNET_QEMU_WORKLOAD_FAMILY must be 4 or 6" >&2; exit 2 ;;
esac
guest_a_check_args=()
dataplane_test_bin=${VNET_QEMU_DATAPLANE_TEST_BIN:-}
[[ -f $dataplane_test_bin && -r $dataplane_test_bin && -x $dataplane_test_bin ]] || {
  echo "set VNET_QEMU_DATAPLANE_TEST_BIN to the executable built by cargo test -p vnet-dataplane --lib --no-run" >&2
  exit 2
}
overlay_test_bin=${VNET_QEMU_OVERLAY_TEST_BIN:-}
[[ -f $overlay_test_bin && -r $overlay_test_bin && -x $overlay_test_bin ]] || {
  echo "set VNET_QEMU_OVERLAY_TEST_BIN to the executable built by cargo test -p vnet-overlay --lib --no-run" >&2
  exit 2
}
guest_a_check_args=(recovery-acceptance)
if [[ ( $guest_distribution == ubuntu-24.04 || $guest_distribution == debian-13 ) && $workload_family == 4 ]]; then
  guest_a_check_args=(local-acceptance)
fi
echo "QEMU_WORKLOAD_FAMILY: IPv$workload_family"
echo "QEMU_GUEST_DISTRIBUTION: $guest_distribution ($VNET_QEMU_GUEST_SUITE)"
echo "QEMU_VERSION: $(qemu-system-x86_64 --version | sed -n '1p')"
source_revision=${VNET_SOURCE_REVISION:-}
source_dirty=${VNET_SOURCE_DIRTY:-}
if [[ -z $source_revision ]] && command -v git >/dev/null && git -C "$repo_root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  source_revision=$(git -C "$repo_root" rev-parse HEAD)
  [[ -n $source_dirty ]] || source_dirty=$( [[ -n $(git -C "$repo_root" status --porcelain) ]] && echo true || echo false )
fi
echo "VNET_SOURCE_REVISION: ${source_revision:-unavailable}"
echo "VNET_SOURCE_DIRTY: ${source_dirty:-unknown}"
tmp=$(mktemp -d /var/tmp/vnet-qemu-peering.XXXXXXXX)
chmod 700 "$tmp"
tag=$(( $$ % 1000000 ))
relay_ns="vpr$tag"
host_ctrl_if="vch$tag"
relay_ctrl_if="vcr$tag"
tap_a="vta$tag"
tap_b="vtb$tag"
host_ctrl_ip=10.243.254.1
relay_ctrl_ip=10.243.254.2
relay_a_ip=198.18.1.1
guest_a_underlay=198.18.1.2
relay_b_ip=198.18.2.1
guest_b_underlay=198.18.2.2
port_a=51830
port_b=51831
net_a="qpea$tag"
net_b="qpeb$tag"
controller_id=qemu-peering
daemon_pid=""
relay_pid=""
qemu_pids=()
relay_created=false
host_ctrl_created=false
host_ip_forward_before=$(sysctl -n net.ipv4.ip_forward)
host_ipv6_forward_before=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo unavailable)
nft_snapshot() {
  nft -j list ruleset | python3 -c 'import json,sys; norm=lambda x: ({k:norm(v) for k,v in x.items() if k != "counter"} if isinstance(x,dict) else [norm(v) for v in x] if isinstance(x,list) else x); print(json.dumps(norm(json.load(sys.stdin)),sort_keys=True))' | sha256sum | awk '{print $1}'
}
host_nft_before=$(nft_snapshot)

cleanup() {
  local result=$?
  local pid_file child_pid
  trap - EXIT
  set +e
  # Terminate the timeout child inside the relay namespace, then let its
  # supervisor wait/reap it before we remove the namespace.
  for name in a b; do
    pid_file="$tmp/guest-$name.timeout.pid"
    if [[ -s $pid_file ]]; then
      child_pid=$(cat "$pid_file")
      if [[ -r /proc/$child_pid/cmdline ]] && tr '\0' ' ' <"/proc/$child_pid/cmdline" | grep -Fq "$tmp/guest-$name.serial"; then
        kill "$child_pid" 2>/dev/null
      fi
    fi
  done
  if [[ -n $relay_pid ]]; then
    kill -CONT "$relay_pid" 2>/dev/null
    kill "$relay_pid" 2>/dev/null
  fi
  [[ -z $daemon_pid ]] || kill "$daemon_pid" 2>/dev/null
  for pid in "${qemu_pids[@]}" "$relay_pid" "$daemon_pid"; do
    [[ -z $pid ]] || wait "$pid" 2>/dev/null
  done
  if $host_ctrl_created; then ip link del "$host_ctrl_if" 2>/dev/null; fi
  if $relay_created; then ip netns del "$relay_ns" 2>/dev/null; fi
  host_ip_forward_after=$(sysctl -n net.ipv4.ip_forward)
  host_ipv6_forward_after=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo unavailable)
  host_nft_after=$(nft_snapshot)
  if [[ $host_ip_forward_after != "$host_ip_forward_before" || $host_ipv6_forward_after != "$host_ipv6_forward_before" || $host_nft_after != "$host_nft_before" ]]; then
    echo "host forwarding/firewall state changed during QEMU fixture" >&2
    result=1
  fi
  if (( result != 0 )); then
    for log in "$tmp"/guest-*.serial "$tmp"/guest-*.qemu.log "$tmp"/guest-*.ssh.log "$tmp"/guest-*.suspend-diagnostic.log "$tmp"/relay.log "$tmp"/relay.stdout "$tmp"/vnetd.log "$tmp"/provision.log; do
      if [[ -f $log ]]; then echo "--- $log ---" >&2; tail -n 100 "$log" >&2; fi
    done
    if [[ -n ${VNET_QEMU_DIAGNOSTICS_DIR:-} ]]; then
      install -d -m 755 "$VNET_QEMU_DIAGNOSTICS_DIR"
      for log in "$tmp"/guest-*.serial "$tmp"/guest-*.qemu.log "$tmp"/guest-*.ssh.log "$tmp"/guest-*.suspend-diagnostic.log; do
        [[ -f $log ]] && install -m 644 "$log" "$VNET_QEMU_DIAGNOSTICS_DIR/$(basename "$log")"
      done
    fi
    echo "Preserving failed QEMU peering fixture data at $tmp" >&2
  else
    rm -rf -- "$tmp"
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

dpkg-deb -x "$package" "$tmp/package"
vnetd_bin="$tmp/package/usr/sbin/vnetd"
echo "VNETD_SHA256: $(sha256sum "$vnetd_bin" | awk '{print $1}')"
echo "VNET_AGENT_SHA256: $(sha256sum "$tmp/package/usr/sbin/vnet-agent" | awk '{print $1}')"

ip netns add "$relay_ns"
relay_created=true
ip link add "$host_ctrl_if" type veth peer name "$relay_ctrl_if"
host_ctrl_created=true
ip link set "$relay_ctrl_if" netns "$relay_ns"
ip addr add "$host_ctrl_ip/30" dev "$host_ctrl_if"
ip link set "$host_ctrl_if" up
ip -n "$relay_ns" link set lo up
ip -n "$relay_ns" addr add "$relay_ctrl_ip/30" dev "$relay_ctrl_if"
ip -n "$relay_ns" link set "$relay_ctrl_if" up
ip netns exec "$relay_ns" sysctl -q -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
ip netns exec "$relay_ns" ip tuntap add dev "$tap_a" mode tap
ip netns exec "$relay_ns" ip tuntap add dev "$tap_b" mode tap
ip -n "$relay_ns" addr add "$relay_a_ip/30" dev "$tap_a"
ip -n "$relay_ns" addr add "$relay_b_ip/30" dev "$tap_b"
ip -n "$relay_ns" link set "$tap_a" up
ip -n "$relay_ns" link set "$tap_b" up

make_cert() {
  local name="$1" eku="$2" san="${3:-}"
  openssl req -new -newkey rsa:2048 -nodes -keyout "$tmp/$name.key" -out "$tmp/$name.csr" -subj "/CN=$name" >/dev/null 2>&1
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=%s\n%s\n' "$eku" "$san" >"$tmp/$name.ext"
  openssl x509 -req -in "$tmp/$name.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -out "$tmp/$name.crt" -days 2 -sha256 -extfile "$tmp/$name.ext" >/dev/null 2>&1
  chmod 600 "$tmp/$name.key"
}
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/ca.key" -out "$tmp/ca.crt" -days 2 -sha256 \
  -subj /CN=vnet-qemu-test-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1
chmod 600 "$tmp/ca.key"
make_cert server serverAuth "subjectAltName=IP:$host_ctrl_ip"
make_cert admin clientAuth
make_cert peer-a clientAuth
make_cert peer-b clientAuth
wg genkey >"$tmp/a.wg.key"; wg pubkey <"$tmp/a.wg.key" >"$tmp/a.wg.pub"
wg genkey >"$tmp/b.wg.key"; wg pubkey <"$tmp/b.wg.key" >"$tmp/b.wg.pub"
chmod 600 "$tmp"/*.wg.key
token=$(openssl rand -hex 24)
printf '%s\n' "$token" >"$tmp/token"
chmod 600 "$tmp/token"
controller_port=$(python3 - "$host_ctrl_ip" <<'PY'
import socket,sys
s=socket.socket(); s.bind((sys.argv[1],0)); print(s.getsockname()[1]); s.close()
PY
)
cat >"$tmp/admin.curl" <<EOF
cacert = "$tmp/ca.crt"
cert = "$tmp/admin.crt"
key = "$tmp/admin.key"
header = "Authorization: Bearer $token"
silent
show-error
EOF
chmod 600 "$tmp/admin.curl"
"$vnetd_bin" --db "$tmp/control.db" --identity-db "$tmp/identity.db" \
  --listen "$host_ctrl_ip:$controller_port" --tls-cert "$tmp/server.crt" --tls-key "$tmp/server.key" \
  --client-ca "$tmp/ca.crt" --api-token-file "$tmp/token" --agent-controller-id qemu-peering \
  --agent-lease-seconds 300 >"$tmp/vnetd.log" 2>&1 &
daemon_pid=$!
admin_curl() { curl --config "$tmp/admin.curl" "$@"; }
for _ in $(seq 1 100); do
  admin_curl -fsS "https://$host_ctrl_ip:$controller_port/healthz" >/dev/null 2>&1 && break
  kill -0 "$daemon_pid" || { echo "vnetd failed to start" >&2; tail -n 80 "$tmp/vnetd.log" >&2; exit 1; }
  sleep .1
done
admin_curl -fsS "https://$host_ctrl_ip:$controller_port/healthz" >/dev/null
ssh_ports=$(ip netns exec "$relay_ns" python3 - "$relay_ctrl_ip" <<'PY'
import socket,sys
ports=[]
for _ in range(2):
    s=socket.socket(); s.bind((sys.argv[1],0)); ports.append(s.getsockname()[1]); s.close()
while ports[0] == ports[1]:
    s=socket.socket(); s.bind((sys.argv[1],0)); ports[1]=s.getsockname()[1]; s.close()
print(*ports)
PY
)
read -r ssh_port_a ssh_port_b <<<"$ssh_ports"
[[ $ssh_port_a != "$ssh_port_b" ]]
ssh-keygen -q -t ed25519 -N '' -f "$tmp/ssh_key" -C vnet-qemu-acceptance
chmod 600 "$tmp/ssh_key"

# Two point-to-point TAP links terminate in the relay namespace. The process
# forwards only packets from the configured guest addresses and WG ports.
cat >"$tmp/udp_relay.py" <<'PY'
import selectors,socket,sys
ip_a,guest_a,ip_b,guest_b,log_path=sys.argv[1:]
port_a,port_b=51830,51831
sock_a=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sock_a.bind((ip_a,port_a))
sock_b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); sock_b.bind((ip_b,port_b))
selector=selectors.DefaultSelector(); selector.register(sock_a,selectors.EVENT_READ,'a'); selector.register(sock_b,selectors.EVENT_READ,'b')
with open(log_path,'a',buffering=1) as log:
    log.write(f'udp relay ready {ip_a}:{port_a}<->{ip_b}:{port_b}\n')
    while True:
        for key,_ in selector.select():
            data,src=key.fileobj.recvfrom(65535)
            if key.data=='a' and src==(guest_a,port_a): sock_b.sendto(data,(guest_b,port_b))
            elif key.data=='b' and src==(guest_b,port_b): sock_a.sendto(data,(guest_a,port_a))
            else: log.write(f'dropped unexpected source={src}\n')
PY
ip netns exec "$relay_ns" python3 -u "$tmp/udp_relay.py" "$relay_a_ip" "$guest_a_underlay" \
  "$relay_b_ip" "$guest_b_underlay" "$tmp/relay.log" >"$tmp/relay.stdout" 2>&1 &
relay_pid=$!
for _ in $(seq 1 50); do
  grep -Fq 'udp relay ready' "$tmp/relay.log" 2>/dev/null && break
  kill -0 "$relay_pid" || { echo "UDP relay failed to start" >&2; tail -n 80 "$tmp/relay.stdout" >&2; exit 1; }
  sleep .1
done
grep -Fq 'udp relay ready' "$tmp/relay.log"

# Build one guest template, then clone it for separate guest identities/disks.
rootfs_cache=${VNET_QEMU_GUEST_ROOTFS_CACHE:-}
if [[ -n ${VNET_UBUNTU_ROOTFS_CACHE:-} ]]; then
  [[ $guest_distribution == ubuntu-24.04 && -z $rootfs_cache ]] || {
    echo "VNET_UBUNTU_ROOTFS_CACHE is only supported for the default Ubuntu guest; use VNET_QEMU_GUEST_ROOTFS_CACHE" >&2
    exit 2
  }
  rootfs_cache=$VNET_UBUNTU_ROOTFS_CACHE
fi
template=${rootfs_cache:-"$tmp/$VNET_QEMU_GUEST_SUITE-template"}
if [[ -z $rootfs_cache ]]; then
  mkdir -p "$template"
  debootstrap --arch=amd64 --variant=minbase \
    --include=systemd-sysv,dbus,initramfs-tools,openssh-server,iproute2,nftables,wireguard-tools,conntrack,curl,ca-certificates,python3,procps \
    "$VNET_QEMU_GUEST_SUITE" "$template" "$mirror" >"$tmp/provision.log" 2>&1 || {
      tail -n 100 "$tmp/provision.log" >&2
      exit 1
    }
  chroot "$template" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get update >>"$tmp/provision.log" 2>&1
  chroot "$template" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$VNET_QEMU_KERNEL_PACKAGE" >>"$tmp/provision.log" 2>&1
  chroot "$template" /usr/bin/env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends iputils-ping >>"$tmp/provision.log" 2>&1
  chroot "$template" apt-get clean >>"$tmp/provision.log" 2>&1
else
  [[ -f "$template/etc/os-release" && -d "$template/boot" ]] || {
    echo "VNET_QEMU_GUEST_ROOTFS_CACHE must point to an installed $guest_distribution rootfs" >&2
    exit 2
  }
  echo "Using cached $guest_distribution guest rootfs at $template" >"$tmp/provision.log"
fi
template_id=$(sed -n 's/^ID=//p' "$template/etc/os-release" | tr -d '"' | tail -n 1)
template_version=$(sed -n 's/^VERSION_ID=//p' "$template/etc/os-release" | tr -d '"' | tail -n 1)
[[ $template_id == "$VNET_QEMU_EXPECTED_ID" && $template_version == "$VNET_QEMU_EXPECTED_VERSION_ID" ]] || {
  echo "guest rootfs is $template_id $template_version, expected $VNET_QEMU_EXPECTED_ID $VNET_QEMU_EXPECTED_VERSION_ID" >&2
  exit 2
}
kernel=$(find "$template/boot" -maxdepth 1 -name "$VNET_QEMU_KERNEL_PATTERN" -printf '%f\n' | sort -V | tail -n 1)
[[ -n $kernel ]] || { echo "$guest_distribution guest kernel was not installed" >&2; exit 1; }
guest_release=${kernel#vmlinuz-}
guest_kernel="$template/boot/$kernel"
guest_initrd="$template/boot/initrd.img-$guest_release"
[[ -r $guest_kernel && -r $guest_initrd ]] || { echo "guest kernel/initrd pair is incomplete for $guest_release" >&2; exit 1; }
echo "GUEST_ROOTFS_SHA256: $(tar -C "$template" --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -cf - . | sha256sum | awk '{print $1}')"

prepare_guest() {
  local name="$1" mgmt_mac="$2" underlay_mac="$3" underlay_ip="$4" root="$tmp/root-$1" disk="$tmp/$1-root.ext4"
  cp -a "$template" "$root"
  install -m 644 "$package" "$root/tmp/vnet.deb"
  chroot "$root" dpkg -i /tmp/vnet.deb >>"$tmp/provision.log" 2>&1 || return
  rm -- "$root/tmp/vnet.deb"
  # Only the host runs vnetd, and the agent needs its per-guest configuration.
  chroot "$root" systemctl disable vnetd.service vnet-agent.service >>"$tmp/provision.log" 2>&1 || return
  install -D -m 755 "$guest_check" "$root/usr/local/sbin/vnet-qemu-guest-check"
  if [[ $name == a && ${#guest_a_check_args[@]} -gt 0 ]]; then
    local acceptance_dir="$root/var/tmp/vnet-acceptance"
    mkdir -m 0755 -- "$acceptance_dir" || return
    chown root:root "$acceptance_dir" || return
    install -o root -g root -m 0755 "$repo_root/tests/integration/privileged_helper.sh" "$acceptance_dir/" || return
    install -o root -g root -m 0644 "$repo_root/tests/integration/helper_workload.py" "$acceptance_dir/" || return
    install -o root -g root -m 0755 -- "$dataplane_test_bin" "$acceptance_dir/vnet-dataplane-tests" || return
    install -o root -g root -m 0755 -- "$overlay_test_bin" "$acceptance_dir/vnet-overlay-tests" || return
  fi
  install -d -m 700 "$root/root/.ssh" "$root/etc/ssh/sshd_config.d" "$root/etc/systemd/network" "$root/etc/vnet"
  install -m 600 "$tmp/ssh_key.pub" "$root/root/.ssh/authorized_keys"
  install -m 644 "$tmp/ca.crt" "$root/etc/vnet/ca.crt"
  install -m 644 "$tmp/peer-$name.crt" "$root/etc/vnet/peer.crt"
  install -m 600 "$tmp/peer-$name.key" "$root/etc/vnet/peer.key"
  install -m 600 "$tmp/$name.wg.key" "$root/etc/vnet/wg.key"
  cat >"$root/etc/vnet/peer.curl" <<EOF
cacert = "/etc/vnet/ca.crt"
cert = "/etc/vnet/peer.crt"
key = "/etc/vnet/peer.key"
silent
show-error
EOF
  chmod 600 "$root/etc/vnet/peer.curl"
  cat >"$root/etc/ssh/sshd_config.d/90-vnet-qemu-acceptance.conf" <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
EOF
  cat >"$root/etc/systemd/network/10-vnet-management.network" <<'EOF'
[Match]
MACAddress=52:54:00:00:00:0a

[Network]
Address=10.0.2.15/24
Gateway=10.0.2.2
IPv6AcceptRA=no
ConfigureWithoutCarrier=yes
EOF
  sed -i "s/52:54:00:00:00:0a/$mgmt_mac/" "$root/etc/systemd/network/10-vnet-management.network"
  cat >"$root/etc/systemd/network/11-vnet-underlay.network" <<EOF
[Match]
MACAddress=$underlay_mac

[Network]
Address=$underlay_ip/30
IPv6AcceptRA=no
LinkLocalAddressing=no
ConfigureWithoutCarrier=yes
EOF
  cat >"$root/usr/local/sbin/vnet-qemu-configure-underlay" <<EOF
#!/bin/sh
set -eu
expected_mac='$underlay_mac'
expected_cidr='$underlay_ip/30'
for _ in \$(seq 1 30); do
  ip link show dev eth1 >/dev/null 2>&1 && break
  sleep 1
done
actual_mac=\$(ip -o link show dev eth1 | sed -n 's/.*link\/ether \\([^ ]*\\).*/\\1/p')
[ "\$actual_mac" = "\$expected_mac" ] || {
  echo "eth1 MAC mismatch: expected \$expected_mac, got \$actual_mac" >&2
  exit 1
}
ip link set dev eth1 up
ip address replace "\$expected_cidr" dev eth1
EOF
  chmod 755 "$root/usr/local/sbin/vnet-qemu-configure-underlay"
  cat >"$root/etc/systemd/system/vnet-qemu-underlay.service" <<'EOF'
[Unit]
Description=Configure the isolated vNET QEMU TAP underlay
After=systemd-networkd.service systemd-udev-trigger.service
Before=ssh.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vnet-qemu-configure-underlay
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  install -d -m 755 "$root/etc/modules-load.d" "$root/etc/initramfs-tools"
  printf 'e1000\nvirtio_pci\nvirtio_net\nvirtio_blk\n' >"$root/etc/modules-load.d/vnet-qemu.conf"
  printf 'e1000\nvirtio_pci\nvirtio_net\nvirtio_blk\nwireguard\n' >>"$root/etc/initramfs-tools/modules"
  printf 'wireguard\n' >>"$root/etc/modules-load.d/vnet-qemu.conf"
  chroot "$root" update-initramfs -u -k "$guest_release" >>"$tmp/provision.log" 2>&1
  cat >"$root/usr/local/sbin/vnet-qemu-netdiag" <<'EOF'
#!/bin/sh
{
  echo 'VNET_NETWORK_DIAGNOSTICS_BEGIN'
  ip -br -4 addr || true
  ip route || true
  networkctl status --no-pager || true
  ss -lnpt || true
  journalctl -u systemd-networkd --no-pager || true
  echo 'VNET_NETWORK_DIAGNOSTICS_END'
} >/var/log/vnet-qemu-network.log
cat /var/log/vnet-qemu-network.log
EOF
  chmod 755 "$root/usr/local/sbin/vnet-qemu-netdiag"
  cat >"$root/etc/systemd/system/vnet-qemu-netdiag.service" <<'EOF'
[Unit]
Description=Write QEMU acceptance network diagnostics
After=systemd-networkd.service
Before=ssh.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/vnet-qemu-netdiag
StandardOutput=tty
TTYPath=/dev/ttyS0

[Install]
WantedBy=multi-user.target
EOF
  chroot "$root" systemctl enable systemd-networkd.service ssh.service >>"$tmp/provision.log" 2>&1
  chroot "$root" systemctl enable vnet-qemu-netdiag.service >>"$tmp/provision.log" 2>&1
  chroot "$root" systemctl enable vnet-qemu-underlay.service >>"$tmp/provision.log" 2>&1
  chroot "$root" systemctl set-default multi-user.target >>"$tmp/provision.log" 2>&1
  chroot "$root" /usr/bin/env ssh-keygen -A >>"$tmp/provision.log" 2>&1
  : >"$root/etc/machine-id"
  mkdir -p "$root/var/lib/dbus"
  rm -f "$root/var/lib/dbus/machine-id"
  ln -s /etc/machine-id "$root/var/lib/dbus/machine-id"
  printf '%s\n' "vnet-qemu-$name" >"$root/etc/hostname"
  truncate -s 3G "$disk"
  mkfs.ext4 -q -F -m 0 -d "$root" "$disk"
  printf '%s\n' "$disk"
}

disk_a=$(prepare_guest a 52:54:00:00:00:0a 52:54:00:00:01:0a "$guest_a_underlay")
disk_b=$(prepare_guest b 52:54:00:00:00:0b 52:54:00:00:01:0b "$guest_b_underlay")

start_guest() {
  local name="$1" ssh_port="$2" disk="$3" mgmt_mac="$4" underlay_mac="$5" tap="$6"
  local pid_file="$tmp/guest-$name.timeout.pid"
  local reboot_options=()
  if [[ $name == b ]]; then reboot_options=(-no-reboot); fi
  ip netns exec "$relay_ns" bash -c 'pid_file=$1; shift; timeout 1440 "$@" & child=$!; printf "%s\n" "$child" >"$pid_file"; wait "$child"' \
    _ "$pid_file" qemu-system-x86_64 \
    -machine q35,accel=tcg -global ICH9-LPC.disable_s3=0 -cpu max -m 1536 -smp 2 \
    -kernel "$guest_kernel" -initrd "$guest_initrd" \
    -append 'root=/dev/vda rw console=ttyS0 net.ifnames=0 biosdevname=0 ip=10.0.2.15::10.0.2.2:255.255.255.0::eth0:off mem_sleep_default=deep panic=-1' \
    -drive "file=$disk,format=raw,if=virtio" \
    -netdev "user,id=management,hostfwd=tcp:$relay_ctrl_ip:$ssh_port-10.0.2.15:22" \
    -device "e1000,netdev=management,mac=$mgmt_mac" \
    -netdev "tap,id=underlay,ifname=$tap,script=no,downscript=no" \
    -device "e1000,netdev=underlay,mac=$underlay_mac" \
    -display none -serial "file:$tmp/guest-$name.serial" -monitor none \
    -qmp "unix:$tmp/guest-$name.qmp,server=on,wait=off" "${reboot_options[@]}" \
    >"$tmp/guest-$name.qemu.log" 2>&1 &
  qemu_pids+=("$!")
  for _ in $(seq 1 100); do
    [[ -s $pid_file ]] && return 0
    kill -0 "${qemu_pids[-1]}" 2>/dev/null || { echo "QEMU supervisor for guest $name exited before start" >&2; return 1; }
    sleep .01
  done
  echo "QEMU child PID for guest $name was not recorded" >&2
  return 1
}
capture_qmp_status() {
  local socket_path="$tmp/guest-$1.qmp" output_path="$2"
  python3 - "$socket_path" >"$output_path" <<'PY'
import json
import socket
import sys

socket_path = sys.argv[1]
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
try:
    sock.connect(socket_path)
    stream = sock.makefile("rwb", buffering=0)
    greeting = json.loads(stream.readline())

    def command(name):
        stream.write(json.dumps({"execute": name}).encode() + b"\r\n")
        while True:
            response = json.loads(stream.readline())
            if "return" in response or "error" in response:
                return response

    capabilities = command("qmp_capabilities")
    status = command("query-status")
    json.dump({"greeting": greeting, "capabilities": capabilities, "status": status}, sys.stdout, indent=2)
    sys.stdout.write("\n")
finally:
    sock.close()
PY
}
start_guest a "$ssh_port_a" "$disk_a" 52:54:00:00:00:0a 52:54:00:00:01:0a "$tap_a"
start_guest b "$ssh_port_b" "$disk_b" 52:54:00:00:00:0b 52:54:00:00:01:0b "$tap_b"

ssh_guest() {
  local port="$1"; shift
  ssh -q -i "$tmp/ssh_key" -p "$port" \
    -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no \
    -o ServerAliveInterval=5 -o ServerAliveCountMax=3 \
    -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
    "root@$relay_ctrl_ip" "$@"
}
ssh_guest_diagnostic() {
  local port="$1"; shift
  ssh -i "$tmp/ssh_key" -p "$port" \
    -o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=no \
    -o ServerAliveInterval=5 -o ServerAliveCountMax=6 \
    -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
    "root@$relay_ctrl_ip" "$@"
}
scp_guest() {
  local port="$1" source="$2" destination="$3"
  scp -q -i "$tmp/ssh_key" -P "$port" \
    -o BatchMode=yes -o ConnectTimeout=2 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
    "$source" "root@$relay_ctrl_ip:$destination"
}
wait_ssh() {
  local name="$1" port="$2" old_boot_id="${3:-}" index=0 boot_id
  [[ $name == b ]] && index=1
  for _ in $(seq 1 300); do
    if ! kill -0 "${qemu_pids[$index]}" 2>/dev/null; then
      echo "QEMU guest $name exited before SSH became ready" >&2
      return 1
    fi
    if boot_id=$(ssh_guest "$port" cat /proc/sys/kernel/random/boot_id 2>/dev/null) &&
      [[ -n $boot_id && $boot_id != "$old_boot_id" ]] &&
      kill -0 "${qemu_pids[$index]}" 2>/dev/null; then
      if [[ -n $old_boot_id ]]; then printf '%s\n' "$boot_id"; fi
      return 0
    fi
    sleep .5
  done
  if [[ -n $old_boot_id ]]; then
    echo "QEMU guest $name did not expose SSH with a new boot ID (old boot $old_boot_id)" >&2
  else
    echo "QEMU guest $name did not expose SSH within the boot timeout" >&2
  fi
  echo "Guest serial tail for $name:" >&2
  tail -n 45 "$tmp/guest-$name.serial" >&2 || true
  echo "SSH forward listener in relay namespace ($relay_ctrl_ip:$port):" >&2
  ip netns exec "$relay_ns" ss -lntp 2>&1 >&2
  python3 - "$relay_ctrl_ip" "$port" <<'PY' >&2
import socket,sys
s=socket.socket(); s.settimeout(1); print('host-to-relay TCP connect_ex:',s.connect_ex((sys.argv[1],int(sys.argv[2])))); s.close()
PY
  return 1
}
wait_ssh a "$ssh_port_a"
wait_ssh b "$ssh_port_b"

if [[ ${#guest_a_check_args[@]} -gt 0 ]]; then
  scp_guest "$ssh_port_a" "$repo_root/tests/integration/privileged_helper.sh" /var/tmp/vnet-acceptance/privileged_helper.sh
  scp_guest "$ssh_port_a" "$repo_root/tests/integration/helper_workload.py" /var/tmp/vnet-acceptance/helper_workload.py
  ssh_guest "$ssh_port_a" chmod 0755 /var/tmp/vnet-acceptance/privileged_helper.sh
  ssh_guest "$ssh_port_a" chmod 0644 /var/tmp/vnet-acceptance/helper_workload.py
fi

ssh_guest "$ssh_port_a" /usr/local/sbin/vnet-qemu-guest-check a "https://$host_ctrl_ip:$controller_port" "$guest_a_underlay" \
  "$VNET_QEMU_EXPECTED_ID" "$VNET_QEMU_EXPECTED_VERSION_ID" "$VNET_QEMU_KERNEL_PACKAGE" "${guest_a_check_args[@]}" \
  >"$tmp/guest-a.ssh.log" 2>&1
ssh_guest "$ssh_port_b" /usr/local/sbin/vnet-qemu-guest-check b "https://$host_ctrl_ip:$controller_port" "$guest_b_underlay" \
  "$VNET_QEMU_EXPECTED_ID" "$VNET_QEMU_EXPECTED_VERSION_ID" "$VNET_QEMU_KERNEL_PACKAGE" \
  >"$tmp/guest-b.ssh.log" 2>&1
cat "$tmp/guest-a.ssh.log" "$tmp/guest-b.ssh.log"

boot_a=$(sed -n 's/^GUEST_READY name=a .*boot_id=\([^ ]*\).*/\1/p' "$tmp/guest-a.ssh.log" | tail -1)
boot_b=$(sed -n 's/^GUEST_READY name=b .*boot_id=\([^ ]*\).*/\1/p' "$tmp/guest-b.ssh.log" | tail -1)
[[ -n $boot_a && -n $boot_b && $boot_a != "$boot_b" ]] || {
  echo "expected two guest boot IDs; got '$boot_a' and '$boot_b'" >&2
  exit 1
}
grep -Fq 'CONTROLLER_REACHABLE name=a' "$tmp/guest-a.ssh.log"
grep -Fq 'CONTROLLER_REACHABLE name=b' "$tmp/guest-b.ssh.log"

# Run the production overlay backend's SIGKILL recovery scenario on each
# distro's IPv4 guest kernel (Ubuntu 22.04/24.04 and Debian 12/13).
if [[ $workload_family == 4 ]]; then
  ssh_guest "$ssh_port_a" '/usr/local/sbin/vnet-qemu-guest-check a' "https://$host_ctrl_ip:$controller_port" "$guest_a_underlay" \
    "$VNET_QEMU_EXPECTED_ID" "$VNET_QEMU_EXPECTED_VERSION_ID" "$VNET_QEMU_KERNEL_PACKAGE" \
    - wireguard-crash-acceptance \
    >"$tmp/guest-a-wireguard-recovery.ssh.log" 2>&1
  cat "$tmp/guest-a-wireguard-recovery.ssh.log"
  grep -Fq 'WIREGUARD_CRASH_RECOVERY_PASS' "$tmp/guest-a-wireguard-recovery.ssh.log"
fi

# Create two networks and enroll one guest agent into each. The advertised peer
# endpoint is the relay address on the receiver's own point-to-point /30; the
# relay forwards only the corresponding fixed WireGuard UDP ports.
echo "QEMU_STAGE: create peer networks"
cat >"$tmp/network-a.json" <<EOF
{"network":{"name":"$net_a","cidr":"$cidr_a","default_policy":"deny","encryption":"wireguard"},"subnets":[{"name":"frontend","cidr":"$subnet_a"}],"policies":[],"peering_policies":[{"name":"frontend-to-database","source_network":"$net_a","source_subnet":"frontend","destination_network":"$net_b","destination_subnet":"database","protocol":"tcp","ports":[18081,18082],"action":"allow"}]}
EOF
cat >"$tmp/network-b.json" <<EOF
{"network":{"name":"$net_b","cidr":"$cidr_b","default_policy":"deny","encryption":"wireguard"},"subnets":[{"name":"database","cidr":"$subnet_b"}],"policies":[],"peering_policies":[{"name":"frontend-to-database","source_network":"$net_a","source_subnet":"frontend","destination_network":"$net_b","destination_subnet":"database","protocol":"tcp","ports":[18081,18082],"action":"allow"}]}
EOF
admin_curl -fsS -D "$tmp/network-a.h" -o /dev/null -H 'Content-Type: application/json' -d @"$tmp/network-a.json" \
  "https://$host_ctrl_ip:$controller_port/v1/networks"
rev_a=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-a.h" | tail -1)
admin_curl -fsS -D "$tmp/network-b.h" -o /dev/null -H 'Content-Type: application/json' -d @"$tmp/network-b.json" \
  "https://$host_ctrl_ip:$controller_port/v1/networks"
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-b.h" | tail -1)
admin_curl -fsS -D "$tmp/endpoint-a.h" -H "If-Match: $rev_a" -H 'Content-Type: application/json' \
  -d '{"subnet":"frontend","name":"frontend"}' \
  "https://$host_ctrl_ip:$controller_port/v1/networks/$net_a/endpoints" >"$tmp/endpoint-a.json"
rev_a=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-a.h" | tail -1)
admin_curl -fsS -D "$tmp/endpoint-b.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' \
  -d '{"subnet":"database","name":"database"}' \
  "https://$host_ctrl_ip:$controller_port/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b.json"
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b.h" | tail -1)
admin_curl -fsS -D "$tmp/endpoint-a-unselected.h" -H "If-Match: $rev_a" -H 'Content-Type: application/json' \
  -d '{"subnet":"frontend","name":"frontend-unselected"}' \
  "https://$host_ctrl_ip:$controller_port/v1/networks/$net_a/endpoints" >"$tmp/endpoint-a-unselected.json"
rev_a=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-a-unselected.h" | tail -1)
admin_curl -fsS -D "$tmp/endpoint-b-unselected.h" -H "If-Match: $rev_b" -H 'Content-Type: application/json' \
  -d '{"subnet":"database","name":"database-unselected"}' \
  "https://$host_ctrl_ip:$controller_port/v1/networks/$net_b/endpoints" >"$tmp/endpoint-b-unselected.json"
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/endpoint-b-unselected.h" | tail -1)
addr_a=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-a.json")
addr_b=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b.json")
addr_a_unselected=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-a-unselected.json")
addr_b_unselected=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["address"])' "$tmp/endpoint-b-unselected.json")
http_a="http://$addr_a:18081/"
http_b="http://$addr_b:18081/"
http_b_unselected="http://$addr_b_unselected:18081/"
if [[ $workload_family == 6 ]]; then
  http_a="http://[$addr_a]:18081/"
  http_b="http://[$addr_b]:18081/"
  http_b_unselected="http://[$addr_b_unselected]:18081/"
fi
id_a=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-a.json")
id_b=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b.json")
id_a_unselected=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-a-unselected.json")
id_b_unselected=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["id"])' "$tmp/endpoint-b-unselected.json")
python3 - "$tmp/network-a.json" "$tmp/network-b.json" "$id_a" "$id_b" <<'PY'
import json
import sys

for path in sys.argv[1:3]:
    with open(path) as stream:
        data = json.load(stream)
    policy = data["peering_policies"][0]
    policy["source_endpoint_id"] = sys.argv[3]
    policy["destination_endpoint_id"] = sys.argv[4]
    with open(path, "w") as stream:
        json.dump(data, stream)
PY
admin_curl -fsS -D "$tmp/network-a-selectors.h" -o /dev/null -X POST -H "If-Match: $rev_a" \
  -H 'Content-Type: application/json' -d @"$tmp/network-a.json" \
  "https://$host_ctrl_ip:$controller_port/v1/networks"
rev_a=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-a-selectors.h" | tail -1)
admin_curl -fsS -D "$tmp/network-b-selectors.h" -o /dev/null -X POST -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" \
  "https://$host_ctrl_ip:$controller_port/v1/networks"
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-b-selectors.h" | tail -1)
echo "QEMU_STAGE: endpoints created"

enroll_peer() {
  local network="$1" identity="$2" public_key="$3" address="$4" issued secret fingerprint
  echo "QEMU_STAGE: issue enrollment for $identity"
  issued=$(admin_curl -fsS -H 'Content-Type: application/json' -d \
    "{\"network\":\"$network\",\"identity\":\"$identity\",\"prefixes\":[\"$address/$host_prefix\"],\"expiresInSeconds\":300}" \
    "https://$host_ctrl_ip:$controller_port/v1/identity/enrollments")
  secret=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])' <<<"$issued")
  admin_curl -fsS -H 'Content-Type: application/json' -d \
    "{\"token\":\"$secret\",\"tunnelPublicKey\":\"$public_key\"}" \
    "https://$host_ctrl_ip:$controller_port/v1/identity/enroll" >/dev/null
  fingerprint=$(openssl x509 -in "$tmp/$identity.crt" -outform DER | sha256sum | cut -d' ' -f1)
  admin_curl -fsS -H 'Content-Type: application/json' -d \
    "{\"network\":\"$network\",\"identity\":\"$identity\",\"fingerprint\":\"$fingerprint\"}" \
    "https://$host_ctrl_ip:$controller_port/v1/identity/agent-credentials" >/dev/null
  echo "QEMU_STAGE: credentials registered for $identity"
}
enroll_peer "$net_a" peer-a "$(cat "$tmp/a.wg.pub")" "$addr_a"
enroll_peer "$net_b" peer-b "$(cat "$tmp/b.wg.pub")" "$addr_b"
# Each endpoint value is reachable over that sender's isolated TAP /30.
echo "QEMU_STAGE: publish node endpoints"
admin_curl -fsS -X PUT -H 'Content-Type: application/json' \
  -d "{\"network\":\"$net_a\",\"endpoint\":\"$relay_b_ip:$port_b\"}" \
  "https://$host_ctrl_ip:$controller_port/v1/identity/nodes/peer-a/endpoint" >/dev/null
admin_curl -fsS -X PUT -H 'Content-Type: application/json' \
  -d "{\"network\":\"$net_b\",\"endpoint\":\"$relay_a_ip:$port_a\"}" \
  "https://$host_ctrl_ip:$controller_port/v1/identity/nodes/peer-b/endpoint" >/dev/null
admin_curl -fsS -X PUT -H 'Content-Type: application/json' -d "{\"endpointIds\":[\"$id_a\",\"$id_a_unselected\"]}" \
  "https://$host_ctrl_ip:$controller_port/v1/identity/networks/$net_a/nodes/peer-a/endpoints" >/dev/null
admin_curl -fsS -X PUT -H 'Content-Type: application/json' -d "{\"endpointIds\":[\"$id_b\",\"$id_b_unselected\"]}" \
  "https://$host_ctrl_ip:$controller_port/v1/identity/networks/$net_b/nodes/peer-b/endpoints" >/dev/null
echo "QEMU_STAGE: endpoint IDs assigned"

write_agent_env() {
  local name="$1" network="$2" address="$3" port="$4"
  cat >"$tmp/agent-$name.env" <<EOF
VNET_AGENT_OPTIONS="--interval-ms 500 --remote-controller-url https://$host_ctrl_ip:$controller_port --remote-controller-id $controller_id --remote-node $name --remote-network $network --remote-ca-certificate /etc/vnet/ca.crt --remote-client-certificate /etc/vnet/peer.crt --remote-client-private-key /etc/vnet/peer.key --remote-wireguard-private-key /etc/vnet/wg.key --remote-tunnel-address $address --remote-listen-port $port --remote-accepted-state /var/lib/vnet-agent/accepted --remote-max-lease-seconds 300"
EOF
}
write_agent_env peer-a "$net_a" "$tunnel_a" "$port_a"
write_agent_env peer-b "$net_b" "$tunnel_b" "$port_b"
scp_guest "$ssh_port_a" "$tmp/agent-peer-a.env" /etc/default/vnet-agent
scp_guest "$ssh_port_b" "$tmp/agent-peer-b.env" /etc/default/vnet-agent
echo "QEMU_TIMING host-before-agent-start=$(date -u +%s.%N)"
for port in "$ssh_port_a" "$ssh_port_b"; do
  ssh_guest "$port" 'set -e; date -u +guest-before-agent-start=%s.%N; systemctl enable --now vnet-agent.service; date -u +guest-after-agent-start=%s.%N'
done
echo "QEMU_TIMING host-after-agent-start=$(date -u +%s.%N)"

peer_status() {
  admin_curl -fsS "https://$host_ctrl_ip:$controller_port/v1/identity/networks/$2/nodes/$1/status"
}
dump_qemu_network_diagnostics() {
  echo "--- latest controller peer reports ---" >&2
  peer_status peer-a "$net_a" >&2 || true
  peer_status peer-b "$net_b" >&2 || true
  for entry in "peer-a:$ssh_port_a" "peer-b:$ssh_port_b"; do
    IFS=: read -r node port <<<"$entry"
    echo "--- $node agent and router state ---" >&2
    ssh_guest_diagnostic "$port" 'set +e
      echo "[guest time and uptime]"; date -u +%s.%N; cat /proc/uptime
      echo "[agent service]"; systemctl status vnet-agent.service --no-pager
      echo "[agent journal]"; journalctl -u vnet-agent.service --no-pager -n 100
      agent_pid=$(systemctl show -p MainPID --value vnet-agent.service)
      if [[ $agent_pid =~ ^[1-9][0-9]*$ ]] && [[ -d /proc/$agent_pid ]]; then
        echo "[agent process tree]"; ps -o pid,ppid,stat,wchan:32,etime,args --forest -p "$agent_pid"
        for child_pid in $(pgrep -P "$agent_pid"); do
          ps -o pid,ppid,stat,wchan:32,etime,args --forest -p "$child_pid"
        done
        echo "[agent wait channel]"; cat "/proc/$agent_pid/wchan"; echo
        echo "[agent kernel stack]"; cat "/proc/$agent_pid/stack"
        for task in /proc/$agent_pid/task/*; do
          [[ -d $task ]] || continue
          echo "[agent task ${task##*/}]"; cat "$task/wchan"; echo
        done
      else
        echo "[agent process] unavailable (MainPID=$agent_pid)"
      fi
      router=$(ip netns list | awk '\''$1 ~ /^vnet-r-/ {print $1; exit}'\'')
      if [[ -n "$router" ]]; then
        echo "[router namespace] $router"
        echo "[router WireGuard]"; ip netns exec "$router" wg show vnet-wg0
        echo "[router WireGuard dump]"; ip netns exec "$router" wg show vnet-wg0 dump
        echo "[router routes]"; ip -n "$router" -4 route show table all; ip -n "$router" -6 route show table all
        echo "[router rules]"; ip -n "$router" -4 rule show; ip -n "$router" -6 rule show
        echo "[router nftables]"; ip netns exec "$router" nft list table inet vnet
        echo "[router conntrack]"; ip netns exec "$router" conntrack -L -f ipv4; ip netns exec "$router" conntrack -L -f ipv6
      else
        echo "[router namespace] missing"
      fi
    ' >&2 || true
  done
  echo "--- UDP relay process and recent logs ---" >&2
  if [[ -n ${relay_pid:-} ]]; then ps -o pid,stat,cmd -p "$relay_pid" >&2 || true; fi
  tail -n 80 "$tmp/relay.log" "$tmp/relay.stdout" >&2 || true
}
wait_peer_applied() {
  local node="$1" network="$2" grant_after="${3:-0}"
  for _ in $(seq 1 600); do
    if peer_status "$node" "$network" | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if x["freshness"]=="recent" and not x["publicationPending"] and r.get("status")=="applied" and r.get("appliedRevision")==x["desiredRevision"] and r["grantExpiresAt"]>int(sys.argv[1]) else 1)' "$grant_after" 2>/dev/null; then return; fi
    sleep .2
  done
  echo "$node did not report applied state for $network" >&2
  dump_qemu_network_diagnostics
  return 1
}
peer_report_has_status() {
  local node="$1" network="$2" expected="$3"
  peer_status "$node" "$network" \
    | python3 -c 'import json,sys;x=json.load(sys.stdin);r=x.get("lastReport") or {};sys.exit(0 if x["freshness"]=="recent" and not x["publicationPending"] and r.get("status")==sys.argv[1] else 1)' "$expected" 2>/dev/null
}
wait_both_peer_reports() {
  local expected="$1"
  for _ in $(seq 1 240); do
    if peer_report_has_status peer-a "$net_a" "$expected" \
      && peer_report_has_status peer-b "$net_b" "$expected"; then return 0; fi
    sleep 1
  done
  echo "both agents did not report $expected within 240 seconds" >&2
  dump_qemu_network_diagnostics
  return 1
}
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"

find_endpoint_ns() {
  local port="$1" address="$2"
  ssh_guest "$port" /usr/local/sbin/vnet-qemu-guest-check endpoint-ns "$address"
}
epns_a=$(find_endpoint_ns "$ssh_port_a" "$addr_a")
epns_b=$(find_endpoint_ns "$ssh_port_b" "$addr_b")
epns_a_unselected=$(find_endpoint_ns "$ssh_port_a" "$addr_a_unselected")
epns_b_unselected=$(find_endpoint_ns "$ssh_port_b" "$addr_b_unselected")
[[ -n $epns_a && -n $epns_b && -n $epns_a_unselected && -n $epns_b_unselected ]] || {
  echo "vNET selected and unselected workload namespaces were not created" >&2; exit 1;
}
ssh_guest "$ssh_port_a" "nohup ip netns exec '$epns_a' python3 -u -m http.server 18081 --bind '$addr_a' >/var/log/vnet-qemu-http.log 2>&1 </dev/null &"
ssh_guest "$ssh_port_b" "nohup ip netns exec '$epns_b' python3 -u -m http.server 18081 --bind '$addr_b' >/var/log/vnet-qemu-http.log 2>&1 </dev/null &"
ssh_guest "$ssh_port_b" "nohup ip netns exec '$epns_b_unselected' python3 -u -m http.server 18081 --bind '$addr_b_unselected' >/var/log/vnet-qemu-http-unselected.log 2>&1 </dev/null &"
for _ in $(seq 1 60); do
  if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 1 '$http_a' >/dev/null" 2>/dev/null \
    && ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' curl -fsS --max-time 1 '$http_b' >/dev/null" 2>/dev/null \
    && ssh_guest "$ssh_port_b" "ip netns exec '$epns_b_unselected' curl -fsS --max-time 1 '$http_b_unselected' >/dev/null" 2>/dev/null; then break; fi
  sleep .1
done

# One-sided approval is explicitly pending, with no workload route or packet.
peering_pending=$(admin_curl -fsS -D "$tmp/peering-a-approval.h" -X POST "https://$host_ctrl_ip:$controller_port/v1/networks/$net_a/peers/$net_b")
rev_a=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-a-approval.h" | tail -1)
rev_b=$(awk 'tolower($1)=="x-vnet-peer-etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-a-approval.h" | tail -1)
python3 -c 'import json,sys; assert json.load(sys.stdin)["peering"]["active"] is False' <<<"$peering_pending"
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"
for route in \
  "$(ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' ip -$workload_family route show")" \
  "$(ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' ip -$workload_family route show")"; do
  if grep -q 'proto 243.*metric 4243' <<<"$route"; then
    echo "pending peering installed a workload route: $route" >&2; exit 1
  fi
done
if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1 \
  || ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' curl -fsS --max-time 2 '$http_a'" >/dev/null 2>&1; then
  echo "pending peering passed workload traffic in one direction" >&2; exit 1
fi

# Bilateral approval installs the direct remote subnet route and allows only
# the selected frontend endpoint to initiate traffic to the selected database
# endpoint on the policy's TCP port.
peering_active=$(admin_curl -fsS -D "$tmp/peering-b-approval.h" -X POST "https://$host_ctrl_ip:$controller_port/v1/networks/$net_b/peers/$net_a")
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-b-approval.h" | tail -1)
rev_a=$(awk 'tolower($1)=="x-vnet-peer-etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-b-approval.h" | tail -1)
python3 -c 'import json,sys; assert json.load(sys.stdin)["peering"]["active"] is True' <<<"$peering_active"
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"
route_a=$(ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' ip -$workload_family route show")
grep -q "^$subnet_b .*proto 243.*metric 4243" <<<"$route_a" || {
  echo "bilateral approval did not install direct workload route; routes: $route_a" >&2; exit 1;
}
ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 3 '$http_b'" >/dev/null
if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b_unselected'" >/dev/null 2>&1; then
  echo "endpoint-ID peering selector allowed an unselected destination endpoint" >&2; exit 1
fi
if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a_unselected' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1; then
  echo "endpoint-ID peering selector allowed an unselected source endpoint" >&2; exit 1
fi
if ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' curl -fsS --max-time 2 '$http_a'" >/dev/null 2>&1; then
  echo "one-way policy unexpectedly allowed reverse initiation" >&2; exit 1
fi

# Publish a destination-side deny and confirm that the live path is removed.
python3 - "$tmp/network-b.json" <<'PY'
import json,sys
path=sys.argv[1]; value=json.load(open(path)); value['peering_policies'][0]['action']='deny'; json.dump(value,open(path,'w'))
PY
admin_curl -fsS -D "$tmp/network-b-deny.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" "https://$host_ctrl_ip:$controller_port/v1/networks"
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-b-deny.h" | tail -1)
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"
if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1; then
  echo "destination-side deny did not block workload traffic" >&2; exit 1
fi

# Restore the allow policy before exercising the active encrypted tunnel.
python3 - "$tmp/network-b.json" <<'PY'
import json,sys
path=sys.argv[1]; value=json.load(open(path)); value['peering_policies'][0]['action']='allow'; json.dump(value,open(path,'w'))
PY
admin_curl -fsS -D "$tmp/network-b-allow.h" -o /dev/null -H "If-Match: $rev_b" \
  -H 'Content-Type: application/json' -d @"$tmp/network-b.json" "https://$host_ctrl_ip:$controller_port/v1/networks"
rev_b=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/network-b-allow.h" | tail -1)
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"
ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 3 '$http_b'" >/dev/null

cat >"$tmp/qemu_echo_server.py" <<'PY'
import socket,sys,time
from threading import Thread
host,port,log_path=sys.argv[1],int(sys.argv[2]),sys.argv[3]
def read_exact(conn,size):
    data=bytearray()
    while len(data)<size:
        part=conn.recv(size-len(data))
        if not part: return None
        data.extend(part)
    return bytes(data)
server=socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET)
server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
server.bind((host,port)); server.listen(8)
log=open(log_path,'a',buffering=1)
def handle(conn):
    with conn:
        while True:
            payload=read_exact(conn,4)
            if payload is None: break
            log.write(f'{time.clock_gettime(time.CLOCK_BOOTTIME):.6f},{int.from_bytes(payload,"big")}\n')
            conn.sendall(payload)
while True:
    conn,_=server.accept()
    Thread(target=handle,args=(conn,),daemon=True).start()
PY
cat >"$tmp/qemu_traffic_client.py" <<'PY'
import socket,sys,time
host,port,log_path,duration=sys.argv[1],int(sys.argv[2]),sys.argv[3],float(sys.argv[4])
def read_echo(conn):
    data=bytearray()
    try:
        while len(data)<4:
            part=conn.recv(4-len(data))
            if not part: break
            data.extend(part)
    except OSError:
        pass
    return bytes(data)
sock=None
deadline=time.monotonic()+duration; sequence=0
with open(log_path,'a',buffering=1) as log:
    while time.monotonic()<deadline:
        started=time.clock_gettime(time.CLOCK_BOOTTIME)
        payload=sequence.to_bytes(4,'big'); reply=b''
        try:
            if sock is None:
                sock=socket.create_connection((host,port),timeout=.25)
                sock.settimeout(.15)
            sock.sendall(payload)
            reply=read_echo(sock)
        except OSError:
            pass
        if reply!=payload and sock is not None:
            sock.close()
            sock=None
        # Even a partial or late reply proves workload traffic got through.
        ended=time.clock_gettime(time.CLOCK_BOOTTIME)
        log.write(f'{started:.6f},{ended:.6f},{sequence},{int(bool(reply))}\n')
        sequence+=1; time.sleep(.025)
if sock is not None:
    sock.close()
PY
scp_guest "$ssh_port_b" "$tmp/qemu_echo_server.py" /root/vnet-qemu-echo-server.py
scp_guest "$ssh_port_a" "$tmp/qemu_traffic_client.py" /root/vnet-qemu-traffic-client.py
ssh_guest "$ssh_port_b" "nohup ip netns exec '$epns_b' python3 -u /root/vnet-qemu-echo-server.py '$addr_b' 18082 /var/log/vnet-qemu-echo.csv >/var/log/vnet-qemu-echo.stdout 2>&1 </dev/null & echo \$! >/run/vnet-qemu-echo.pid"
for _ in $(seq 1 60); do
  ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' ss -lnt | grep -q ':18082'" 2>/dev/null && break
  sleep .1
done
ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' ss -lnt | grep -q ':18082'" || {
  echo "remote TCP echo server did not become ready" >&2; exit 1;
}

start_traffic_client() {
  local label="$1" duration="$2"
  ssh_guest "$ssh_port_a" "nohup ip netns exec '$epns_a' python3 -u /root/vnet-qemu-traffic-client.py '$addr_b' 18082 '/var/log/vnet-qemu-$label.csv' '$duration' >/var/log/vnet-qemu-$label.stdout 2>&1 </dev/null & echo \$! >/run/vnet-qemu-$label.pid"
}
stop_traffic_client() {
  local label="$1"
  ssh_guest "$ssh_port_a" "kill \$(cat '/run/vnet-qemu-$label.pid') 2>/dev/null || true" || true
}
traffic_success_count() {
  local label="$1"
  local code='import csv,os,sys; p=sys.argv[1]; rows=csv.reader(open(p)) if os.path.exists(p) else []; print(sum(1 for r in rows if len(r)==4 and r[3]=="1"))'
  ssh_guest "$ssh_port_a" "python3 -c $(printf '%q' "$code") $(printf '%q' "/var/log/vnet-qemu-$label.csv")"
}
wait_for_traffic_successes() {
  local label="$1" minimum="$2" count=0
  for _ in $(seq 1 80); do
    count=$(traffic_success_count "$label" 2>/dev/null || echo 0)
    (( count >= minimum )) && return 0
    sleep .2
  done
  echo "$label TCP flow did not record $minimum successful echoes; got $count" >&2
  ssh_guest "$ssh_port_a" "tail -n 40 '/var/log/vnet-qemu-$label.stdout'; tail -n 40 '/var/log/vnet-qemu-$label.csv'" >&2 || true
  echo "--- latest controller peer reports ---" >&2
  peer_status peer-a "$net_a" >&2 || true
  peer_status peer-b "$net_b" >&2 || true
  for entry in "peer-a:$ssh_port_a:$epns_a:$router_ns_a" "peer-b:$ssh_port_b:$epns_b:$router_ns_b"; do
    IFS=: read -r node port endpoint_ns router_ns <<<"$entry"
    echo "--- $node WireGuard, routes, firewall, conntrack, and agent journal ---" >&2
    ssh_guest "$port" "set +e
      echo '[agent service]'; systemctl status vnet-agent.service --no-pager
      echo '[agent journal]'; journalctl -u vnet-agent.service --no-pager -n 80
      echo '[router WireGuard]'; ip netns exec '$router_ns' wg show vnet-wg0
      echo '[router routes]'; ip -n '$router_ns' -$workload_family route show table all
      echo '[router rules]'; ip -n '$router_ns' -$workload_family rule show
      echo '[router nftables]'; ip netns exec '$router_ns' nft list table inet vnet
      echo '[endpoint routes]'; ip netns exec '$endpoint_ns' ip -$workload_family route show table all
      echo '[endpoint rules]'; ip netns exec '$endpoint_ns' ip -$workload_family rule show
      echo '[router conntrack]'; ip netns exec '$router_ns' conntrack -L -f ipv$workload_family
    " >&2 || true
  done
  echo "--- UDP relay process and recent logs ---" >&2
  ps -o pid,stat,cmd -p "$relay_pid" >&2 || true
  tail -n 80 "$tmp/relay.log" "$tmp/relay.stdout" >&2 || true
  return 1
}
boottime_command="python3 -c 'import time; print(f\"{time.clock_gettime(time.CLOCK_BOOTTIME):.6f}\")'"
guest_boottime() {
  ssh_guest "$1" "$boottime_command"
}
assert_no_traffic_after() {
  local label="$1" cutoff_client="$2" cutoff_server="$3" settling_seconds="${4:-0.5}"
  local client_log="$tmp/guest-a.$label.csv" server_log="$tmp/guest-b.$label.csv"
  ssh_guest "$ssh_port_a" cat "/var/log/vnet-qemu-$label.csv" >"$client_log"
  ssh_guest "$ssh_port_b" cat /var/log/vnet-qemu-echo.csv >"$server_log"
  python3 - "$client_log" "$server_log" "$cutoff_client" "$cutoff_server" "$settling_seconds" <<'PY'
import csv
import sys

client_file, server_file, client_cut, server_cut, settling = sys.argv[1:]
client_cutoff = float(client_cut) + float(settling)
server_cutoff = float(server_cut) + float(settling)
with open(client_file) as client_log, open(server_file) as server_log:
    echoes = sum(len(row) == 4 and row[3] == "1" and float(row[1]) > client_cutoff
                 for row in csv.reader(client_log))
    received = sum(len(row) == 2 and float(row[0]) > server_cutoff
                   for row in csv.reader(server_log))
print(f"post-cut successful client echoes after {settling}s settling window: {echoes}")
print(f"post-cut server receives after {settling}s settling window: {received}")
sys.exit(bool(echoes or received))
PY
}
conntrack_rows() {
  local port="$1" router="$2"
  ssh_guest "$port" "ip netns exec '$router' conntrack -L -f ipv$workload_family -p tcp --orig-src '$addr_a' --orig-dst '$addr_b' 2>/dev/null | grep -E 'dport=18082([[:space:]]|\$)' || true"
}
guest_route_table() {
  ssh_guest "$1" "ip netns exec '$2' ip -$workload_family route show"
}

router_ns_a=$(ssh_guest "$ssh_port_a" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')
router_ns_b=$(ssh_guest "$ssh_port_b" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')
[[ -n $router_ns_a && -n $router_ns_b ]] || { echo "agent router namespaces missing before suspend and relay-loss tests" >&2; exit 1; }

# Put only A's controller TCP connection behind a guest-local rule. The
# firewall and RTC alarm belong to the disposable guest and end with it.
echo "QEMU_STAGE: exercise systemd suspend with an active IPv$workload_family flow"
controller_health="curl --noproxy '*' --config /etc/vnet/peer.curl -fsS --connect-timeout 2 --max-time 3 'https://$host_ctrl_ip:$controller_port/healthz'"
ssh_guest "$ssh_port_a" "$controller_health" >/dev/null
ssh_guest "$ssh_port_a" "systemctl is-enabled --quiet vnet-suspend-guard.service &&
  systemctl is-active --quiet vnet-agent.service && grep -Fq '[deep]' /sys/power/mem_sleep" || {
  echo "peer A needs the enabled sleep guard, active agent and deep sleep mode" >&2; exit 1
}
start_traffic_client suspend 120
wait_for_traffic_successes suspend 5
lease_map=$(ssh_guest "$ssh_port_a" "ip netns exec '$router_ns_a' nft list map inet vnet_lease active_family")
for family in ipv4 ipv6; do
  grep -Eq "(${family} timeout|${family} : accept)" <<<"$lease_map" || {
    echo "peer A's $family lease gate was not open before suspend: $lease_map" >&2; exit 1
  }
done

controller_cut_a=$(ssh_guest "$ssh_port_a" "nft -f - && $boottime_command" <<EOF
table inet qemu_controller_cut {
  chain output {
    type filter hook output priority filter; policy accept;
    ip daddr $host_ctrl_ip tcp dport $controller_port reject with tcp reset
  }
}
EOF
)
assert_peer_a_controller_unreachable() {
  local status=0
  ssh_guest "$ssh_port_a" "$controller_health" >/dev/null 2>&1 || status=$?
  [[ $status == 7 || $status == 28 ]] || {
    echo "peer A controller probe returned $status instead of failing to connect" >&2; return 1
  }
  ssh_guest "$ssh_port_b" "$controller_health" >/dev/null
}
assert_peer_a_controller_unreachable
agent_invocation() {
  ssh_guest "$ssh_port_a" systemctl show --property=InvocationID --value vnet-agent.service
}
suspend_time() {
  ssh_guest "$ssh_port_a" "python3 -c 'import time; print(time.clock_gettime(time.CLOCK_BOOTTIME)-time.monotonic())'"
}
before_invocation=$(agent_invocation)
before_suspend_time=$(suspend_time)
[[ -n $before_invocation ]]
# BOOTTIME advances during deep sleep on A and continues normally on B.
# Leave room for the SSH call and sleep preparation. Verify the measured
# deep sleep outlasts that allowance so observation begins before wake.
suspend_settling_seconds=6
suspend_cut_b=$(guest_boottime "$ssh_port_b")
suspend_cut_a=$(ssh_guest "$ssh_port_a" "rtcwake -m no -s 15 >&2 && $boottime_command && systemctl suspend")
wake_complete=false
for _ in $(seq 1 30); do
  if after_invocation=$(agent_invocation 2>/dev/null) && [[ -n $after_invocation && $after_invocation != "$before_invocation" ]] &&
    after_suspend_time=$(suspend_time 2>/dev/null) &&
    python3 -c 'import sys; before,after,settling=map(float,sys.argv[1:]); sys.exit(after-before <= settling)' \
      "$before_suspend_time" "$after_suspend_time" "$suspend_settling_seconds" &&
    ssh_guest "$ssh_port_a" 'systemctl is-active --quiet vnet-agent.service &&
      test "$(systemctl show --property=ActiveState --value vnet-suspend-guard.service)" = inactive &&
      test ! -e /run/vnet/suspend-agent-active && test ! -e /run/vnet/suspend-agent-block-start'; then
    wake_complete=true
    break
  fi
  sleep .5
done
$wake_complete || {
  if ! capture_qmp_status a "$tmp/guest-a.suspend.qmp.json"; then
    echo '{"error":"QMP status query failed"}' >"$tmp/guest-a.suspend.qmp.json"
  fi
  for _ in $(seq 1 20); do
    if ssh_guest "$ssh_port_a" 'systemctl show --property=ActiveState,Result,ExecMainCode,ExecMainStatus vnet-agent.service' \
      >"$tmp/guest-a.suspend.ssh.log" 2>&1; then
      ssh_guest "$ssh_port_a" 'journalctl -b --no-pager -n 50 -u vnet-suspend-guard.service -u systemd-suspend.service -u vnet-agent.service' \
        >>"$tmp/guest-a.suspend.ssh.log" 2>&1 || true
      break
    fi
    sleep .5
  done
  ssh_guest_diagnostic "$ssh_port_a" 'set +e
    echo "--- guest clock and uptime ---"; date -Is; cat /proc/uptime
    echo "--- init process ---"; ps -p 1 -o pid,stat,comm,args; grep -E "^(State|Threads):" /proc/1/status
    echo "--- system bus sockets ---"; ls -l /run/dbus/system_bus_socket /run/systemd/private
    echo "--- kernel log ---"; dmesg --ctime | tail -n 100
    echo "--- system journal ---"; journalctl --no-pager -b -n 100 -u vnet-suspend-guard.service -u systemd-suspend.service -u vnet-agent.service
    echo "--- syslog tail ---"; tail -n 100 /var/log/syslog 2>/dev/null' \
    >"$tmp/guest-a.suspend-diagnostic.log" 2>&1 || true
  if [[ -n ${VNET_QEMU_DIAGNOSTICS_DIR:-} ]]; then
    install -d -m 755 "$VNET_QEMU_DIAGNOSTICS_DIR"
    install -m 644 "$tmp/guest-a.suspend.qmp.json" "$VNET_QEMU_DIAGNOSTICS_DIR/guest-a-suspend-qmp.json"
  fi
  cat "$tmp/guest-a.suspend.ssh.log" >&2
  echo "peer A did not complete deep suspend and restart the agent through the sleep guard" >&2; exit 1
}
[[ $(ssh_guest "$ssh_port_a" cat /proc/sys/kernel/random/boot_id) == "$boot_a" ]]
resume_probe_start=$(guest_boottime "$ssh_port_a")
assert_peer_a_controller_unreachable

lease_map=$(ssh_guest "$ssh_port_a" "ip netns exec '$router_ns_a' nft list map inet vnet_lease active_family")
if grep -Fq 'elements = {' <<<"$lease_map"; then
  echo "peer A retained a lease gate entry after wake: $lease_map" >&2; exit 1
fi
status=0
ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1 || status=$?
[[ $status == 7 || $status == 28 ]] || {
  echo "IPv$workload_family workload probe returned $status while peer A lacked a fresh grant" >&2; exit 1
}
ssh_guest "$ssh_port_a" python3 - "$controller_cut_a" "$suspend_cut_a" "$resume_probe_start" <<'PY'
import csv
from pathlib import Path
import sys
import time

controller_cut, before_suspend, after_resume = map(float, sys.argv[1:])
log_path = Path("/var/log/vnet-qemu-suspend.csv")

def read_attempts():
    with log_path.open() as log:
        return [(float(row[0]), float(row[1]), row[3]) for row in csv.reader(log) if len(row) == 4]

try:
    attempts = read_attempts()
    if not any(controller_cut < started <= ended < before_suspend and success == "1"
               for started, ended, success in attempts):
        sys.exit("suspend echo client logged no wholly post-cut successful attempt before sleep")
    deadline = time.monotonic() + 3
    while not any(started > after_resume and success == "0" for started, _, success in attempts):
        if time.monotonic() >= deadline:
            sys.exit("suspend echo client did not start a failed attempt during the wake probes")
        time.sleep(0.1)
        attempts = read_attempts()

    pid = int(Path("/run/vnet-qemu-suspend.pid").read_text())
    proc = Path("/proc") / str(pid)
    state = (proc / "stat").read_text().rsplit(")", 1)[1].split()[0]
    args = (proc / "cmdline").read_bytes().split(b"\0")
    if state in {"X", "Z"} or args[1:3] != [b"-u", b"/root/vnet-qemu-traffic-client.py"] or bytes(log_path) not in args:
        sys.exit("recorded suspend PID is not a live echo client")
except (OSError, ValueError, IndexError) as error:
    sys.exit(f"cannot verify the live suspend echo client: {error}")
PY
stop_traffic_client suspend
assert_no_traffic_after suspend "$suspend_cut_a" "$suspend_cut_b" "$suspend_settling_seconds"

outage_grant_expiry=$(peer_status peer-a "$net_a" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["lastReport"]["grantExpiresAt"])')
ssh_guest "$ssh_port_a" nft delete table inet qemu_controller_cut
ssh_guest "$ssh_port_a" "$controller_health" >/dev/null
wait_peer_applied peer-a "$net_a" "$outage_grant_expiry"
ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 3 '$http_b'" >/dev/null
echo "QEMU_SUSPEND_PASSED: IPv$workload_family workload blocked without controller access and recovered after a fresh grant"

# The unavailable URL survives a full reboot, unlike the temporary suspend
# firewall rule. Leave the service enabled so systemd starts it on the new boot.
echo "QEMU_STAGE: reboot peer A without controller access"
accepted_state=/var/lib/vnet-agent/accepted
accepted_before_reboot=$(ssh_guest "$ssh_port_a" sha256sum "$accepted_state")
offline_controller_url=https://127.0.0.1:1
sed "s|--remote-controller-url https://$host_ctrl_ip:$controller_port |--remote-controller-url $offline_controller_url |" \
  "$tmp/agent-peer-a.env" >"$tmp/agent-peer-a-offline.env"
scp_guest "$ssh_port_a" "$tmp/agent-peer-a-offline.env" /etc/default/vnet-agent
ssh_guest "$ssh_port_a" systemctl is-enabled --quiet vnet-agent.service
reboot_status=0
ssh_guest "$ssh_port_a" systemctl --no-block reboot || reboot_status=$?
[[ $reboot_status == 0 || $reboot_status == 255 ]] || {
  echo "peer A reboot command returned $reboot_status" >&2; exit 1
}
rebooted_a=$(wait_ssh a "$ssh_port_a" "$boot_a")
[[ $(ssh_guest "$ssh_port_b" cat /proc/sys/kernel/random/boot_id) == "$boot_b" ]]
echo "QEMU_REBOOT: peer A boot IDs $boot_a -> $rebooted_a"
ssh_guest "$ssh_port_a" bash -se -- "$offline_controller_url" "$addr_a" \
  >"$tmp/guest-a.reboot.ssh.log" 2>&1 <<'BASH'
set -o pipefail
offline_controller_url=$1
workload_address=$2
systemctl is-enabled --quiet vnet-agent.service
failed_poll=false
for _ in $(seq 1 60); do
  if systemctl is-active --quiet vnet-agent.service &&
    journalctl -b -u vnet-agent.service --no-pager -o cat -n 40 | \
      grep -F 'vnet-agent remote poll failed: remote controller request failed:' | \
      grep -F "$offline_controller_url"; then
    failed_poll=true
    break
  fi
  sleep .5
done
if ! $failed_poll; then
  echo "peer A did not start its enabled agent and attempt an offline controller poll after reboot" >&2
  journalctl -b -u vnet-agent.service --no-pager -n 40 >&2
  exit 1
fi

# The fixture has no other workloads on this guest. Check both the root
# namespace and all named namespaces, where the router and tunnel would live.
namespaces=$(ip netns list)
tunnels=$(wg show interfaces)
if [[ -n $namespaces || -n $tunnels ]]; then
  echo "peer A created networking without fresh authority: namespaces='$namespaces' WireGuard='$tunnels'" >&2
  exit 1
fi
ip -j addr show | python3 -c 'import json,sys; address=sys.argv[1]; assert all(info.get("local") != address for link in json.load(sys.stdin) for info in link.get("addr_info", [])), f"workload address {address} appeared in the root namespace"' "$workload_address"
BASH
[[ $(ssh_guest "$ssh_port_a" sha256sum "$accepted_state") == "$accepted_before_reboot" ]] || {
  echo "peer A did not retain its accepted authority watermark across reboot" >&2; exit 1
}
reboot_grant_expiry=$(peer_status peer-a "$net_a" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["lastReport"]["grantExpiresAt"])')
ssh_guest "$ssh_port_b" "$controller_health" >/dev/null
scp_guest "$ssh_port_a" "$tmp/agent-peer-a.env" /etc/default/vnet-agent
ssh_guest "$ssh_port_a" systemctl restart vnet-agent.service
wait_peer_applied peer-a "$net_a" "$reboot_grant_expiry"
epns_a=$(find_endpoint_ns "$ssh_port_a" "$addr_a")
router_ns_a=$(ssh_guest "$ssh_port_a" ip netns list | awk '$1 ~ /^vnet-r-/ {print $1; exit}')
[[ -n $router_ns_a ]] || { echo "peer A did not restore its router namespace" >&2; exit 1; }
route_a=$(guest_route_table "$ssh_port_a" "$epns_a")
grep -q "^$subnet_b .*proto 243.*metric 4243" <<<"$route_a" || {
  echo "peer A did not restore the direct workload route: $route_a" >&2; exit 1
}
router_route_a=$(ssh_guest "$ssh_port_a" "ip -n '$router_ns_a' -$workload_family route get '$addr_b'")
grep -Eq '(^|[[:space:]])dev vnet-wg0([[:space:]]|$)' <<<"$router_route_a" || {
  echo "peer A did not route the remote workload through WireGuard: $router_route_a" >&2; exit 1
}
ssh_guest "$ssh_port_a" "nohup ip netns exec '$epns_a' python3 -u -m http.server 18081 --bind '$addr_a' >/var/log/vnet-qemu-http.log 2>&1 </dev/null &"
for _ in $(seq 1 60); do
  if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 1 '$http_a' >/dev/null" 2>/dev/null &&
    ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 1 '$http_b' >/dev/null" 2>/dev/null; then
    break
  fi
  sleep .2
done
ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_a' >/dev/null &&
  ip netns exec '$epns_a' curl -fsS --max-time 3 '$http_b' >/dev/null"
reverse_status=0
ssh_guest "$ssh_port_b" "ip netns exec '$epns_b' curl -fsS --max-time 2 '$http_a'" >/dev/null 2>&1 || reverse_status=$?
[[ $reverse_status == 7 || $reverse_status == 28 ]] || {
  echo "post-reboot reverse workload probe returned $reverse_status (expected connection failure or timeout)" >&2; exit 1
}
echo "QEMU_REBOOT_PASSED: IPv$workload_family peer A stayed closed without controller access and restored directional WireGuard traffic after a fresh grant"

# Stop only the fixed-port UDP process. The separate SSH and HTTPS management
# path must remain available throughout the handshake-staleness window.
start_traffic_client loss 300
wait_for_traffic_successes loss 5
kill -STOP "$relay_pid"
for _ in $(seq 1 40); do
  relay_state=$(ps -o stat= -p "$relay_pid" 2>/dev/null || true)
  [[ $relay_state == T* ]] && break
  sleep .05
done
[[ $relay_state == T* ]] || { echo "UDP relay did not enter stopped state" >&2; exit 1; }
loss_cut_a=$(guest_boottime "$ssh_port_a")
loss_cut_b=$(guest_boottime "$ssh_port_b")
ssh_guest "$ssh_port_a" true
ssh_guest "$ssh_port_b" true
peer_status peer-a "$net_a" >/dev/null
peer_status peer-b "$net_b" >/dev/null
wait_both_peer_reports degraded
sleep 1
assert_no_traffic_after loss "$loss_cut_a" "$loss_cut_b"
route_during_loss=$(guest_route_table "$ssh_port_a" "$epns_a")
grep -q "^$subnet_b .*proto 243.*metric 4243" <<<"$route_during_loss" || {
  echo "relay loss removed the route instead of failing closed at WireGuard; routes: $route_during_loss" >&2; exit 1;
}
if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1; then
  echo "workload traffic passed while the only UDP relay process was stopped" >&2; exit 1
fi
stop_traffic_client loss
kill -CONT "$relay_pid"
for _ in $(seq 1 240); do
  if peer_report_has_status peer-a "$net_a" applied \
    && peer_report_has_status peer-b "$net_b" applied \
    && ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1; then break; fi
  sleep 1
done
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"
if ! ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 3 '$http_b'" >/dev/null; then
  echo "encrypted workload traffic did not recover after the UDP relay resumed" >&2
  echo "--- latest controller peer reports ---" >&2
  peer_status peer-a "$net_a" >&2 || true
  peer_status peer-b "$net_b" >&2 || true
  for entry in "peer-a:$ssh_port_a:$epns_a:$router_ns_a" "peer-b:$ssh_port_b:$epns_b:$router_ns_b"; do
    IFS=: read -r node port endpoint_ns router_ns <<<"$entry"
    echo "--- $node WireGuard, routes, firewall, conntrack, and agent journal ---" >&2
    ssh_guest "$port" "set +e
      echo '[agent service]'; systemctl status vnet-agent.service --no-pager
      echo '[agent journal]'; journalctl -u vnet-agent.service --no-pager -n 80
      echo '[router WireGuard]'; ip netns exec '$router_ns' wg show vnet-wg0
      echo '[router routes]'; ip -n '$router_ns' -$workload_family route show table all
      echo '[router rules]'; ip -n '$router_ns' -$workload_family rule show
      echo '[router nftables]'; ip netns exec '$router_ns' nft list table inet vnet
      echo '[endpoint routes]'; ip netns exec '$endpoint_ns' ip -$workload_family route show table all
      echo '[endpoint rules]'; ip netns exec '$endpoint_ns' ip -$workload_family rule show
      echo '[router conntrack]'; ip netns exec '$router_ns' conntrack -L -f ipv$workload_family
    " >&2 || true
  done
  echo "--- UDP relay process and recent logs ---" >&2
  ps -o pid,stat,cmd -p "$relay_pid" >&2 || true
  tail -n 80 "$tmp/relay.log" "$tmp/relay.stdout" >&2 || true
  exit 1
fi

# Keep one TCP echo connection active while bilateral peering is revoked.
start_traffic_client revoke 120
wait_for_traffic_successes revoke 5
for _ in $(seq 1 40); do
  rows_a=$(conntrack_rows "$ssh_port_a" "$router_ns_a")
  rows_b=$(conntrack_rows "$ssh_port_b" "$router_ns_b")
  [[ -n $rows_a && -n $rows_b ]] && break
  sleep .05
done
[[ -n $rows_a && -n $rows_b ]] || {
  echo "active echo flow was absent from a peer router conntrack table before revoke" >&2
  echo "router A: $rows_a" >&2; echo "router B: $rows_b" >&2; exit 1
}
admin_curl -fsS -D "$tmp/peering-revoke.h" -o /dev/null -X DELETE "https://$host_ctrl_ip:$controller_port/v1/networks/$net_a/peers/$net_b"
rev_a=$(awk 'tolower($1)=="etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-revoke.h" | tail -1)
rev_b=$(awk 'tolower($1)=="x-vnet-peer-etag:" {gsub("\r", "", $2); print $2}' "$tmp/peering-revoke.h" | tail -1)
wait_peer_applied peer-a "$net_a"
wait_peer_applied peer-b "$net_b"
revoke_cut_a=$(guest_boottime "$ssh_port_a")
revoke_cut_b=$(guest_boottime "$ssh_port_b")
sleep 1
assert_no_traffic_after revoke "$revoke_cut_a" "$revoke_cut_b"
for route in "$(guest_route_table "$ssh_port_a" "$epns_a")" "$(guest_route_table "$ssh_port_b" "$epns_b")"; do
  if grep -q 'proto 243.*metric 4243' <<<"$route"; then
    echo "acknowledged peering revocation left a managed workload route: $route" >&2; exit 1
  fi
done
rows_a=$(conntrack_rows "$ssh_port_a" "$router_ns_a")
rows_b=$(conntrack_rows "$ssh_port_b" "$router_ns_b")
if [[ -n $rows_a || -n $rows_b ]]; then
  echo "acknowledged peering revocation left conntrack state" >&2
  echo "router A: $rows_a" >&2; echo "router B: $rows_b" >&2; exit 1
fi
if ssh_guest "$ssh_port_a" "ip netns exec '$epns_a' curl -fsS --max-time 2 '$http_b'" >/dev/null 2>&1; then
  echo "fresh workload traffic passed after acknowledged peering revocation" >&2; exit 1
fi
stop_traffic_client revoke

echo "$guest_distribution guest IPv$workload_family peering passed: bilateral policy, active TCP conntrack withdrawal after both revoke acknowledgments, UDP relay loss with independent management, systemd suspend fencing, guest reboot fencing, and encrypted recovery. Underlay remains virtual host-relayed UDP. Boot IDs $boot_a -> $rebooted_a / $boot_b."
