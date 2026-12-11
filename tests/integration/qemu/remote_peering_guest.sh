#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guest-side Ubuntu and management-channel acceptance invoked over SSH.
set -euo pipefail

if [[ ${1:-} == endpoint-ns ]]; then
  expected_address=${2:?endpoint address required}
  while read -r namespace _; do
    if ip -n "$namespace" -o -4 addr show dev eth0 2>/dev/null | grep -Fq " $expected_address/"; then
      printf '%s\n' "$namespace"
      exit 0
    fi
  done < <(ip netns list)
  echo "no vNET workload namespace owns $expected_address" >&2
  exit 1
fi

name=${1:?guest name required}
controller_url=${2:?controller URL required}
underlay_ip=${3:?underlay address required}
[[ $name == a || $name == b ]]

. /etc/os-release
[[ ${ID:-} == ubuntu && ${VERSION_ID:-} == 24.04 ]] || {
  echo "guest is not Ubuntu 24.04: ${ID:-unknown} ${VERSION_ID:-unknown}" >&2
  exit 1
}

for command_name in ip nft wg conntrack curl sshd; do
  command -v "$command_name" >/dev/null || {
    echo "guest is missing required networking/SSH tool: $command_name" >&2
    exit 1
  }
done

ip -o -4 addr show | grep -F '10.0.2.15/' >/dev/null || {
  echo "no guest interface has the QEMU user-net management address" >&2
  exit 1
}
ip -o -4 addr show | grep -F "$underlay_ip/30" >/dev/null || {
  echo "underlay interface does not have the expected TAP address $underlay_ip/30" >&2
  exit 1
}

kernel=$(uname -r)
boot_id=$(cat /proc/sys/kernel/random/boot_id)
packages=$(dpkg-query -W -f='${Package}=${Version} ' linux-image-virtual iproute2 nftables wireguard-tools conntrack curl openssh-server 2>/dev/null || true)
printf 'GUEST_READY name=%s os=%s kernel=%s boot_id=%s packages=%s\n' \
  "$name" "$VERSION_ID" "$kernel" "$boot_id" "$packages"

curl --noproxy '*' --config /etc/vnet/peer.curl -fsS --connect-timeout 2 --max-time 5 \
  "$controller_url/healthz" >/dev/null
printf 'CONTROLLER_REACHABLE name=%s kernel=%s boot_id=%s over=ssh-management-nic\n' \
  "$name" "$kernel" "$boot_id"
