#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
source benchmarks/topology_common.sh

(( $# <= 4 )) || bench_fail "usage: $0 [output-dir] [ipv4|ipv6|both] [duration-seconds] [parallel-flows]"
out_dir="${1:-$repo_root/target/benchmarks}"
selection="${2:-both}"
duration="${3:-30}"
flows="${4:-1}"
mtu="${VNET_BENCH_MTU:-1420}"
packet_bytes="${VNET_BENCH_UDP_PAYLOAD_BYTES:-1320}"
bench_options

case "$selection" in
  ipv4|ipv6) families=("$selection") ;;
  both) families=(ipv4 ipv6) ;;
  *) bench_fail "family must be ipv4, ipv6, or both" ;;
esac
bench_require wg
for family in "${families[@]}"; do
  bench_validate wireguard_overlay "$family"
done

run_overlay() {
  local family="$1" source destination left_gateway right_gateway prefix family_flag
  local -a addr_options=()
  if [[ "$family" == ipv4 ]]; then
    source=10.248.1.2; left_gateway=10.248.1.1
    destination=10.248.2.2; right_gateway=10.248.2.1
    prefix=24; family_flag=-4
  else
    source=fd42:248:1::2; left_gateway=fd42:248:1::1
    destination=fd42:248:2::2; right_gateway=fd42:248:2::1
    prefix=64; family_flag=-6
    addr_options=(nodad)
  fi
  bench_scope
  local client="$tag-client" server="$tag-server" left="$tag-left" right="$tag-right"
  local underlay_left=198.19.0.1 underlay_right=198.19.0.2 udp_port=51820
  local left_public right_public
  bench_namespace "$left"
  bench_namespace "$right"
  ip -n "$left" link add wg0 type wireguard &&
    ip -n "$right" link add wg0 type wireguard ||
    bench_fail "cannot create a WireGuard interface (kernel WireGuard support is required)"
  bench_forwarding "$left" "$family"
  bench_forwarding "$right" "$family"
  bench_namespace "$client"
  bench_namespace "$server"
  bench_veth "$left" underlay0 "$right" underlay0 1500
  bench_veth "$client" eth0 "$left" lan0 "$mtu"
  bench_veth "$right" lan0 "$server" eth0 "$mtu"

  ip -n "$left" -4 addr add "$underlay_left/30" dev underlay0
  ip -n "$right" -4 addr add "$underlay_right/30" dev underlay0
  ( umask 077; wg genkey >"$tmp/left.key"; wg genkey >"$tmp/right.key" )
  left_public="$(wg pubkey <"$tmp/left.key")"
  right_public="$(wg pubkey <"$tmp/right.key")"
  local host_prefix=32
  [[ "$family" != ipv6 ]] || host_prefix=128
  ip netns exec "$left" wg set wg0 listen-port "$udp_port" private-key "$tmp/left.key" \
    peer "$right_public" allowed-ips "$destination/$host_prefix" endpoint "$underlay_right:$udp_port"
  ip netns exec "$right" wg set wg0 listen-port "$udp_port" private-key "$tmp/right.key" \
    peer "$left_public" allowed-ips "$source/$host_prefix" endpoint "$underlay_left:$udp_port"
  ip -n "$left" link set wg0 mtu "$mtu" up
  ip -n "$right" link set wg0 mtu "$mtu" up

  ip -n "$client" "$family_flag" addr add "$source/$prefix" dev eth0 "${addr_options[@]}"
  ip -n "$server" "$family_flag" addr add "$destination/$prefix" dev eth0 "${addr_options[@]}"
  ip -n "$left" "$family_flag" addr add "$left_gateway/$prefix" dev lan0 "${addr_options[@]}"
  ip -n "$right" "$family_flag" addr add "$right_gateway/$prefix" dev lan0 "${addr_options[@]}"
  ip -n "$client" "$family_flag" route add "$destination/$host_prefix" via "$left_gateway"
  ip -n "$server" "$family_flag" route add "$source/$host_prefix" via "$right_gateway"
  ip -n "$left" "$family_flag" route add "$destination/$host_prefix" dev wg0
  ip -n "$right" "$family_flag" route add "$source/$host_prefix" dev wg0

  ip netns exec "$client" ping "$family_flag" -n -I "$source" -c 1 -W 3 "$destination" >/dev/null ||
    bench_fail "no $family traffic reached the peer through WireGuard"
  bench_measure wireguard_overlay "$family" "$out_dir/overlay-$family.json" \
    "$client" "$server" "$source" "$destination"
  bench_cleanup 0
}

for family in "${families[@]}"; do
  run_overlay "$family"
done
