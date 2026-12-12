#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
source benchmarks/topology_common.sh

(( $# <= 5 )) || bench_fail "usage: $0 [nat|filtering|both] [output-dir] [ipv4|ipv6|both] [duration-seconds] [parallel-flows]"
mode="${1:-both}"
out_dir="${2:-$repo_root/target/benchmarks}"
selection="${3:-both}"
duration="${4:-30}"
flows="${5:-1}"
mtu="${VNET_BENCH_MTU:-1500}"
packet_bytes="${VNET_BENCH_UDP_PAYLOAD_BYTES:-1400}"
bench_options

case "$mode" in
  nat|filtering) modes=("$mode") ;;
  both) modes=(nat filtering) ;;
  *) bench_fail "gateway scenario must be nat, filtering, or both" ;;
esac
case "$selection" in
  ipv4|ipv6) families=("$selection") ;;
  both) families=(ipv4 ipv6) ;;
  *) bench_fail "family must be ipv4, ipv6, or both" ;;
esac
[[ "$mode" == filtering || "$selection" != ipv6 ]] ||
  bench_fail "the NAT scenario requires the ipv4 family"
bench_require nft
for gateway_mode in "${modes[@]}"; do
  if [[ "$gateway_mode" == nat ]]; then
    bench_validate gateway_ipv4_nat ipv4
  else
    for family in "${families[@]}"; do
      bench_validate gateway_default_deny_filtering "$family"
    done
  fi
done

run_gateway() {
  local gateway_mode="$1" family="$2" scenario=gateway_default_deny_filtering
  local source destination denied lan_gateway uplink_gateway prefix family_flag layer echo_request
  local -a addr_options=()
  local -a probe_options=()
  if [[ "$family" == ipv4 ]]; then
    source=10.248.1.2; lan_gateway=10.248.1.1
    destination=198.18.0.2; denied=198.18.0.3; uplink_gateway=198.18.0.1
    prefix=24; family_flag=-4; layer=ip; echo_request="icmp type echo-request"
  else
    source=fd42:248:1::2; lan_gateway=fd42:248:1::1
    destination=fd42:248:2::2; denied=fd42:248:2::3; uplink_gateway=fd42:248:2::1
    prefix=64; family_flag=-6; layer=ip6; echo_request="icmpv6 type echo-request"
    addr_options=(nodad)
  fi
  bench_scope
  local router="$tag-gateway" client="$tag-client" server="$tag-server"
  local rules="$tmp/gateway.nft"
  bench_namespace "$router"
  bench_forwarding "$router" "$family"

  # Apply only in the gateway namespace. No interface or firewall changes are needed on the host.
  cat >"$rules" <<EOF
table inet vnet_benchmark {
  counter dropped_echo {}

  chain forward {
    type filter hook forward priority filter; policy drop;
    iifname "uplink0" oifname "lan0" $layer saddr $destination $layer daddr $source ct state established accept
    iifname "lan0" oifname "uplink0" $layer saddr $source $layer daddr $destination udp dport 5201 accept
    iifname "lan0" oifname "uplink0" $layer saddr $source $layer daddr $destination tcp dport 5201 accept
    iifname "lan0" oifname "uplink0" $layer saddr $source $layer daddr $destination $echo_request accept
    iifname "lan0" oifname "uplink0" $layer saddr $source $echo_request counter name dropped_echo drop
  }
}
EOF
  if [[ "$gateway_mode" == nat ]]; then
    scenario=gateway_ipv4_nat
    cat >>"$rules" <<EOF
table ip vnet_benchmark_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    oifname "uplink0" ip saddr $source ip daddr $destination udp dport 5201 masquerade
    oifname "uplink0" ip saddr $source ip daddr $destination tcp dport 5201 masquerade
    oifname "uplink0" ip saddr $source ip daddr $destination icmp type echo-request masquerade
  }
}
EOF
  fi
  ip netns exec "$router" nft -f "$rules" ||
    bench_fail "cannot apply $gateway_mode rules (kernel nftables, conntrack, and any selected NAT support are required)"

  bench_namespace "$client"
  bench_namespace "$server"
  bench_veth "$client" eth0 "$router" lan0 "$mtu"
  bench_veth "$router" uplink0 "$server" eth0 "$mtu"
  ip -n "$client" "$family_flag" addr add "$source/$prefix" dev eth0 "${addr_options[@]}"
  ip -n "$router" "$family_flag" addr add "$lan_gateway/$prefix" dev lan0 "${addr_options[@]}"
  ip -n "$router" "$family_flag" addr add "$uplink_gateway/$prefix" dev uplink0 "${addr_options[@]}"
  ip -n "$server" "$family_flag" addr add "$destination/$prefix" dev eth0 "${addr_options[@]}"
  ip -n "$client" "$family_flag" route add default via "$lan_gateway"
  if [[ "$gateway_mode" == filtering ]]; then
    ip -n "$server" "$family_flag" addr add "$denied/$prefix" dev eth0 "${addr_options[@]}"
    ip -n "$server" "$family_flag" route add default via "$uplink_gateway"
    if ip netns exec "$client" ping "$family_flag" -n -I "$source" -c 1 -W 1 "$denied" >/dev/null; then
      bench_fail "the default-deny gateway forwarded an unauthorized probe to $denied"
    else
      [[ "$?" == 1 ]] || bench_fail "could not verify the default-deny gateway path"
    fi
    # A missing reply alone cannot show whether the request was forwarded.
    local dropped_echo
    dropped_echo="$(ip netns exec "$router" nft -j list counter inet vnet_benchmark dropped_echo |
      python3 -c 'import json, sys; print(next(obj["counter"]["packets"] for obj in json.load(sys.stdin)["nftables"] if "counter" in obj))')"
    [[ "$dropped_echo" == 1 ]] || bench_fail "the gateway did not count a dropped unauthorized request"
    probe_options=(--denied-echo "$denied")
  fi

  # The NAT server has no route back to the private source, so this also checks masquerading.
  ip netns exec "$client" ping "$family_flag" -n -I "$source" -c 1 -W 3 "$destination" >/dev/null ||
    bench_fail "authorized $family traffic failed across the $gateway_mode path"
  bench_measure "$scenario" "$family" "$out_dir/gateway-$gateway_mode-$family.json" \
    "$client" "$server" "$source" "$destination" --rules "$rules" "${probe_options[@]}"
  bench_cleanup 0
}

for gateway_mode in "${modes[@]}"; do
  if [[ "$gateway_mode" == nat ]]; then
    run_gateway nat ipv4
  else
    for family in "${families[@]}"; do
      run_gateway filtering "$family"
    done
  fi
done
