#!/usr/bin/env bash
set -euo pipefail

if [[ "$(id -u)" != 0 ]]; then
  echo "run this integration test as root (it creates Linux network namespaces)" >&2
  exit 2
fi

if ! command -v docker >/dev/null || ! command -v curl >/dev/null || ! command -v python3 >/dev/null; then
  echo "docker, curl, and python3 are required" >&2
  exit 2
fi

cli_bin="${1:-target/debug/vnet}"
helper_bin="${2:-target/debug/vnet-helper}"
for binary in "$cli_bin" "$helper_bin"; do
  if [[ ! -x "$binary" ]]; then
    echo "missing executable: $binary" >&2
    exit 2
  fi
done

suffix="$$"
vnet_network="dockeraccept${suffix}"
docker_network="vnet-accept${suffix}"
driver="vnet-accept${suffix}"
server="vnet-accept-server-${suffix}"
plugin_socket="/run/docker/plugins/${driver}.sock"
helper_socket="/run/vnet-helper/${driver}.sock"
tmp="$(mktemp -d "/var/lib/vnet-docker-accept.${suffix}.XXXXXX")"
db="$tmp/vnet.db"
config="$tmp/network.toml"
helper_pid=""

cleanup() {
  docker rm -f "$server" >/dev/null 2>&1 || true
  docker network rm "$docker_network" >/dev/null 2>&1 || true
  if [[ -n "$helper_pid" ]]; then
    kill "$helper_pid" 2>/dev/null || true
    wait "$helper_pid" 2>/dev/null || true
  fi
  rm -f "$plugin_socket" "$helper_socket"
  rm -rf "$tmp"
}
trap cleanup EXIT

chown root:root "$tmp"
chmod 2770 "$tmp"
install -d -o root -g root -m 0750 /run/vnet-helper
install -d -o root -g root -m 0700 /run/docker/plugins
if [[ -e "$plugin_socket" || -e "$helper_socket" ]]; then
  echo "test socket path already exists" >&2
  exit 2
fi

cat >"$config" <<EOF
schema_version = 1

[network]
name = "$vnet_network"
cidr = "10.231.0.0/16"
default_policy = "deny"
encryption = "wireguard"

[[subnets]]
name = "apps"
cidr = "10.231.1.0/24"

[[policies]]
name = "apps-http"
source = "apps"
destination = "apps"
protocol = "tcp"
ports = [8080]
action = "allow"

[dns]
enabled = true
domain = "test.vnet.internal"
EOF

"$cli_bin" --db "$db" --publication-lock-gid 0 apply "$config" >/dev/null
"$helper_bin" \
  --database "$db" \
  --socket "$helper_socket" \
  --docker-socket "$plugin_socket" \
  --socket-gid 0 \
  --allow-uid 0 >"$tmp/helper.log" 2>&1 &
helper_pid=$!

for _ in $(seq 1 50); do
  if [[ -S "$plugin_socket" ]]; then
    break
  fi
  if ! kill -0 "$helper_pid" 2>/dev/null; then
    cat "$tmp/helper.log" >&2
    exit 1
  fi
  sleep 0.1
done
if [[ ! -S "$plugin_socket" ]]; then
  cat "$tmp/helper.log" >&2
  echo "Docker plugin socket did not become ready" >&2
  exit 1
fi

docker network create \
  --driver "$driver" \
  --ipam-driver "$driver" \
  --opt "vnet.network=$vnet_network" \
  --opt vnet.subnet=apps \
  --ipam-opt "vnet.network=$vnet_network" \
  --ipam-opt vnet.subnet=apps \
  --subnet 10.231.1.0/24 "$docker_network" >/dev/null

docker run -d \
  --name "$server" \
  --network "$docker_network" \
  --dns 192.0.2.53 \
  busybox:1.37 \
  sh -c 'mkdir -p /www; printf "ok\\n" >/www/index.html; exec httpd -f -p 8080 -h /www' >/dev/null

network_id="$(docker network inspect --format '{{.Id}}' "$docker_network")"
endpoint_id="$(docker network inspect --format '{{range .Containers}}{{.EndpointID}}{{end}}' "$docker_network")"
server_ip="$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")"
oper_info="$(curl --fail --silent --show-error \
  --unix-socket "$plugin_socket" \
  -H 'Content-Type: application/json' \
  --data "{\"NetworkID\":\"$network_id\",\"EndpointID\":\"$endpoint_id\"}" \
  http://localhost/NetworkDriver.EndpointOperInfo)"
dns_name="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["Value"]["DNSName"])' <<<"$oper_info")"
dns_server="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["Value"]["DNS"])' <<<"$oper_info")"
if [[ "$dns_server" != 192.0.2.53 || "$dns_name" != *.test.vnet.internal. ]]; then
  echo "unexpected Docker endpoint DNS metadata: $oper_info" >&2
  exit 1
fi

docker run --rm \
  --network "$docker_network" \
  --dns "$dns_server" \
  busybox:1.37 \
  sh -ec '
    answer="$(nslookup "$1" "$2")"
    printf "%s\n" "$answer" | grep -Fq "$3"
    for _ in 1 2 3 4 5; do
      if [[ "$(wget -T 2 -qO- "http://$3:8080/")" == ok ]]; then
        break
      fi
      sleep 1
    done
    [[ "$(wget -T 2 -qO- "http://$3:8080/")" == ok ]]
    if wget -T 2 -qO- "http://$3:8081/" >/dev/null 2>&1; then
      echo "default-deny policy allowed TCP/8081" >&2
      exit 1
    fi
  ' sh "$dns_name" "$dns_server" "$server_ip"

echo "Docker network, endpoint policy, and private DNS acceptance passed"
