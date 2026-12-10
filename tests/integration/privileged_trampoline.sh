#!/usr/bin/env bash
set -euo pipefail
# Pass the compiled privileged_trampoline test target (cargo test --no-run).
fixture=${1:?usage: privileged_trampoline.sh path/to/privileged_trampoline-test}
unit=$(dirname "$0")/../../deploy/systemd/vnet-helper.service
caps='CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_SYS_PTRACE CAP_KILL'
properties=()
if grep -Eq '^ProtectControlGroups=' "$unit"; then
    echo "helper must publish namespace mounts to the host" >&2
    exit 1
fi
for property in "CapabilityBoundingSet=$caps" "AmbientCapabilities=$caps" 'KillMode=control-group' 'NoNewPrivileges=yes'; do
    [[ $(grep "^${property%%=*}=" "$unit") == "$property" ]] || { echo "wrong unit property: $property" >&2; exit 1; }
    properties+=(-p "$property")
done
directory=$(mktemp -d /run/vnet-trampoline-test.XXXXXX)
namespace=${directory##*/}
created=false
cleanup() {
    if "$created"; then ip netns del "$namespace"; fi
    rm -rf -- "$directory"
}
trap cleanup EXIT
chmod 755 "$directory"
install -m 755 -o root -g root "$fixture" "$directory/fixture"
if "$directory/fixture" --internal-workload-trampoline >"$directory/direct.log" 2>&1; then
    echo "internal mode accepted an unrelated parent" >&2
    exit 1
fi
grep -Fq 'same root helper' "$directory/direct.log"
mkdir "$directory/operator"
chown 65534:65534 "$directory/operator"
systemd-run --quiet --wait --pipe --collect "${properties[@]}" /usr/sbin/ip netns add "$namespace"
created=true
mountpoint -q "/run/netns/$namespace" || { echo "service netns mount failed to propagate to host" >&2; exit 1; }
systemd-run --quiet --wait --pipe --collect --property=RuntimeMaxSec=30s "${properties[@]}" \
    "$directory/fixture" --privileged "$directory" "/run/netns/$namespace"
