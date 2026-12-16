#!/usr/bin/env bash
set -euo pipefail
# Pass the compiled privileged_trampoline test target (cargo test --no-run).
fixture=${1:?usage: privileged_trampoline.sh path/to/privileged_trampoline-test}
dataplane_test=${2:?pass the compiled vnet-dataplane unit test executable as the second argument}
unit=$(dirname "$0")/../../deploy/systemd/vnet-helper.service
caps='CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_SYS_PTRACE CAP_KILL'
properties=()
if grep -Eq '^ProtectControlGroups=' "$unit"; then
    echo "helper must publish namespace mounts to the host" >&2
    exit 1
fi
for property in "CapabilityBoundingSet=$caps" "AmbientCapabilities=$caps" 'KillMode=control-group' 'Delegate=yes' 'NoNewPrivileges=yes'; do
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
install -m 755 -o root -g root "$dataplane_test" "$directory/dataplane-test"
mkdir "$directory/bin"
cat >"$directory/bin/ip" <<'PY'
#!/usr/bin/python3
import sys
from pathlib import Path

# CHOWN, DAC_OVERRIDE, FOWNER, NET_BIND_SERVICE, NET_ADMIN, NET_RAW, SYS_ADMIN
expected = sum(1 << bit for bit in [0, 1, 3, 10, 12, 13, 21])
fields = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
for key in ['CapEff', 'CapPrm', 'CapInh', 'CapBnd', 'CapAmb']:
    actual = int(fields[key], 16)
    assert actual == expected, (sys.argv, key, hex(actual), hex(expected))
with (Path(__file__).resolve().parent.parent / 'probed-utilities').open('a') as log:
    print('ip', *sys.argv[1:], file=log)
if sys.argv[1:] == ['netns', 'list']:
    print('capability-probe')
elif sys.argv[1:] == ['check-stdin']:
    assert sys.stdin.read() == 'probe'
elif sys.argv[-4:] == ['-j', 'route', 'get', '192.0.2.1']:
    print('[{"mtu":1400}]')
PY
chmod 755 "$directory/bin/ip"
systemd-run --quiet --wait --pipe --collect "${properties[@]}" --setenv="PATH=$directory/bin:/usr/bin" \
    "$directory/dataplane-test" --exact linux::tests::helper_utility_capabilities --ignored
if grep -Eq '^ExecStartPre=' "$unit"; then
    echo "unexpected helper pre-start executable" >&2
    exit 1
fi
grep '^RuntimeDirectory=' "$unit" | cut -d= -f2- | tr ' ' '\n' | grep -Fxq 'vnet-helper'
grep -Fxq 'RuntimeDirectoryMode=0750' "$unit"
grep -Fxq 'Group=vnet-operators' "$unit"
install -m 755 -o root -g root "$fixture" "$directory/fixture"
if "$directory/fixture" --internal-workload-trampoline >"$directory/direct.log" 2>&1; then
    echo "internal mode accepted an unrelated parent" >&2
    exit 1
fi
grep -Fq 'same root helper' "$directory/direct.log"
mkdir "$directory/operator"
chown 65534:65534 "$directory/operator"
systemd-run --quiet --wait --pipe --collect "${properties[@]}" "$directory/fixture" --create-test-netns "$namespace"
created=true
mountpoint -q "/run/netns/$namespace" || { echo "service netns mount failed to propagate to host" >&2; exit 1; }
systemd-run --quiet --wait --pipe --collect --property=RuntimeMaxSec=30s "${properties[@]}" --setenv="PATH=$directory/bin:/usr/bin" \
    --property=Group=65534 --property="RuntimeDirectory=$namespace-runtime" --property=RuntimeDirectoryMode=0750 \
    "$directory/fixture" --privileged "$directory" "/run/netns/$namespace"
for invocation in 'ip check' 'ip check-stdin' 'ip netns list' 'ip link show dev probe' \
    'ip -n capability-probe link show dev probe' 'ip -j route get 192.0.2.1' \
    'ip netns exec capability-probe ip -j route get 192.0.2.1'; do
    grep -Fxq "$invocation" "$directory/probed-utilities"
done
echo 'Five dataplane and two overlay utility invocations had CapEff/Prm/Inh/Bnd/Amb = 0x20340b.'
