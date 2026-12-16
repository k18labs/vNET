#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Guest-side Linux and management-channel acceptance invoked over SSH.
set -euo pipefail

if [[ ${1:-} == endpoint-ns ]]; then
  expected_address=${2:?endpoint address required}
  while read -r namespace _; do
    if ip -j -n "$namespace" addr show dev eth0 2>/dev/null \
      | python3 -c 'import json,sys; expected=sys.argv[1]; data=json.load(sys.stdin); sys.exit(0 if any(info.get("local")==expected for link in data for info in link.get("addr_info",[])) else 1)' "$expected_address"; then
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
expected_id=${4:?expected distro ID required}
expected_version=${5:?expected distro version required}
kernel_package=${6:?guest kernel package name required}
[[ $name == a || $name == b ]]
acceptance_mode=${7:-}
wireguard_crash_mode=${8:-}
[[ $acceptance_mode == - ]] && acceptance_mode=""
if [[ -n $acceptance_mode || -n $wireguard_crash_mode ]]; then
  if (( $# < 7 || $# > 8 )) || [[ $name != a ]]; then
    echo "guest acceptance modes require seven or eight arguments and guest A" >&2
    exit 2
  fi
  if [[ -n $acceptance_mode ]]; then
    case "$acceptance_mode" in
      recovery-acceptance) ;;
      local-acceptance)
        [[ $expected_id:$expected_version == ubuntu:24.04 || $expected_id:$expected_version == debian:13 ]] || {
          echo "local-acceptance requires an accepted SO_PEERPIDFD-capable guest A" >&2
          exit 2
        }
        ;;
      *) echo "unknown guest acceptance mode: $acceptance_mode" >&2; exit 2 ;;
    esac
  fi
fi
if [[ -n $wireguard_crash_mode && $wireguard_crash_mode != wireguard-crash-acceptance ]]; then
  echo "unknown WireGuard acceptance mode: $wireguard_crash_mode" >&2
  exit 2
fi

. /etc/os-release
[[ ${ID:-} == "$expected_id" && ${VERSION_ID:-} == "$expected_version" ]] || {
  echo "guest is ${ID:-unknown} ${VERSION_ID:-unknown}, expected $expected_id $expected_version" >&2
  exit 1
}

for command_name in ip nft wg conntrack curl sshd; do
  command -v "$command_name" >/dev/null || {
    echo "guest is missing required networking/SSH tool: $command_name" >&2
    exit 1
  }
done
if [[ $wireguard_crash_mode == wireguard-crash-acceptance ]]; then
  command -v ping >/dev/null || { echo "guest is missing required WireGuard recovery tool: ping" >&2; exit 1; }
fi

doctor=$(vnet doctor)
peer_pidfd_line=$(printf '%s\n' "$doctor" | grep 'SO_PEERPIDFD' || true)
case "$expected_id:$expected_version" in
  ubuntu:22.04)
    printf '%s\n' "$peer_pidfd_line" | grep -Fq '[missing] SO_PEERPIDFD:' || {
      echo "Ubuntu 22.04 guest kernel unexpectedly reports SO_PEERPIDFD available: $peer_pidfd_line" >&2
      exit 1
    }
    printf '%s\n' "$peer_pidfd_line" | grep -Fq 'local privileged helper and cross-process DNS require SO_PEERPIDFD' || {
      echo "vnet doctor did not explain unsupported Linux 5.15 helper/DNS paths: $peer_pidfd_line" >&2
      exit 1
    }
    ;;
  debian:12)
    printf '%s\n' "$peer_pidfd_line" | grep -Fq '[missing] SO_PEERPIDFD:' || {
      echo "Debian 12 guest kernel unexpectedly reports SO_PEERPIDFD available: $peer_pidfd_line" >&2
      exit 1
    }
    printf '%s\n' "$peer_pidfd_line" | grep -Fq 'local privileged helper and cross-process DNS require SO_PEERPIDFD' || {
      echo "vnet doctor did not explain unsupported Linux 6.1 helper/DNS paths: $peer_pidfd_line" >&2
      exit 1
    }
    ;;
  ubuntu:24.04)
    printf '%s\n' "$peer_pidfd_line" | grep -Fq '[ok] SO_PEERPIDFD:' || {
      echo "Ubuntu 24.04 guest kernel lacks SO_PEERPIDFD: $peer_pidfd_line" >&2
      exit 1
    }
    ;;
  debian:13)
    printf '%s\n' "$peer_pidfd_line" | grep -Fq '[ok] SO_PEERPIDFD:' || {
      echo "Debian 13 guest kernel lacks SO_PEERPIDFD: $peer_pidfd_line" >&2
      exit 1
    }
    ;;
esac
printf 'KERNEL_CAPABILITY name=%s %s\n' "$name" "$peer_pidfd_line"
if [[ -n $acceptance_mode || -n $wireguard_crash_mode ]]; then
  acceptance_dir=/var/tmp/vnet-acceptance
  [[ -d $acceptance_dir && ! -L $acceptance_dir && $(stat -c '%u:%g:%a' "$acceptance_dir") == 0:0:755 ]] || {
    echo "local acceptance directory is not root-owned mode 0755" >&2
    exit 1
  }
  [[ -x $acceptance_dir/vnet-dataplane-tests ]] || {
    echo "dataplane acceptance test binary is missing or not executable" >&2
    exit 1
  }
  if [[ $wireguard_crash_mode == wireguard-crash-acceptance ]]; then
    [[ -x $acceptance_dir/vnet-overlay-tests ]] || {
      echo "WireGuard overlay acceptance test binary is missing or not executable" >&2
      exit 1
    }
  fi
  if [[ $acceptance_mode == local-acceptance ]]; then
    [[ -x $acceptance_dir/privileged_helper.sh && -r $acceptance_dir/helper_workload.py ]] || {
      echo "capable-kernel helper acceptance artifacts are missing or not executable" >&2
      exit 1
    }
  fi
  acceptance_files=("$acceptance_dir/privileged_helper.sh" "$acceptance_dir/helper_workload.py" "$acceptance_dir/vnet-dataplane-tests")
  if [[ $wireguard_crash_mode == wireguard-crash-acceptance ]]; then
    acceptance_files+=("$acceptance_dir/vnet-overlay-tests")
  fi
  sha256sum "${acceptance_files[@]}"
fi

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
packages=$(dpkg-query -W -f='${Package}=${Version} ' "$kernel_package" iproute2 nftables wireguard-tools conntrack curl openssh-server 2>/dev/null || true)
printf 'GUEST_READY name=%s os=%s kernel=%s boot_id=%s packages=%s\n' \
  "$name" "$VERSION_ID" "$kernel" "$boot_id" "$packages"

curl --noproxy '*' --config /etc/vnet/peer.curl -fsS --connect-timeout 2 --max-time 5 \
  "$controller_url/healthz" >/dev/null
printf 'CONTROLLER_REACHABLE name=%s kernel=%s boot_id=%s over=ssh-management-nic\n' \
  "$name" "$kernel" "$boot_id"

if [[ $acceptance_mode == local-acceptance ]]; then
  echo "LOCAL_ACCEPTANCE_BEGIN helper kernel=$kernel"
  unshare --mount --propagation private bash -euo pipefail -c '
    isolated_state=$(mktemp -d /run/vnet-helper-acceptance-state.XXXXXX)
    cleanup_isolated_state() {
      umount /var/lib/vnet 2>/dev/null || true
      rmdir "$isolated_state"
    }
    trap cleanup_isolated_state EXIT
    mount --bind "$isolated_state" /var/lib/vnet
    chmod 0755 /var/lib/vnet
    bash /var/tmp/vnet-acceptance/privileged_helper.sh /usr/bin/vnet /usr/sbin/vnet-helper
  '
  echo "LOCAL_ACCEPTANCE_PASS helper"
  echo "LOCAL_ACCEPTANCE_BEGIN linux::tests::dns_process::cross_process_dns_owner_lifecycle kernel=$kernel"
  /var/tmp/vnet-acceptance/vnet-dataplane-tests --ignored --exact \
    linux::tests::dns_process::cross_process_dns_owner_lifecycle --nocapture
  echo "LOCAL_ACCEPTANCE_PASS linux::tests::dns_process::cross_process_dns_owner_lifecycle"
fi

if [[ -n $acceptance_mode ]]; then
  echo "RECOVERY_ACCEPTANCE_BEGIN mode=$acceptance_mode kernel=$kernel"
  for test_name in \
    linux::tests::ensure_namespace_recovers_an_interrupted_empty_placeholder \
    linux::tests::remove_endpoint_recovers_an_interrupted_empty_placeholder \
    linux::tests::linux_backend_recovers_veth_ends_moved_before_rename_after_restart \
    linux::tests::linux_backend_repairs_a_partial_endpoint_link_after_restart \
    linux::tests::linux_backend_quarantines_on_staging_and_activation_failures; do
    echo "LOCAL_ACCEPTANCE_BEGIN $test_name kernel=$kernel"
    /var/tmp/vnet-acceptance/vnet-dataplane-tests --ignored --exact "$test_name" --nocapture
    echo "LOCAL_ACCEPTANCE_PASS $test_name"
  done
  echo "RECOVERY_ACCEPTANCE_PASS mode=$acceptance_mode kernel=$kernel"
fi

if [[ $wireguard_crash_mode == wireguard-crash-acceptance ]]; then
  test_name=tests::linux_backend_establishes_encrypted_connectivity_between_namespaces
  echo "WIREGUARD_CRASH_RECOVERY_BEGIN $test_name kernel=$kernel"
  /var/tmp/vnet-acceptance/vnet-overlay-tests --ignored --exact "$test_name" --nocapture --test-threads=1
  echo "WIREGUARD_CRASH_RECOVERY_PASS kernel=$kernel"
fi
