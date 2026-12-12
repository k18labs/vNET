#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "$0")/../../.." && pwd)
source "$repo_root/tests/integration/qemu/guest_distribution.sh"

vnet_qemu_guest_config ubuntu-22.04
[[ $VNET_QEMU_GUEST_SUITE == jammy ]]
[[ $VNET_QEMU_EXPECTED_ID == ubuntu ]]
[[ $VNET_QEMU_EXPECTED_VERSION_ID == 22.04 ]]
[[ $VNET_QEMU_KERNEL_PACKAGE == linux-image-virtual ]]
[[ $VNET_QEMU_KERNEL_PATTERN == 'vmlinuz-*-generic' ]]

vnet_qemu_guest_config ubuntu-24.04
[[ $VNET_QEMU_GUEST_SUITE == noble ]]
[[ $VNET_QEMU_EXPECTED_ID == ubuntu ]]
[[ $VNET_QEMU_EXPECTED_VERSION_ID == 24.04 ]]
[[ $VNET_QEMU_KERNEL_PACKAGE == linux-image-virtual ]]
[[ $VNET_QEMU_KERNEL_PATTERN == 'vmlinuz-*-generic' ]]

vnet_qemu_guest_config debian-12
[[ $VNET_QEMU_GUEST_SUITE == bookworm ]]
[[ $VNET_QEMU_EXPECTED_ID == debian ]]
[[ $VNET_QEMU_EXPECTED_VERSION_ID == 12 ]]
[[ $VNET_QEMU_KERNEL_PACKAGE == linux-image-amd64 ]]
[[ $VNET_QEMU_KERNEL_PATTERN == 'vmlinuz-*-amd64' ]]

vnet_qemu_guest_config debian-13
[[ $VNET_QEMU_GUEST_SUITE == trixie ]]
[[ $VNET_QEMU_EXPECTED_ID == debian ]]
[[ $VNET_QEMU_EXPECTED_VERSION_ID == 13 ]]
[[ $VNET_QEMU_KERNEL_PACKAGE == linux-image-amd64 ]]
[[ $VNET_QEMU_KERNEL_PATTERN == 'vmlinuz-*-amd64' ]]

if vnet_qemu_guest_config unsupported; then
  echo "unsupported distribution unexpectedly accepted" >&2
  exit 1
fi

echo "QEMU guest distribution mapping passed"
