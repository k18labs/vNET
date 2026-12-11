#!/bin/busybox sh
# SPDX-License-Identifier: Apache-2.0
# Minimal initramfs worker for the independent-kernel QEMU acceptance fixture.
set -eu

. /etc/vnet-fixture
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys

if [ -s /modules/load ]; then
  while IFS= read -r module; do
    [ -n "$module" ] || continue
    /bin/busybox insmod "$module"
  done < /modules/load
fi

/bin/busybox ifconfig lo up
/bin/busybox ifconfig eth0 10.0.2.15 netmask 255.255.255.0 up
/bin/busybox route add default gw 10.0.2.2

kernel=$(uname -r)
boot_id=$(/bin/busybox cat /proc/sys/kernel/random/boot_id)
echo "GUEST_READY name=$name kernel=$kernel boot_id=$boot_id"

expected="ready:$name"
if response=$(/bin/busybox wget -q -T 8 -O - "$controller_url" 2>&1) && [ "$response" = "$expected" ]; then
  echo "CONTROLLER_REACHABLE name=$name kernel=$kernel boot_id=$boot_id"
else
  echo "CONTROLLER_UNREACHABLE name=$name response=$response"
  /bin/busybox poweroff -f
  exit 1
fi

/bin/busybox poweroff -f
