# SPDX-License-Identifier: Apache-2.0

vnet_qemu_guest_config() {
  case "${1:-}" in
    ubuntu-22.04)
      VNET_QEMU_GUEST_SUITE=jammy
      VNET_QEMU_EXPECTED_ID=ubuntu
      VNET_QEMU_EXPECTED_VERSION_ID=22.04
      VNET_QEMU_KERNEL_PACKAGE=linux-image-virtual
      VNET_QEMU_KERNEL_PATTERN='vmlinuz-*-generic'
      VNET_QEMU_DEFAULT_MIRROR=http://archive.ubuntu.com/ubuntu
      ;;
    ubuntu-24.04)
      VNET_QEMU_GUEST_SUITE=noble
      VNET_QEMU_EXPECTED_ID=ubuntu
      VNET_QEMU_EXPECTED_VERSION_ID=24.04
      VNET_QEMU_KERNEL_PACKAGE=linux-image-virtual
      VNET_QEMU_KERNEL_PATTERN='vmlinuz-*-generic'
      VNET_QEMU_DEFAULT_MIRROR=http://archive.ubuntu.com/ubuntu
      ;;
    debian-12)
      VNET_QEMU_GUEST_SUITE=bookworm
      VNET_QEMU_EXPECTED_ID=debian
      VNET_QEMU_EXPECTED_VERSION_ID=12
      VNET_QEMU_KERNEL_PACKAGE=linux-image-amd64
      VNET_QEMU_KERNEL_PATTERN='vmlinuz-*-amd64'
      VNET_QEMU_DEFAULT_MIRROR=http://deb.debian.org/debian
      ;;
    debian-13)
      VNET_QEMU_GUEST_SUITE=trixie
      VNET_QEMU_EXPECTED_ID=debian
      VNET_QEMU_EXPECTED_VERSION_ID=13
      VNET_QEMU_KERNEL_PACKAGE=linux-image-amd64
      VNET_QEMU_KERNEL_PATTERN='vmlinuz-*-amd64'
      VNET_QEMU_DEFAULT_MIRROR=http://deb.debian.org/debian
      ;;
    *)
      echo "unsupported QEMU guest distribution: ${1:-<empty>}" >&2
      return 2
      ;;
  esac
}
