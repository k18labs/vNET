#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Two independent QEMU kernel instances with a host-relayed virtual control
# network. This probe establishes fixture readiness only; it does not test
# WireGuard, overlay traffic, or physical multi-host behavior.
set -euo pipefail
export LC_ALL=C
umask 077

[[ $EUID == 0 ]] || { echo "run as root; QEMU fixture needs access to the guest kernel and modules" >&2; exit 2; }
[[ $(uname -m) == x86_64 ]] || { echo "requires an x86_64 Linux host" >&2; exit 2; }
for cmd in qemu-system-x86_64 busybox cpio gzip ldd modprobe python3 timeout; do
  command -v "$cmd" >/dev/null || { echo "missing prerequisite: $cmd" >&2; exit 2; }
done
busybox_bin=$(realpath "$(command -v busybox)")
busybox_ldd=$(ldd "$busybox_bin" 2>&1 || true)
if [[ $busybox_ldd != *'not a dynamic executable'* && $busybox_ldd != *'statically linked'* ]]; then
  echo "busybox must be statically linked (install busybox-static)" >&2
  exit 2
fi
for applet in mount ifconfig route wget insmod poweroff; do
  busybox --list | grep -Fx "$applet" >/dev/null || { echo "busybox is missing the $applet applet" >&2; exit 2; }
done

release=${VNET_GUEST_KERNEL_RELEASE:-$(uname -r)}
kernel="/boot/vmlinuz-$release"
modules="/lib/modules/$release"
[[ -r $kernel && -d $modules ]] || {
  echo "missing matching guest kernel or modules for $release; set VNET_GUEST_KERNEL_RELEASE" >&2
  exit 2
}
echo "Using QEMU TCG for separate guest kernels; this probe uses host-relayed user networking only." >&2

repo_root=$(cd -- "$(dirname -- "$0")/../.." && pwd)
guest_script="$repo_root/tests/integration/qemu/remote_peering_guest.sh"
tmp=$(mktemp -d /var/tmp/vnet-qemu-peering-probe.XXXXXXXX)
chmod 700 "$tmp"
server_pid=""
qemu_pids=()

cleanup() {
  local result=$?
  trap - EXIT
  set +e
  for pid in "${qemu_pids[@]}"; do kill "$pid" 2>/dev/null; done
  [[ -z $server_pid ]] || kill "$server_pid" 2>/dev/null
  for pid in "${qemu_pids[@]}" "$server_pid"; do
    [[ -z $pid ]] || wait "$pid" 2>/dev/null
  done
  if (( result != 0 )); then
    for log in "$tmp"/guest-a.serial "$tmp"/guest-b.serial "$tmp"/guest-a.qemu.log "$tmp"/guest-b.qemu.log "$tmp"/controller.log; do
      if [[ -f $log ]]; then echo "--- $log ---" >&2; tail -n 100 "$log" >&2; fi
    done
    echo "Preserving failed QEMU probe data at $tmp" >&2
  else
    rm -rf -- "$tmp"
  fi
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$tmp/controller.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys
from urllib.parse import urlparse

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        pieces = parsed.path.strip('/').split('/')
        name = pieces[1] if len(pieces) == 2 and pieces[0] == 'node' else ''
        if name not in {'a', 'b'}:
            self.send_error(404)
            return
        body = f'ready:{name}'.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        with open(sys.argv[2], 'a', buffering=1) as log:
            log.write(f'controller-reached node={name}\n')
    def log_message(self, fmt, *args):
        pass

server = HTTPServer(('0.0.0.0', 0), Handler)
with open(sys.argv[1], 'w') as port_file:
    port_file.write(str(server.server_port))
server.serve_forever()
PY

python3 -u "$tmp/controller.py" "$tmp/controller.port" "$tmp/controller.log" &
server_pid=$!
for _ in $(seq 1 100); do
  [[ -s "$tmp/controller.port" ]] && break
  kill -0 "$server_pid" || { echo "controller probe failed to start" >&2; exit 1; }
  sleep .05
done
[[ -s "$tmp/controller.port" ]] || { echo "controller probe failed to bind" >&2; exit 1; }
port=$(cat "$tmp/controller.port")

# Build an isolated initramfs with only the static shell utility and virtio
# modules needed by QEMU's user-mode network device.
mkdir -p "$tmp/base"/{bin,dev,modules,etc,proc,sys}
install -m 755 "$busybox_bin" "$tmp/base/bin/busybox"
mknod "$tmp/base/dev/console" c 5 1
mknod "$tmp/base/dev/null" c 1 3
ln -s busybox "$tmp/base/bin/sh"
mapfile -t module_paths < <(
  for name in virtio_pci virtio_net; do modprobe --set-version "$release" --show-depends "$name"; done \
    | awk '$1 == "insmod" {print $2}' | awk '!seen[$0]++'
)
: >"$tmp/base/modules/load"
for path in "${module_paths[@]}"; do
  base=${path##*/}; base=${base%%.ko*}.ko; target="$tmp/base/modules/$base"
  case "$path" in
    *.xz) xzcat "$path" >"$target" ;;
    *.zst)
      command -v zstdcat >/dev/null || { echo "missing prerequisite: zstdcat for $path" >&2; exit 2; }
      zstdcat "$path" >"$target"
      ;;
    *.gz) gzip -dc "$path" >"$target" ;;
    *.ko) install -m 644 "$path" "$target" ;;
    *) echo "unsupported kernel module compression: $path" >&2; exit 2 ;;
  esac
  printf '/modules/%s\n' "$base" >>"$tmp/base/modules/load"
done

build_initramfs() {
  local name="$1" root="$tmp/root-$1"
  cp -a "$tmp/base" "$root"
  install -m 755 "$guest_script" "$root/init"
  printf 'name=%q\ncontroller_url=%q\n' \
    "$name" "http://10.0.2.2:$port/node/$name" >"$root/etc/vnet-fixture"
  (cd "$root" && find . -print0 | cpio --null --create --format=newc --quiet | gzip -1) >"$tmp/$name.initrd"
}
build_initramfs a
build_initramfs b

start_guest() {
  local name="$1"
  timeout 60 qemu-system-x86_64 \
    -machine q35,accel=tcg -cpu max -m 256 -smp 1 \
    -kernel "$kernel" -initrd "$tmp/$name.initrd" \
    -append 'console=ttyS0 rdinit=/init panic=-1' \
    -display none -serial "file:$tmp/guest-$name.serial" -monitor none \
    -no-reboot -nic user,model=virtio-net-pci >"$tmp/guest-$name.qemu.log" 2>&1 &
  qemu_pids+=("$!")
}
start_guest a
start_guest b

wait_marker() {
  local name="$1" marker="$2" index=0
  [[ $name == b ]] && index=1
  for _ in $(seq 1 300); do
    [[ -f "$tmp/guest-$name.serial" ]] && grep -Fq "$marker" "$tmp/guest-$name.serial" && return 0
    if ! kill -0 "${qemu_pids[$index]}" 2>/dev/null; then
      echo "guest $name exited before reporting: $marker" >&2
      return 1
    fi
    sleep .1
  done
  echo "guest $name timed out before reporting: $marker" >&2
  return 1
}
wait_marker a 'GUEST_READY name=a'
wait_marker b 'GUEST_READY name=b'
wait_marker a 'CONTROLLER_REACHABLE name=a'
wait_marker b 'CONTROLLER_REACHABLE name=b'

boot_a=$(sed -n 's/.*GUEST_READY name=a kernel=\([^ ]*\) boot_id=\([^ ]*\).*/\1 \2/p' "$tmp/guest-a.serial" | tail -1)
boot_b=$(sed -n 's/.*GUEST_READY name=b kernel=\([^ ]*\) boot_id=\([^ ]*\).*/\1 \2/p' "$tmp/guest-b.serial" | tail -1)
[[ -n $boot_a && -n $boot_b ]] || { echo "guest kernel identity markers were incomplete" >&2; exit 1; }
[[ ${boot_a%% *} == "$release" && ${boot_b%% *} == "$release" ]] || {
  echo "guest kernel release did not match the selected image $release" >&2
  exit 1
}
[[ ${boot_a#* } != "${boot_b#* }" ]] || { echo "guest kernels shared a boot ID; expected independent boot instances" >&2; exit 1; }
grep -Fxq 'controller-reached node=a' "$tmp/controller.log"
grep -Fxq 'controller-reached node=b' "$tmp/controller.log"
for pid in "${qemu_pids[@]}"; do wait "$pid"; done
qemu_pids=()
echo "QEMU fixture probe passed: guest-a=$boot_a guest-b=$boot_b; controller reached through QEMU user-network host relay."
