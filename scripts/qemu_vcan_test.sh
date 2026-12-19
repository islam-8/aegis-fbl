#!/usr/bin/env bash
# Runs the demo and the integration suite on a real Linux SocketCAN interface (vcan0)
# inside a QEMU virtual machine. For hosts whose own kernel has no CAN support, or where root is
# not available. The host's root file system is shared read-only over 9p, so nothing is copied.
#
# Needs: qemu-system-x86, busybox-static, cpio, zstd, iproute2, and an installed kernel with the CAN modules
# (Ubuntu: linux-image-<ver>-generic and linux-modules-extra-<ver>-generic), plus a finished build.
#   BUILD_DIR       build tree with vecu (default: build)
#   PYTHON          interpreter with requirements.txt installed (default: python3)
#   VM_TESTS        pytest -k expression (default: everything except the P2 latency test,
#                   whose 50 ms limit makes no sense under software emulation)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$(cd "${BUILD_DIR:-$ROOT/build}" && pwd)"
PYTHON="$(command -v "${PYTHON:-python3}")"
TESTS="${VM_TESTS:-not within_p2}"

KVER="$(for d in /lib/modules/*; do
            ls "$d"/kernel/net/can/can.ko* >/dev/null 2>&1 && basename "$d"
        done | sort -V | tail -1)"
[[ -n "$KVER" && -r "/boot/vmlinuz-$KVER" ]] || { echo "no readable kernel with CAN modules found"; exit 1; }
MODULES="/lib/modules/$KVER/kernel"

WORK="$(mktemp -d /tmp/aegis-vm.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/initramfs/bin" "$WORK/initramfs/modules" "$WORK/initramfs/proc" \
         "$WORK/initramfs/sys" "$WORK/initramfs/dev" "$WORK/initramfs/host"
cp "$(command -v busybox)" "$WORK/initramfs/bin/busybox"
for module in fs/netfs/netfs net/9p/9pnet net/9p/9pnet_virtio fs/9p/9p net/can/can \
              net/can/can-raw drivers/net/can/dev/can-dev drivers/net/can/vcan; do
    zstd -dq "$MODULES/$module.ko.zst" -o "$WORK/initramfs/modules/$(basename "$module").ko" 2>/dev/null \
        || cp "$MODULES/$module.ko" "$WORK/initramfs/modules/$(basename "$module").ko"
done

cat > "$WORK/initramfs/init" <<INIT
#!/bin/busybox sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
for m in netfs 9pnet 9pnet_virtio 9p can can-raw can-dev vcan; do insmod /modules/\$m.ko || echo "insmod \$m failed"; done
mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=1048576 host /host || { echo "9p mount failed"; poweroff -f; }
mount -t tmpfs tmpfs /host/run; mkdir /host/run/tmp
mount -t proc proc /host/proc; mount -t sysfs sys /host/sys; mount --bind /dev /host/dev
chroot /host /bin/sh -c 'ip link add dev vcan0 type vcan && ip link set vcan0 mtu 72 && ip link set vcan0 up && ip -details link show vcan0 | head -3'
echo "VM kernel: \$(uname -r)"
chroot /host /bin/bash -c 'cd "$ROOT" && export TMPDIR=/run/tmp HOME=/run/tmp PYTHONDONTWRITEBYTECODE=1 PATH="$(dirname "$PYTHON"):/usr/sbin:/usr/bin:/sbin:/bin" PYTHONPATH="$ROOT/tools" AEGIS_BUS=socketcan:vcan0 AEGIS_BUILD_DIR="$BUILD" BUILD_DIR="$BUILD" && echo "--- demo on vcan0" && scripts/demo.sh && echo "--- integration tests on vcan0" && "$PYTHON" -m pytest -q -p no:cacheprovider -k "$TESTS"; echo "VM-PAYLOAD-EXIT=\$?"'
poweroff -f
INIT
chmod +x "$WORK/initramfs/init"
(cd "$WORK/initramfs" && find . | cpio -o -H newc --quiet | gzip -1 > "$WORK/init.img")

echo "booting kernel $KVER in QEMU (software emulation: this takes a few minutes)"
qemu-system-x86_64 -m 1024 -smp 1 -accel tcg -cpu max -nographic -no-reboot \
    -kernel "/boot/vmlinuz-$KVER" -initrd "$WORK/init.img" \
    -append "console=ttyS0 quiet loglevel=3 panic=-1 rdinit=/init" \
    -virtfs local,path=/,mount_tag=host,security_model=none,readonly=on
