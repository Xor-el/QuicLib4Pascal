#!/bin/sh
# /init of the PowerPC64 BE guest (an initramfs: the whole root filesystem is in RAM).
# Mounts the pseudo filesystems, brings loopback up, runs /guest-run.sh with its output on the
# console, prints the exit marker the host parses, and powers the machine off.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
exec >/dev/hvc0 2>&1 </dev/hvc0
echo "GUEST-UP $(uname -srm)"
if /lo-up; then
  /guest-run.sh
  RC=$?
else
  echo "the loopback interface did not come up"
  RC=1
fi
echo "=== GUEST exit=$RC"
sync
echo o > /proc/sysrq-trigger
sleep 30
