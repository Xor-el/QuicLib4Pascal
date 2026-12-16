#!/bin/sh
# /init of the PowerPC64 BE guest (an initramfs: the whole root filesystem is in RAM).
# Brings the network up, runs /guest-run.sh with its output on the console, prints the exit marker
# the host parses, and powers the machine off.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export HOME=/root
mount -t devtmpfs dev /dev
exec >/dev/hvc0 2>&1 </dev/hvc0
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t tmpfs tmp /tmp
echo "GUEST-UP $(uname -srm)"
RC=3
if /ppc64-net-up /ibmveth.ko 10.0.2.15 255.255.255.0 10.0.2.2; then
  echo 'nameserver 10.0.2.3' > /etc/resolv.conf
  /guest-run.sh
  RC=$?
else
  echo "the network did not come up"
fi
echo "=== GUEST exit=$RC"
sync
echo o > /proc/sysrq-trigger
sleep 30
