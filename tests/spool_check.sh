#!/usr/bin/env bash
# TRUST N10 (Projective #660): deploy/encrypted-spool.sh does what it says, inside a privileged Linux
# container (tests/test_spool.py, or by hand: see the README's "Large files"). Needs cryptsetup,
# e2fsprogs and util-linux. Prints `spool-check: ok` and exits 0, or names the first claim that failed.
set -euo pipefail
export DM_DISABLE_UDEV=1 # no udev in a container: libdevmapper makes the /dev/mapper node itself

S=/src/deploy/encrypted-spool.sh
# A small ext4 "root disk", so chattr and hole punching behave as they do on the VM.
truncate -s 1G /root-disk.img
mkfs.ext4 -q -F /root-disk.img
mkdir -p /vm
mount -o loop /root-disk.img /vm
export SPOOL_IMAGE=/vm/var/lib/projective-safety/spool.img SPOOL_SIZE=256M SPOOL_MOUNT=/vm/srv/projective-spool
cleanup() {
	bash "$S" stop >/dev/null 2>&1 || true
	chattr -i "$SPOOL_MOUNT" 2>/dev/null || true
	umount /vm 2>/dev/null || true
}
trap cleanup EXIT
fail() {
	echo "spool-check: FAILED: $*" >&2
	exit 1
}
kib() { du -k "$SPOOL_IMAGE" | cut -f1; }

bash "$S" start
bash "$S" check
[ "$(stat -c %u:%g:%a "$SPOOL_MOUNT")" = "100:101:700" ] || fail "the spool is not clamd's (100:101, 0700)"
dmsetup table projective-spool | grep -q " crypt aes-xts-plain64 " || fail "not an AES-XTS dm-crypt mapping"
cryptsetup status projective-spool | grep -q "keysize: 512 bits" || fail "not a 512-bit key"

# A scanned file is ciphertext on the backing file.
marker="projective-spool-plaintext-marker"
{ yes "$marker" || true; } | head -c 64M | # `yes` ends on SIGPIPE once head has its 64 MiB
	setpriv --reuid=100 --regid=101 --clear-groups tee "$SPOOL_MOUNT/stream.bin" >/dev/null
sync
written=$(kib)
[ "$written" -ge 60000 ] || fail "the backing file holds ${written} KiB after a 64 MiB write"
if grep -qa "$marker" "$SPOOL_IMAGE"; then fail "the plaintext is on the backing file"; fi

# The wipe: removing a file discards its blocks from the backing file.
rm "$SPOOL_MOUNT/stream.bin"
sync
sleep 1
after=$(kib)
[ "$after" -lt $((written - 32768)) ] || fail "removing the file left ${after} of ${written} KiB on the backing file"

# Closed, the bare mount point refuses writes, root's included, and the backing file is gone.
bash "$S" stop
if touch "$SPOOL_MOUNT/leak" 2>/dev/null; then fail "an unmounted spool took a write"; fi
[ ! -e "$SPOOL_IMAGE" ] || fail "stop left the backing file"
if bash "$S" check 2>/dev/null; then fail "check passed with nothing mounted"; fi

# It comes up again on the next boot, with a new key.
bash "$S" start >/dev/null
bash "$S" check >/dev/null
bash "$S" stop >/dev/null
echo "spool-check: ok"
