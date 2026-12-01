#!/usr/bin/env bash
# The encrypted scratch volume clamd spools a scanned file on, on the production VM (TRUST N10,
# Projective Decision #660). Run as root by projective-safety-spool.service at boot, before Docker.
#
#   encrypted-spool.sh start    a fresh backing file, opened with a random key, formatted and mounted
#   encrypted-spool.sh stop     unmounted, closed, and the backing file deleted
#   encrypted-spool.sh check    exits 0 only when the mount point is this volume, encrypted
#   encrypted-spool.sh status   what is mounted, and how (never the key)
#
# The key: cryptsetup reads 64 bytes from /dev/urandom straight into the kernel (dm-crypt plain
# mode, AES-XTS-512). It is never in a file, a variable, a log or a secret store, and it dies with
# the mapping, so a restart, a crash or a lost disk leaves nothing readable on the backing file.
#
# The wipe: the filesystem is mounted with `discard` and the mapping passes discards through, so the
# blocks of every file clamd removes after a scan are discarded at once, punched out of the backing
# file. Between scans the volume holds nothing.
#
# The guard: the bare mount point is made immutable before anything is mounted on it. If the volume
# is missing (the unit failed, someone unmounted it), clamd cannot write a byte under
# /srv/projective-spool, so every scan fails closed (the app answers 503) instead of spooling a file
# in the clear on the root disk.
#
# Settings (environment): SPOOL_IMAGE, SPOOL_SIZE, SPOOL_MOUNT, SPOOL_NAME, SPOOL_OWNER.
set -euo pipefail

SPOOL_IMAGE="${SPOOL_IMAGE:-/var/lib/projective-safety/spool.img}"
# One 2 GiB stream (2147483645 bytes at most) plus the largest member clamd unpacks from it.
SPOOL_SIZE="${SPOOL_SIZE:-6G}"
SPOOL_MOUNT="${SPOOL_MOUNT:-/srv/projective-spool}"
SPOOL_NAME="${SPOOL_NAME:-projective-spool}"
# clamd's user in clamav/clamav: uid 100, gid 101.
SPOOL_OWNER="${SPOOL_OWNER:-100:101}"

die() {
	echo "encrypted-spool: $*" >&2
	exit 1
}

mapped() { [ -e "/dev/mapper/$SPOOL_NAME" ]; }
mounted() { mountpoint -q "$SPOOL_MOUNT"; }
loops() { losetup -j "$SPOOL_IMAGE" 2>/dev/null | cut -d: -f1; }

start() {
	[ "$(id -u)" -eq 0 ] || die "run as root"
	mounted && die "$SPOOL_MOUNT is already mounted"
	mapped && die "/dev/mapper/$SPOOL_NAME already exists: run stop first"

	# The guard first: an immutable, empty mount point.
	[ -d "$SPOOL_MOUNT" ] || mkdir -m 0000 -p "$SPOOL_MOUNT"
	chattr +i "$SPOOL_MOUNT"

	# A fresh backing file every boot: whatever the last one held was under a key that no longer exists.
	mkdir -m 0700 -p "$(dirname "$SPOOL_IMAGE")"
	rm -f "$SPOOL_IMAGE"
	fallocate -l "$SPOOL_SIZE" "$SPOOL_IMAGE"
	chmod 0600 "$SPOOL_IMAGE"
	local loop
	loop="$(losetup --find --show "$SPOOL_IMAGE")"

	# Plain mode reads exactly the key size from the key file: 512 bits, 64 random bytes.
	cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 512 \
		--key-file /dev/urandom --allow-discards "$loop" "$SPOOL_NAME"
	mkfs.ext4 -q -F -m 0 -L "$SPOOL_NAME" "/dev/mapper/$SPOOL_NAME"
	mount -o discard,nosuid,nodev,noexec,noatime "/dev/mapper/$SPOOL_NAME" "$SPOOL_MOUNT"
	rmdir "$SPOOL_MOUNT/lost+found" 2>/dev/null || true
	chown "$SPOOL_OWNER" "$SPOOL_MOUNT"
	chmod 0700 "$SPOOL_MOUNT"
	echo "encrypted-spool: $SPOOL_MOUNT is $SPOOL_SIZE on /dev/mapper/$SPOOL_NAME, its key only in the kernel"
}

stop() {
	[ "$(id -u)" -eq 0 ] || die "run as root"
	if mounted; then umount "$SPOOL_MOUNT"; fi
	if mapped; then cryptsetup close "$SPOOL_NAME"; fi
	local loop
	for loop in $(loops); do losetup -d "$loop"; done
	rm -f "$SPOOL_IMAGE"
	echo "encrypted-spool: closed; $SPOOL_MOUNT is the bare, immutable mount point again"
}

check() {
	mounted || die "$SPOOL_MOUNT is not mounted: clamd cannot spool, so scans fail closed"
	[ "$(findmnt -n -o SOURCE "$SPOOL_MOUNT")" = "/dev/mapper/$SPOOL_NAME" ] ||
		die "$SPOOL_MOUNT is not /dev/mapper/$SPOOL_NAME"
	cryptsetup status "$SPOOL_NAME" | grep -q "type:.*PLAIN" || die "$SPOOL_NAME is not a dm-crypt mapping"
	findmnt -n -o OPTIONS "$SPOOL_MOUNT" | grep -qw discard || die "$SPOOL_MOUNT is mounted without discard"
	echo "encrypted-spool: ok"
}

status() {
	if mounted; then
		findmnt -n -o SOURCE,FSTYPE,SIZE,USED,OPTIONS "$SPOOL_MOUNT"
		cryptsetup status "$SPOOL_NAME" | grep -E "type:|cipher:|keysize:|discards" || true
	else
		echo "encrypted-spool: $SPOOL_MOUNT is not mounted"
	fi
}

case "${1:-}" in
start) start ;;
stop) stop ;;
check) check ;;
status) status ;;
*) die "usage: $0 start|stop|check|status" ;;
esac
