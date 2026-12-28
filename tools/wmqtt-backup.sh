#!/bin/sh
# wmqtt-backup.sh - one dated archive of everything a WMQtt server needs.
#
#   sudo tools/wmqtt-backup.sh [destination folder] [days to keep]
#
# Saves the Dynamic Security file (accounts, roles, bans), the archives' history
# and files, /etc/wmqtt and Mosquitto's configuration, as
# <destination>/wmqtt-backup-YYYYmmdd-HHMM.tar.gz (mode 600), and deletes backups older
# than the days to keep (default 14).  Restore: stop Mosquitto and the services,
# "tar -xzf backup.tar.gz -C /", start them again.
#
# Paths can be changed with DYNSEC=... ARCHIVES=... in the environment.
set -eu
DEST=${1:-/var/backups/wmqtt}
KEEP=${2:-14}
DYNSEC=${DYNSEC:-}
if [ -z "$DYNSEC" ]; then
	for f in /var/lib/mosquitto/dynamic-security.json /etc/mosquitto/dynamic-security.json /var/lib/mosquitto/dynsec.json; do
		[ -f "$f" ] && DYNSEC=$f && break
	done
fi
ARCHIVES=${ARCHIVES:-/var/lib/wmqtt-archive /var/lib/private/wmqtt-archive}
mkdir -p "$DEST"
chmod 700 "$DEST"
OUT="$DEST/wmqtt-backup-$(date +%Y%m%d-%H%M).tar.gz"
LIST=""
for p in $DYNSEC $ARCHIVES /etc/wmqtt /etc/mosquitto; do
	[ -e "$p" ] && LIST="$LIST $p"
done
[ -n "$LIST" ] || { echo "nothing to back up found" >&2; exit 1; }
umask 077
# shellcheck disable=SC2086
tar -czf "$OUT" --ignore-failed-read $LIST 2>/dev/null || tar -czf "$OUT" $LIST
echo "wrote $OUT ($(du -h "$OUT" | cut -f1))"
find "$DEST" -name 'wmqtt-backup-*.tar.gz' -mtime +"$KEEP" -delete
