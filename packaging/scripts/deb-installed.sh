#!/bin/sh
# Called with "configure" and the version before, which is empty at the first installation, but not after "remove".
set -e
[ "$1" = configure ] || exit 0
sh /usr/share/jetgate/take-over.sh || true
if [ -z "$2" ] && getent group www-data >/dev/null && getent passwd jetgate >/dev/null; then
  # Only this group may open the socket of PHP-FPM. Once is enough: whoever takes the user out of the group again has a reason.
  if usermod --append --groups www-data jetgate; then
    echo "The user jetgate is now in the group www-data, which may open the socket of PHP-FPM. It can also read the files that are" \
      "open to this group only. To undo this: gpasswd --delete jetgate www-data"
  fi
fi
# At an update, a service that somebody has stopped stays stopped.
if [ -z "$2" ] || [ -e /run/jetgate.returns ]; then
  rm -f /run/jetgate.returns
  if [ -d /run/systemd/system ]; then
    if deb-systemd-helper --quiet was-enabled jetgate.service; then deb-systemd-helper enable jetgate.service >/dev/null || true; fi
    deb-systemd-invoke start jetgate.service || echo "jetgate has not started yet, for example because another server uses port 80. Go on with: jetgate setup" >&2
  fi
fi
exit 0
