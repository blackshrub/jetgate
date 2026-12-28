#!/bin/sh
# Called with the number of versions that are installed then: 1 at the first installation, 2 at an update.
if [ "$1" -ge 2 ]; then
  [ ! -d /run/systemd/system ] || systemctl daemon-reload || true
  if /usr/bin/jetgate status /etc/jetgate >/dev/null 2>&1; then
    # The new version takes over from the running one, and no request is lost. If it does not start, the running one goes on.
    /usr/bin/jetgate restart /etc/jetgate || echo "The version before is still running. Correct what is named above, then run: jetgate restart" >&2
  fi
  exit 0
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl preset jetgate >/dev/null 2>&1 || true
  echo "Start jetgate now and at every boot: systemctl enable --now jetgate"
fi
echo "Your sites belong in /etc/jetgate/sites. Documentation: https://jetgate.io/docs/"
exit 0
