#!/bin/sh
# Called with the number of versions that are installed then: 1 at the first installation, 2 at an update.
if [ "$1" -ge 2 ]; then
  sh /usr/share/jetgate/take-over.sh
  exit 0
fi
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  systemctl preset jetgate >/dev/null 2>&1 || true
  echo "Start jetgate now and at every boot: systemctl enable --now jetgate"
fi
echo "Or have it set up your first site, step by step: jetgate setup"
exit 0
