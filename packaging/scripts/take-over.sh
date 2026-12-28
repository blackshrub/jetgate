#!/bin/sh
# After an update: the new version takes over from the running one, and no request is lost. If it does not start, the running one goes on.
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
if /usr/bin/jetgate status /etc/jetgate >/dev/null 2>&1; then
  /usr/bin/jetgate restart /etc/jetgate || echo "The version before is still running. Correct what is named above, then run: jetgate restart" >&2
fi
exit 0
