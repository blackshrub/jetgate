#!/bin/sh
# Called with the number of versions that stay installed: 0 when jetgate is removed, 1 at an update.
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then systemctl disable --now jetgate || true; fi
exit 0
