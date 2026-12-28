#!/bin/sh
# After an update: the new version takes over from every server that runs from this program, whatever its configuration is, and no request
# is lost. If it does not start, the version before goes on and is named here. The update itself never fails because of that.
program=/usr/bin/jetgate
[ ! -d /run/systemd/system ] || systemctl daemon-reload || true

# The processes of the program, also of the one that has just been replaced. In a container, even root may see only the name of a process.
processes() {
  ls -l /proc/[0-9]*/exe 2>/dev/null | sed -n "s|.* /proc/\([0-9]*\)/exe -> $program\( (deleted)\)*\$|\1|p"
  grep -lx jetgate /proc/[0-9]*/comm 2>/dev/null | while read -r name; do
    readlink "${name%comm}exe" >/dev/null 2>&1 || echo "$name" | tr -cd '0-9\n'
  done
}

# Whether a process has the same process numbers (pid) or the same network (net) as this script.
shares() {
  its=$(readlink "/proc/$number/ns/$1" 2>/dev/null) || return 0
  [ "$its" = "$(readlink "/proc/self/ns/$1")" ]
}

for number in $(processes); do
  # A container has a program of its own, and its own updates.
  shares pid || continue
  way=''
  shares net || way="nsenter --net=/proc/$number/ns/net "
  # Only a server answers. A command does not, nor does a server that has handed over and stays for its last visitors.
  # shellcheck disable=SC2086
  timeout 10 $way$program status "$number" >/dev/null 2>&1
  case $? in
    # shellcheck disable=SC2086
    0) timeout 120 $way$program restart "$number" && continue ;;
    1 | 3) continue ;;
    *) echo "jetgate has not answered within ten seconds." >&2 ;;
  esac
  echo "The version before still runs as process $number: $(tr -c '[:print:]' ' ' <"/proc/$number/cmdline")" >&2
  echo "Correct what is named above, then run: ${way}jetgate restart $number" >&2
done
exit 0
