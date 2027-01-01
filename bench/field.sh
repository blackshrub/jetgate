#!/bin/bash
# The whole test: every server, 2 to 32 cores, 1 to 10,240 connections, without and with a firewall, files, cache, HTTPS, HTTP/2,
# HTTP/3 and a steady load. It is what the numbers in docs/numbers.md come from.
#
# usage: IMAGES=FOLDER bench/calm.sh bench/field.sh [--v1] JETGATE        (as root, on a dedicated machine)
# The firewall tests use the built-in OWASP rules and the jetgate engine in separate runs. Use --v1 for the 1.0.0 field with external rules.
# FOLDER is what images.sh, firewalls.sh, sources.sh and loads.sh made. JETGATE is the binary to test. The results go to ./results.
# Every server starts afresh in each round, a sample takes one second or more (lanes.py), and the median of the rounds counts. CORES="2 16" and
# ROUNDS=3 make it shorter, FROM=4 adds rounds to those that are there. A machine with 96 cores is enough for a server with 32.
set -euo pipefail
modes=(--both-rules)
if [[ ${1:-} == --v1 ]]; then modes=(); shift; fi
[[ $# == 1 ]] || { echo "Run bench/field.sh [--v1] JETGATE with the path to one program." >&2; exit 1; }
jetgate=$(realpath "$1")
bench=$(dirname "$(realpath "$0")")
started=$SECONDS
# Two at once would share the cores, and every number of both would be wrong. A run that was started by a service outlives that service.
exec 9> /run/lock/jetgate-field
flock --nonblock 9 || { echo "Another benchmark is running. Wait for it to finish before starting this one." >&2; exit 1; }
rounds=${ROUNDS:-5}
export BENCH_ROUNDS=1
read -ra order <<<"${CORES:-32 2 16 4 8}"
export JETGATE_WITHOUT_IO_URING=${JETGATE_WITHOUT_IO_URING-1}
[ -n "$JETGATE_WITHOUT_IO_URING" ] || unset JETGATE_WITHOUT_IO_URING
export LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
export BENCH_PLACED=1
mkdir -p results

# What the machine is.
lscpu > results/lscpu.txt
lscpu --parse=CPU,NODE,SOCKET,CORE > results/topology.csv
uname -a > results/kernel.txt
cat /proc/cmdline >> results/kernel.txt
{ cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null || echo "no governor"; } | sort | uniq -c > results/governor.txt
cat /sys/devices/system/cpu/smt/control > results/smt.txt 2>/dev/null || true

export PATH="$IMAGES/bin:$PATH" H2O="$IMAGES/built/h2o/bin/h2o" LIGHTTPD="$IMAGES/bin/lighttpd"
sha256sum "$jetgate" "$bench"/*.py "$(command -v wrk)" "$(command -v wrk2)" "$(command -v h2load)" > results/programs.new
if [ "${FROM:-1}" -gt 1 ]; then
    cmp results/programs.sha256 results/programs.new || { echo "The programs changed. Use a new results folder and start from round 1." >&2; exit 1; }
fi
mv results/programs.new results/programs.sha256
cat > "$LIGHTTPD" <<'EOF'
#!/bin/sh
exec "$IMAGES/built/lighttpd/sbin/lighttpd" -m "$IMAGES/built/lighttpd/lib/lighttpd" "$@"
EOF
chmod 755 "$LIGHTTPD"
python3 - "$bench" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from servers import FIREWALLS, SERVERS, program
for field in SERVERS, FIREWALLS:
    for name, (image, path, *_) in field.items():
        if not program(image, path):
            raise SystemExit(f"Missing {name}")
PY

# How calm the machine is. Each sample says too how fast the cores were and what others did on them.
[ -n "${BENCH_APART:-}" ] || { echo "start this with bench/calm.sh"; exit 1; }
{ echo "cores for everything else: $BENCH_APART"; cat /proc/self/cgroup
  for part in system.slice user.slice init.scope; do echo "$part $(cat /sys/fs/cgroup/$part/cpuset.cpus.effective)"; done
  echo "clock: $(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_max_freq | sort | uniq -c | xargs) kHz"
  echo "deep sleep: $(for state in /sys/devices/system/cpu/cpu*/cpuidle/state*; do echo "$(cat "$state/name") $(cat "$state/disable")"; done | sort | uniq -c | awk '{ printf "%s%s on %d threads: %s", sep, $2, $1, $3 ? "off" : "on"; sep = ", " }')"
  echo "timers: $(systemctl list-timers --no-legend | wc -l)"; echo "kernel work: $(cat /sys/devices/virtual/workqueue/cpumask)"
  echo "too hot, times: $(cat /sys/devices/system/cpu/cpu*/thermal_throttle/package_throttle_count | sort -n | tail -1)"; } > results/calm.txt
rm -f results/failed.txt results/overloaded.txt results/disturbed.txt
python3 "$bench/lanes.py" "${modes[@]}" "$jetgate" "${FROM:-1}" "$rounds" "${order[@]}"

# Every sample in which the server did not use at least 95% of its cores.
python3 "$bench/field_summary.py" | tee results/not-the-limit.txt
echo "too hot, times: $(cat /sys/devices/system/cpu/cpu*/thermal_throttle/package_throttle_count | sort -n | tail -1)" >> results/calm.txt
total=$((SECONDS - started))
echo "total time: $((total / 60)) minutes $((total % 60)) seconds" | tee results/total-time.txt
[ ! -f results/failed.txt ]
