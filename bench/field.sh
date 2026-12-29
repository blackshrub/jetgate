#!/bin/bash
# The whole test: every server, 2 to 40 cores, 1 to 10,240 connections, without and with a firewall, files, cache, HTTPS, HTTP/2,
# HTTP/3 and a steady load. It is what the numbers in docs/numbers.md come from.
#
# usage: IMAGES=FOLDER bench/calm.sh bench/field.sh JETGATE        (as root, on a machine that has nothing else to do)
# FOLDER is what images.sh, firewalls.sh, sources.sh and loads.sh made. JETGATE is the binary to test. The results go to ./results.
# Every server starts afresh in each round, a sample takes five seconds, and the median of the rounds counts. CORES="2 16" and
# ROUNDS=3 make it shorter, FROM=4 adds rounds to those that are there. A machine with 96 cores is enough for a server with 32.
set -euo pipefail
jetgate=$(realpath "${1:?the binary of jetgate}")
bench=$(dirname "$(realpath "$0")")
started=$SECONDS
rounds=${ROUNDS:-5}
export BENCH_SECONDS=${BENCH_SECONDS:-5} BENCH_ROUNDS=1
read -ra order <<<"${CORES:-32 2 16 4 8 40}"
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

one() { # script, name of the result, number of cores, round, options
    local to=results/$3
    mkdir -p "$to"
    rm -f "$to/$2-$4.jsonl"
    # One failure must not end the rented time of all others.
    if ! BENCH_CORES=$3 BENCH_SAMPLES="$to/$2-$4.jsonl" python3 "$bench/$1" "${@:5}" "$jetgate" > "$to/$2-$4.txt" 2> "$to/$2-$4.err"; then
        echo "FAILED: $1, $3 cores, round $4: $(tail -n 1 "$to/$2-$4.err")" | tee -a results/failed.txt
    fi
}

# How calm the machine is. Each sample says too how fast the cores were and what others did on them.
[ -n "${BENCH_APART:-}" ] || { echo "start this with bench/calm.sh"; exit 1; }
{ echo "cores for everything else: $BENCH_APART"; cat /proc/self/cgroup
  for part in system.slice user.slice init.scope; do echo "$part $(cat /sys/fs/cgroup/$part/cpuset.cpus.effective)"; done
  echo "clock: $(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_max_freq | sort | uniq -c | xargs) kHz"
  echo "timers: $(systemctl list-timers --no-legend | wc -l)"; echo "kernel work: $(cat /sys/devices/virtual/workqueue/cpumask)"
  echo "too hot, times: $(cat /sys/devices/system/cpu/cpu*/thermal_throttle/package_throttle_count | sort -n | tail -1)"; } > results/calm.txt
rm -f results/failed.txt results/overloaded.txt
for ((round = ${FROM:-1}; round <= rounds; round++)); do
    for cores in "${order[@]}"; do
        begun=$SECONDS
        one proxy.py without "$cores" "$round"
        one firewall.py with "$cores" "$round"
        one connections.py curve "$cores" "$round"
        one connections.py guardedcurve "$cores" "$round" --firewall
        for scene in files cache https http2 http3 steady; do one scenarios.py "$scene" "$cores" "$round" "$scene"; done
        # The client has six times the work of the server here, so a larger server would wait for it.
        [ "$cores" -gt 8 ] || one scenarios.py handshakes "$cores" "$round" handshakes
        echo "round $round, $cores cores: $((SECONDS - begun)) seconds"
    done
    # The next round goes the other way, so that a machine that slows down does not always hit the same number of cores.
    mapfile -t order < <(printf '%s\n' "${order[@]}" | tac)
done

# Every sample in which the server did not use at least 95% of its cores.
python3 - <<'PY' | tee results/not-the-limit.txt
import json
from pathlib import Path

found = 0
for file in sorted(Path("results").glob("*/*.jsonl")):
    pending = set()
    for row in map(json.loads, file.read_text().splitlines()):
        if "failed" in row:
            # A competitor that cannot carry a load, even with more time, is a result. Everything else has to be repaired.
            kind = "overloaded" if row["failed"] != "jetgate" and row.get("no_responses") is True and "seconds" in row else "failed"
            with Path(f"results/{kind}.txt").open("a") as log:
                print(f"{file}: {row['failed']}, {row['case']}: {row['reason'].splitlines()[0]}", file=log)
            continue
        if "case" not in row:
            continue
        key = row["server"], row["case"], row["round"]
        if row.get("disturbed"):
            pending.add(key)
            print(f"{file}: {row['server']}, {row['case']}, round {row['round']}: DISTURBED, others {row['others']}%, {row['mhz']} MHz")
            continue
        pending.discard(key)
        if row.get("busy", 1) < 0.95:
            found += 1
            print(f"{file}: {row['server']}, {row['case']}, round {row['round']}: {row['busy']:.0%} of {row['cores']} cores")
    if pending:
        with Path("results/failed.txt").open("a") as log:
            for name, case, number in sorted(pending):
                print(f"{file}: {name}, {case}, round {number}: all attempts disturbed", file=log)
print(f"{found} samples in which the server was not the limit")
PY
echo "too hot, times: $(cat /sys/devices/system/cpu/cpu*/thermal_throttle/package_throttle_count | sort -n | tail -1)" >> results/calm.txt
total=$((SECONDS - started))
echo "total time: $((total / 60)) minutes $((total % 60)) seconds" | tee results/total-time.txt
[ ! -f results/failed.txt ]
