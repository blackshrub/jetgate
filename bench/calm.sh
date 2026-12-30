#!/bin/bash
# Makes a machine calm that was rented for a test, then runs a command on it.
#
# usage: bench/calm.sh COMMAND [ARGUMENT...]        (as root, only on a machine that has nothing else to do)
# Everything that is not tested gets two cores, BENCH_APART, until the machine starts again: services, logins, interrupts and the
# work of the kernel. Nothing runs on a schedule any more, and the clock of all cores stays the same.
set -euo pipefail
export BENCH_APART=${BENCH_APART:-0,1}
cpus=/sys/devices/system/cpu
threads=$(for core in ${BENCH_APART//,/ }; do cat "$cpus/cpu$core/topology/thread_siblings_list"; done | paste -sd,)

systemctl stop '*.timer'
for service in cron unattended-upgrades fwupd packagekit ModemManager irqbalance; do
    systemctl stop "$service" 2>/dev/null || true
done
for part in system.slice user.slice init.scope; do systemctl set-property --runtime "$part" AllowedCPUs="$threads"; done
# Some interrupts belong to one core for good. They only come when that core reads from a disk.
for file in /proc/irq/*/smp_affinity_list; do echo "$threads" 2>/dev/null > "$file" || true; done
python3 - "$threads" <<'PY'
import os, sys
mask = 0
for part in sys.argv[1].split(","):
    first, _, last = part.partition("-")
    for thread in range(int(first), int(last or first) + 1):
        mask |= 1 << thread
words = [f"{mask >> 32 * i & 0xFFFFFFFF:08x}" for i in reversed(range((os.cpu_count() + 31) // 32))]
open("/sys/devices/virtual/workqueue/cpumask", "w").write(",".join(words))
PY
# The same clock for everybody. Left alone, a server gets a faster one when its application has little to do. Four fifths of
# the highest is what all cores can keep up together.
for folder in "$cpus"/cpu*/cpufreq; do
    [ -e "$folder/scaling_governor" ] || continue
    khz=$(($(cat "$folder/cpuinfo_max_freq") * 4 / 5 / 100000 * 100000))
    echo performance > "$folder/scaling_governor"
    echo "$khz" > "$folder/scaling_max_freq"
    echo "$khz" > "$folder/scaling_min_freq"
done
# No core falls into its deepest sleep, C6, from which it needs up to a fifth of a millisecond to come back. With one connection the same
# server gave 3,300 or 9,400 requests a second, by chance, and 10,400 each time without that sleep.
for state in "$cpus"/cpu*/cpuidle/state*; do
    [[ $(cat "$state/name" 2>/dev/null) != C6* ]] || echo 1 > "$state/disable"
done

pass=()
wanted='^(BENCH_|JETGATE_|PYTHON|LC_|IMAGES$|PATH$|HOME$|H2O$|LIGHTTPD$|CORES$|ROUNDS$|FROM$|LANES$|ONLY$)'
while IFS= read -r name; do pass+=("--setenv=$name"); done < <(compgen -e | grep -E "$wanted")
exec systemd-run --quiet --wait --pipe --collect --slice=bench.slice --property=TasksMax=infinity \
    --working-directory="$PWD" "${pass[@]}" "$@"
