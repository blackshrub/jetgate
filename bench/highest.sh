#!/bin/bash
# Repeats the highest rate in docs/numbers.md, a file of 1 KB over HTTP/1.1, with as little of our own as possible: wrk as the
# distribution delivers it, without scripts or pipelining, and the short configurations below. If nginx is installed, it serves the
# same file in turns with jetgate. The result depends on the machine. The ratio between the two servers depends on it less.
#
# usage: bench/highest.sh JETGATE [SECONDS]
# JETGATE is the program to test. Each server gets three rounds of SECONDS (10) and starts afresh for each. The server runs on a third
# of the cores and wrk on the others. SERVER="0-15" and CLIENT="16-47" choose them by hand. NGINX names another nginx.
set -euo pipefail
export LC_ALL=C
jetgate=$(realpath "${1:?the program to test}") seconds=${2:-10} port=${PORT:-8089} nginx=${NGINX-$(command -v nginx || true)}
mapfile -t all < <(lscpu --parse=CPU,CORE,SOCKET | grep -v '^#' | sort -t, -k3,3n -k2,2n -k1,1n | cut -d, -f1)
list() { local IFS=,; echo "$*"; }
count() { tr , '\n' <<<"$1" | awk -F- '{ n += NF > 1 ? $2 - $1 + 1 : 1 } END { print n }'; }
third=$((${#all[@]} / 3)); [ "$third" -gt 0 ] || { echo "This needs at least three cores." >&2; exit 1; }
server=${SERVER:-$(list "${all[@]:0:third}")} client=${CLIENT:-$(list "${all[@]:third}")}
workers=$(count "$server") threads=$(count "$client")
# 32 connections for each core of the server, and the same number for each thread of wrk.
each=$(((workers * 32 + threads / 2) / threads)); connections=$(((each > 0 ? each : 1) * threads))
ulimit -n 65536 2>/dev/null || ulimit -n "$(ulimit -Hn)"
folder=$(mktemp -d) running=; trap '[ -z "$running" ] || kill "$running" 2>/dev/null; wait; rm -rf "$folder"' EXIT
mkdir "$folder/www" "$folder/jetgate" "$folder/state"; chmod 755 "$folder"; head -c 1024 /dev/zero | tr '\0' a > "$folder/www/1k"
export JETGATE_STATE="$folder/state"

cat > "$folder/jetgate/jetgate.conf" <<END
workers $workers
log off
rules off
* {
  listen 127.0.0.1:$port
  files $folder/www
}
END
cat > "$folder/nginx.conf" <<END
$([ "$(id -u)" = 0 ] && echo "user root;")
worker_processes $workers; daemon off; pid $folder/nginx.pid; worker_rlimit_nofile 65536;
events { worker_connections 16384; }
http {
  access_log off; keepalive_requests 1000000000; open_file_cache max=1000 inactive=60s;
  server { listen 127.0.0.1:$port reuseport backlog=4096; root $folder/www; }
}
END

names=(jetgate); [ -z "$nginx" ] || names+=(nginx)
echo "server: $workers cores ($server), wrk: $threads cores, $connections connections, $(nproc --all) cores in all"
for round in 1 2 3; do
    for name in "${names[@]}"; do
        if [ "$name" = jetgate ]; then start=("$jetgate" "$folder/jetgate"); else start=("$nginx" -c "$folder/nginx.conf" -e "$folder/nginx.log"); fi
        taskset -c "$server" "${start[@]}" > "$folder/$name.log" 2>&1 & running=$!
        for _ in {1..100}; do [ "$(curl -s "http://127.0.0.1:$port/1k" | wc -c)" = 1024 ] && break; sleep 0.1; done
        [ "$(curl -s "http://127.0.0.1:$port/1k" | wc -c)" = 1024 ] || { echo "$name does not deliver the file:" >&2; cat "$folder/$name.log" >&2; exit 1; }
        load() { taskset -c "$client" wrk -t"$threads" -c"$connections" -d"$1s" "http://127.0.0.1:$port/1k"; }
        load 1 > /dev/null; load "$seconds" > "$folder/wrk.txt"
        ! grep -E 'Non-2xx|Socket errors' "$folder/wrk.txt" || exit 1
        rate=$(awk '/^Requests\/sec/ { printf "%d", $2 }' "$folder/wrk.txt"); echo "$rate" >> "$folder/$name.rates"
        printf 'round %s  %-8s %10d requests per second\n' "$round" "$name" "$rate"
        kill "$running"; wait "$running" 2>/dev/null || true; running=
    done
done
for name in "${names[@]}"; do printf 'median   %-8s %10d requests per second\n' "$name" "$(sort -n "$folder/$name.rates" | sed -n 2p)"; done
