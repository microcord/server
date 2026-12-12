#!/usr/bin/env bash
# Starts dcb with scripts/load/dcb-load.toml, runs the load driver against it and
# prints the server's memory, file descriptors, threads and database connections
# every 10 seconds. Extra arguments go to the driver (see examples/load.rs).
#
#   scripts/load/run.sh --users 1000 --duration 60 --messages-per-sec 20 --lazy
#
# Needs Postgres with a database named in the config (default dcb_load).
set -euo pipefail
cd "$(dirname "$0")/../.."
CONFIG=${DCB_LOAD_CONFIG:-scripts/load/dcb-load.toml}
cargo build --release --bin dcb --example load
ulimit -n "$(ulimit -Hn)" || true
RUST_LOG=${RUST_LOG:-warn} target/release/dcb --config "$CONFIG" > target/load-server.log 2>&1 &
PID=$!
trap 'kill -INT $PID 2>/dev/null; wait $PID 2>/dev/null || true' EXIT
DB_URL=$(grep -E '^url' "$CONFIG" | head -1 | sed -E 's/.*"(.*)"/\1/')
API=$(grep -A2 '^\[api\]' "$CONFIG" | grep public_url | sed -E 's/.*"(.*)"/\1/')
GW=$(grep -A2 '^\[gateway\]' "$CONFIG" | grep public_url | sed -E 's/.*"(.*)"/\1/')
for _ in $(seq 1 100); do curl -fs "$API/readyz" >/dev/null 2>&1 && break; sleep 0.2; done
(
  while kill -0 $PID 2>/dev/null; do
    rss=$(awk '/VmRSS/{print int($2/1024)}' /proc/$PID/status 2>/dev/null || echo 0)
    fds=$(ls /proc/$PID/fd 2>/dev/null | wc -l)
    thr=$(awk '/Threads/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)
    dbc=$(psql "$DB_URL" -Atc "select count(*) from pg_stat_activity where datname = current_database()" 2>/dev/null || echo '?')
    echo "[watch $(date +%T)] rss=${rss}MB fds=$fds threads=$thr db_conns=$dbc"
    sleep 10
  done
) &
DCB_PID=$PID target/release/examples/load --api "$API" --gateway "$GW" "$@"
