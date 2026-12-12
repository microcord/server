#!/usr/bin/env bash
# Runs two dcb processes against one database with the Postgres event bus, then the
# load driver with clients spread over both gateways (a RESUME goes to the other one).
# Partway through, it restarts the second process, or with OUTAGE=1 stops Postgres
# for about 12 seconds (needs pg_ctlcluster and the right to use it).
#
#   scripts/load/two-nodes.sh --users 300 --soak 4 --duration 30 --messages-per-sec 10 --lazy
#
# DB_URL picks the database (default postgres://dcb:dcb@127.0.0.1/dcb_mp; create it first),
# EVENT_AT the seconds before the restart or outage (default 70).
set -uo pipefail
cd "$(dirname "$0")/../.."
cargo build --release --bin dcb --example load
ulimit -n "$(ulimit -Hn)" || true
DB_URL=${DB_URL:-postgres://dcb:dcb@127.0.0.1/dcb_mp}
node() { # log name, port prefix (ports prefix0..prefix2)
  env DCB__DATABASE__URL="$DB_URL" DCB__BUS__KIND=postgres DCB__SNOWFLAKE__AUTO=true \
    DCB__API__BIND=127.0.0.1:${2}0 DCB__API__PUBLIC_URL=http://127.0.0.1:${2}0 \
    DCB__GATEWAY__BIND=127.0.0.1:${2}1 DCB__GATEWAY__PUBLIC_URL=ws://127.0.0.1:${2}1 \
    DCB__CDN__BIND=127.0.0.1:${2}2 DCB__CDN__PUBLIC_URL=http://127.0.0.1:${2}2 \
    RUST_LOG=${RUST_LOG:-info,sqlx=warn} target/release/dcb --config scripts/load/dcb-load.toml >> "target/load-$1.log" 2>&1 &
  echo $!
}
: > target/load-a.log; : > target/load-b.log
A=$(node a 1818); B=$(node b 1828)
echo "$B" > target/load-b.pid
trap 'kill -TERM $A $(cat target/load-b.pid) 2>/dev/null; wait 2>/dev/null' EXIT
for p in 18180 18280; do for _ in $(seq 1 100); do curl -fs "http://127.0.0.1:$p/readyz" >/dev/null && break; sleep 0.2; done; done
ready() { curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18180/readyz; }
(
  sleep "${EVENT_AT:-70}"
  if [ -n "${OUTAGE:-}" ]; then
    echo ">>> stopping Postgres at $(date +%T)"
    pg_ctlcluster ${PG_CLUSTER:-16 main} stop -m fast
    for _ in 1 2 3 4 5 6; do sleep 2; echo "    readyz: $(ready)"; done
    pg_ctlcluster ${PG_CLUSTER:-16 main} start
    echo ">>> Postgres back at $(date +%T)"
    for _ in 1 2 3; do sleep 2; echo "    readyz: $(ready)"; done
  else
    echo ">>> restarting the second process at $(date +%T)"
    kill -TERM "$B"; while kill -0 "$B" 2>/dev/null; do sleep 0.1; done
    node b 1828 > target/load-b.pid
    echo ">>> back at $(date +%T)"
  fi
) &
DCB_PID=$A target/release/examples/load --api http://127.0.0.1:18180 \
  --gateway ws://127.0.0.1:18181,ws://127.0.0.1:18281 --cache target/load-users-two-nodes.json "$@"
