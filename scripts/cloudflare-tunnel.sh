#!/bin/sh
# Puts dcb on the internet with TLS through a Cloudflare quick tunnel, on this computer.
#
#   scripts/cloudflare-tunnel.sh [config file]       (default: dcb.toml)
#
# Needs cloudflared (https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)
# and Rust. It starts the tunnel, waits for its trycloudflare.com address, then runs
# dcb with every role on one port and that address as the public one, and prints
# the four values to give a client. The address changes every time the tunnel starts.
#
# Voice media is UDP, which the tunnel doesn't carry: clients send it straight to
# this computer, at DCB_LAN_IP (default: its first network address).
set -eu
CONFIG=${1:-dcb.toml}
PORT=${DCB_PORT:-8080}
LOG=$(mktemp)
cloudflared tunnel --no-autoupdate --url "http://localhost:$PORT" >"$LOG" 2>&1 &
TUNNEL=$!
trap 'kill $TUNNEL 2>/dev/null || true' EXIT INT TERM
HOST=""
i=0
while [ $i -lt 60 ]; do
    HOST=$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$LOG" | head -n 1 | sed 's#https://##' || true)
    [ -n "$HOST" ] && break
    i=$((i + 1))
    sleep 1
done
if [ -z "$HOST" ]; then
    echo "cloudflared printed no address; its log is in $LOG" >&2
    exit 1
fi
LAN_IP=${DCB_LAN_IP:-$( (hostname -I 2>/dev/null || ipconfig getifaddr en0 2>/dev/null || true) | awk '{print $1}')}

cat <<INFO

dcb is reachable at https://$HOST

Client values:
  API_ENDPOINT          //$HOST/api
  GATEWAY_ENDPOINT      wss://$HOST
  CDN_HOST              $HOST
  MEDIA_PROXY_ENDPOINT  $HOST

Voice media goes to ${LAN_IP:-127.0.0.1} on UDP (set DCB_LAN_IP to change it).

INFO

export DCB__API__BIND="0.0.0.0:$PORT"
export DCB__API__SINGLE_PORT=true
export DCB__API__PUBLIC_URL="https://$HOST"
export DCB__GATEWAY__PUBLIC_URL="wss://$HOST"
export DCB__CDN__PUBLIC_URL="https://$HOST"
export DCB__VOICE__ENDPOINTS="[\"$HOST:443\"]"
if [ -n "$LAN_IP" ]; then
    export DCB__VOICE__UDP_PUBLIC_IP="$LAN_IP"
fi
cargo run --release -- --config "$CONFIG"
