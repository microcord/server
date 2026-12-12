#!/bin/sh
# Pulls the latest code, backs up the database, rebuilds dcb and restarts it.
#   ./update.sh
set -eu
cd "$(dirname "$0")"
git pull --ff-only
mkdir -p backups
docker compose exec -T db pg_dump -U dcb dcb > "backups/dcb-$(date +%F-%H%M).sql"
ls -t backups/*.sql | tail -n +8 | xargs -r rm --   # keep the 7 newest
docker compose up -d --build dcb
for i in $(seq 30); do
    curl -fsS -m 3 http://127.0.0.1:18080/healthz >/dev/null 2>&1 && { echo "dcb is up"; exit 0; }
    sleep 2
done
echo "dcb did not answer /healthz; see: docker compose logs dcb" >&2
exit 1
