#!/bin/sh
# Runs dcb with Docker: start, stop, restart, rebuild, update, logs, backups and admin.
#
#   ./manage.sh help
#
# It works from the directory it lives in (docker-compose.yml, docker/ and .env).
# When .env sets DCB_DOMAIN, the Caddy HTTPS service (`--profile tls`) is included
# automatically; --tls / --no-tls override that.
set -eu

cd "$(dirname "$0")"
SELF=./$(basename "$0")

BACKUP_DIR=${BACKUP_DIR:-backups}
BACKUP_KEEP=${BACKUP_KEEP:-7}
HEALTH_TIMEOUT=${HEALTH_TIMEOUT:-90}
DRY_RUN=0
TLS=auto
ASSUME_YES=0

say() { printf '%s\n' "$*"; }
err() { printf 'manage.sh: %s\n' "$*" >&2; }
die() { err "$*"; exit 1; }

# Prints the command, then runs it (only prints it with --dry-run).
run() {
    printf '+ %s\n' "$*" >&2
    [ "$DRY_RUN" = 1 ] || "$@"
}

# The last uncommented KEY=value in .env, without surrounding quotes.
env_get() {
    [ -f .env ] || return 0
    sed -n "s/^[[:space:]]*$1=//p" .env | tail -n 1 |
        sed -e 's/[[:space:]]*$//' -e "s/^'\(.*\)'\$/\1/" -e 's/^"\(.*\)"$/\1/'
}

compose_bin() {
    if docker compose version >/dev/null 2>&1; then
        echo "docker compose"
    elif command -v docker-compose >/dev/null 2>&1; then
        echo "docker-compose"
    elif [ "$DRY_RUN" = 1 ]; then
        echo "docker compose"
    else
        die "Docker Compose not found. Install Docker with the compose plugin: https://docs.docker.com/engine/install/"
    fi
}

tls_on() {
    case $TLS in
        yes) return 0 ;;
        no) return 1 ;;
    esac
    # COMPOSE_PROFILES (in the environment or .env) is read by compose itself.
    [ -z "${COMPOSE_PROFILES:-}" ] && [ -z "$(env_get COMPOSE_PROFILES)" ] || return 1
    [ -n "$(env_get DCB_DOMAIN)" ]
}

# docker compose, with the tls profile when HTTPS is in use.
dc() {
    # shellcheck disable=SC2086  # COMPOSE holds "docker compose", split on purpose
    if tls_on; then run $COMPOSE --profile tls "$@"; else run $COMPOSE "$@"; fi
}

# Same, without printing (for reading state).
dc_quiet() {
    # shellcheck disable=SC2086
    if tls_on; then $COMPOSE --profile tls "$@"; else $COMPOSE "$@"; fi
}

need_env() {
    [ -f .env ] && return 0
    err "no .env here. Create it first:"
    err "  cp .env.example .env    # then set POSTGRES_PASSWORD and DCB__SECURITY__TOKEN_SECRET (openssl rand -hex 32)"
    [ "$DRY_RUN" = 1 ] || exit 1
}

running() { [ -n "$(dc_quiet ps -q --status running "$1" 2>/dev/null)" ]; }

health_url() {
    host=$(env_get DCB_BIND)
    case $host in ''|0.0.0.0|'[::]'|::) host=127.0.0.1 ;; esac
    echo "http://$host:8080/readyz"
}

http_ok() {
    if command -v curl >/dev/null 2>&1; then
        curl -fsS -m 3 "$1" >/dev/null 2>&1
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 3 -O /dev/null "$1" 2>/dev/null
    else
        return 2
    fi
}

# Waits until dcb answers /readyz (the database is reachable too).
wait_up() {
    [ "$DRY_RUN" = 1 ] && return 0
    url=$(health_url)
    say "Waiting for dcb at $url ..."
    waited=0
    while [ "$waited" -lt "$HEALTH_TIMEOUT" ]; do
        rc=0
        http_ok "$url" || rc=$?
        [ "$rc" = 0 ] && { say "dcb is up"; return 0; }
        [ "$rc" = 2 ] && { say "dcb was started (no curl or wget here, so not checking it answers)"; return 0; }
        sleep 2
        waited=$((waited + 2))
    done
    err "dcb did not answer $url within ${HEALTH_TIMEOUT}s. See: $SELF logs dcb"
    return 1
}

confirm() {
    [ "$ASSUME_YES" = 1 ] && return 0
    printf '%s Type yes to go on: ' "$1"
    read -r answer || answer=
    [ "$answer" = yes ] || die "stopped, nothing changed"
}

# Service list for start/stop/restart: "all" or nothing means every service.
services() {
    case "${1:-all}" in all) ;; *) printf '%s ' "$@" ;; esac
}

# ---------------------------------------------------------------------------

cmd_start() {
    need_env
    # shellcheck disable=SC2046
    dc up -d $(services "$@")
    case " $(services "$@") " in "  "|*" dcb "*) wait_up ;; esac
}

cmd_stop() {
    # shellcheck disable=SC2046
    dc stop $(services "$@")
}

cmd_down() {
    say "Removing the containers. The database, uploads and certificates stay (they live in volumes)."
    dc down --remove-orphans
}

# Recreates the containers, so changes to .env and docker/dcb.toml take effect.
cmd_restart() {
    need_env
    if [ "${1:-dcb}" = all ]; then
        dc up -d --force-recreate
        wait_up
        return
    fi
    [ $# -eq 0 ] && set -- dcb
    dc up -d --wait db
    dc up -d --force-recreate --no-deps "$@"
    case " $* " in *" dcb "*) wait_up ;; esac
}

cmd_rebuild() {
    need_env
    args=
    for a in "$@"; do
        case $a in
            --no-cache) args="$args --no-cache" ;;
            *) die "rebuild: unknown option $a" ;;
        esac
    done
    # shellcheck disable=SC2086
    dc build --pull $args dcb
    dc up -d
    wait_up
}

# Uses the published image (ghcr.io/microcord/server) instead of building one.
cmd_pull() {
    need_env
    dc pull
    dc up -d
    wait_up
}

cmd_update() {
    need_env
    if [ "${1:-}" != --no-pull ]; then
        run git pull --ff-only
        # Run the rest with the manage.sh that was just pulled.
        set --
        if [ "$DRY_RUN" = 1 ]; then set -- --dry-run; fi
        [ "$TLS" = yes ] && set -- "$@" --tls
        [ "$TLS" = no ] && set -- "$@" --no-tls
        exec "$SELF" "$@" update --no-pull
    fi
    if running db; then
        cmd_backup
    else
        say "The database isn't running, so there's nothing to back up first."
    fi
    dc build dcb
    dc up -d
    wait_up
}

cmd_backup() {
    running db || [ "$DRY_RUN" = 1 ] || die "the db container isn't running. Start it: $SELF start db"
    out=${1:-$BACKUP_DIR/dcb-$(date +%Y-%m-%d-%H%M%S).sql.gz}
    run mkdir -p "$(dirname "$out")"
    printf '+ %s\n' "pg_dump dcb | gzip > $out" >&2
    if [ "$DRY_RUN" = 0 ]; then
        # shellcheck disable=SC2086
        if ! $COMPOSE exec -T db pg_dump -U dcb dcb | gzip > "$out.tmp"; then
            rm -f "$out.tmp"
            die "backup failed"
        fi
        mv "$out.tmp" "$out"
        say "Saved $out ($(du -h "$out" | cut -f1))"
    fi
    [ $# -gt 0 ] && return 0   # a named file isn't part of the rotation
    # Keep the BACKUP_KEEP newest automatic backups (plain .sql ones from update.sh too).
    # shellcheck disable=SC2012  # file names are ours: dcb-<date>.sql[.gz]
    old=$(ls -1t "$BACKUP_DIR"/dcb-*.sql "$BACKUP_DIR"/dcb-*.sql.gz 2>/dev/null | tail -n +"$((BACKUP_KEEP + 1))" || true)
    for f in $old; do run rm -f -- "$f"; done
}

cmd_backups() {
    # shellcheck disable=SC2012
    list=$(ls -1t "$BACKUP_DIR"/*.sql "$BACKUP_DIR"/*.sql.gz 2>/dev/null || true)
    if [ -z "$list" ]; then say "No backups in $BACKUP_DIR/ yet."; return 0; fi
    for f in $list; do printf '%-60s %s\n' "$f" "$(du -h "$f" | cut -f1)"; done
}

cmd_restore() {
    [ $# -eq 1 ] || die "usage: $SELF restore <backup file>   (see: $SELF backups)"
    src=$1
    [ -f "$src" ] || [ "$DRY_RUN" = 1 ] || die "no such file: $src"
    case $src in
        *.gz) reader="gzip -dc" ;;
        *) reader="cat" ;;
    esac
    say "This replaces the whole dcb database with $src."
    say "dcb is stopped while it loads. If the database is running, a backup of it is taken first."
    confirm "Restore $src?"
    if running db; then
        cmd_backup "$BACKUP_DIR/dcb-before-restore-$(date +%Y-%m-%d-%H%M%S).sql.gz"
    else
        dc up -d --wait db
    fi
    dc stop dcb
    dc exec -T db psql -v ON_ERROR_STOP=1 -U dcb -d postgres \
        -c 'DROP DATABASE IF EXISTS dcb WITH (FORCE)' -c 'CREATE DATABASE dcb OWNER dcb'
    printf '+ %s\n' "$reader $src | psql dcb" >&2
    if [ "$DRY_RUN" = 0 ]; then
        # shellcheck disable=SC2086
        $reader "$src" | $COMPOSE exec -T db psql -q -v ON_ERROR_STOP=1 -U dcb -d dcb >/dev/null ||
            die "restore failed; dcb is stopped. Fix the problem and run restore again, or restore the before-restore backup."
    fi
    dc up -d dcb
    wait_up
}

cmd_status() {
    dc_quiet ps -a || true
    printf '\n'
    url=$(health_url)
    if [ "$DRY_RUN" = 1 ]; then :
    elif http_ok "$url"; then say "dcb: ready ($url)"
    else say "dcb: not answering $url"
    fi
    say "HTTPS (Caddy): $(tls_on && echo "on, for $(env_get DCB_DOMAIN)" || echo off)"
    # shellcheck disable=SC2012
    last=$(ls -1t "$BACKUP_DIR"/*.sql "$BACKUP_DIR"/*.sql.gz 2>/dev/null | head -n 1 || true)
    say "Newest backup: ${last:-none}"
}

cmd_logs() {
    svc=dcb
    case ${1:-} in
        all) svc=; shift ;;
        ''|-*) ;;
        *) svc=$1; shift ;;
    esac
    # shellcheck disable=SC2086
    dc logs -f --tail 200 "$@" $svc
}

cmd_psql() {
    dc exec db psql -U dcb -d dcb "$@"
}

cmd_shell() {
    svc=${1:-db}
    [ "$svc" = dcb ] && die "the dcb image has no shell (it's distroless). Try: $SELF admin ..., $SELF config, $SELF psql, or $SELF shell db"
    dc exec "$svc" sh
}

# dcb's own command line in the dcb container: `dcb admin ...`, `dcb --print-config`.
dcb_cli() {
    if running dcb; then
        dc exec -T dcb /usr/local/bin/dcb "$@"
    else
        dc run --rm -T dcb "$@"
    fi
}

cmd_admin() {
    [ $# -gt 0 ] || set -- --help
    dcb_cli admin "$@"
}

cmd_config() {
    dcb_cli --print-config
}

usage() {
    cat <<EOF
Usage: $SELF [--tls|--no-tls] [--dry-run] [-y] <command> [args]

Running
  start [service...|all]   start everything (or just the services named) and wait for dcb
  stop [service...|all]    stop the containers; nothing is removed
  restart [service...|all] recreate dcb (default) or the services named, so changes to
                           .env and docker/dcb.toml take effect
  down                     remove the containers (the database, uploads and certs stay)
  status                   containers, whether dcb answers, HTTPS on or off, newest backup
  logs [service|all] [docker compose logs options]
                           follow the logs (default: dcb, last 200 lines)

Updating
  rebuild [--no-cache]     build the image from this checkout and restart with it
  update                   git pull, back up the database, rebuild, restart (= ./update.sh)
  pull                     use the published image (ghcr.io/microcord/server) instead

Database
  backup [file]            dump the database to $BACKUP_DIR/ (keeps the newest $BACKUP_KEEP)
  backups                  list the backups
  restore <file>           replace the database with a backup (asks first; -y skips that)
  psql [args]              a psql prompt in the database

Admin
  admin grant <user>       make an account an admin (also: revoke, list)
  admin registration <open|invite|closed|config>
  registration <mode>      short for: admin registration <mode>
  config                   print the settings dcb ends up with
  shell [service]          a shell in a container (default db; the dcb image has none)

Services: db, dcb, and caddy when HTTPS is on. HTTPS is on when .env sets DCB_DOMAIN.
Environment: BACKUP_DIR (backups), BACKUP_KEEP (7), HEALTH_TIMEOUT (90 seconds).
EOF
}

# ---------------------------------------------------------------------------

while [ $# -gt 0 ]; do
    case $1 in
        --tls) TLS=yes ;;
        --no-tls) TLS=no ;;
        -n|--dry-run) DRY_RUN=1 ;;
        -y|--yes) ASSUME_YES=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) die "unknown option $1 (see: $SELF help)" ;;
        *) break ;;
    esac
    shift
done

[ $# -gt 0 ] || { usage; exit 1; }
cmd=$1
shift

case $cmd in
    help) usage; exit 0 ;;
esac

COMPOSE=$(compose_bin)

case $cmd in
    start|up) cmd_start "$@" ;;
    stop) cmd_stop "$@" ;;
    down) cmd_down ;;
    restart) cmd_restart "$@" ;;
    rebuild|build) cmd_rebuild "$@" ;;
    pull) cmd_pull ;;
    update) cmd_update "$@" ;;
    status|ps) cmd_status ;;
    logs|log) cmd_logs "$@" ;;
    backup) cmd_backup "$@" ;;
    backups) cmd_backups ;;
    restore) cmd_restore "$@" ;;
    psql|db) cmd_psql "$@" ;;
    shell|sh) cmd_shell "$@" ;;
    admin) cmd_admin "$@" ;;
    registration) [ $# -eq 1 ] || die "usage: $SELF registration <open|invite|closed|config>"; cmd_admin registration "$1" ;;
    config) cmd_config ;;
    *) die "unknown command: $cmd (see: $SELF help)" ;;
esac
