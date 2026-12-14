#!/bin/sh
# Pulls the latest code, backs up the database, rebuilds dcb and restarts it.
#   ./update.sh            (the same as: ./manage.sh update)
exec "$(dirname "$0")/manage.sh" "$@" update
