#!/bin/sh
# Apply database migrations before serving traffic, then exec the given command.
set -e

if [ -n "${DATABASE_URL}" ] && [ "${RUN_MIGRATIONS:-true}" = "true" ]; then
    echo "Applying database migrations..."
    alembic upgrade head
fi

exec "$@"
