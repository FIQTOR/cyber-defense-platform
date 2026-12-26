#!/bin/sh
set -eu

attempt=0
until node dist/cli/index.js migrate; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 15 ]; then
    echo "Database migration failed after $attempt attempts" >&2
    exit 1
  fi
  echo "Waiting for database (attempt $attempt)..." >&2
  sleep 2
done

exec node dist/server.js
