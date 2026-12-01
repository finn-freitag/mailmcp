#!/bin/sh
# Make sure the data dir (often a fresh bind mount owned by root) is writable,
# then drop privileges to the unprivileged mailmcp user.
set -e
if [ "$(id -u)" = "0" ]; then
  mkdir -p "${MAILMCP_DATA_DIR:-/data}"
  chown -R mailmcp:mailmcp "${MAILMCP_DATA_DIR:-/data}"
  exec setpriv --reuid=mailmcp --regid=mailmcp --init-groups "$@"
fi
exec "$@"
