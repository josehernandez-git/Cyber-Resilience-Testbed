#!/bin/sh
# Send all cross-zone traffic to the firewall, then drop every Linux capability
# so the service itself cannot change its own route back.
set -e
if [ -n "$GATEWAY" ]; then
  ip route replace default via "$GATEWAY"
  exec setpriv --bounding-set=-all --inh-caps=-all --no-new-privs "$@"
fi
exec "$@"
