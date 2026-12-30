#!/bin/sh
set -eu
APPSEC_API_UPSTREAM=${APPSEC_API_UPSTREAM:-api:8000}
case "$APPSEC_API_UPSTREAM" in
  ''|*[!a-zA-Z0-9.:-]*) echo 'Invalid API upstream' >&2; exit 2 ;;
esac
export APPSEC_API_UPSTREAM
envsubst '${APPSEC_API_UPSTREAM}' < /etc/nginx/appsec-server.template > /tmp/appsec-server.conf
exec nginx -c /etc/nginx/appsec.conf -g 'daemon off;'
