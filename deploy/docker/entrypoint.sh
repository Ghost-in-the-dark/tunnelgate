#!/bin/sh
# =============================================================================
# TunnelGate container entrypoint
#
# Creates/upgrades the schema, then hands PID 1 to uvicorn. init-db is idempotent
# (create_all), so this is safe on every start.
# =============================================================================
set -eu

: "${TUNNELGATE_DATA_DIR:=/var/lib/tunnelgate}"
export TUNNELGATE_DATA_DIR

# The image runs read-only (/opt/tunnelgate is not writable) and its cwd is the
# code directory, so the app's relative defaults - ./data/... - would resolve to a
# path the process cannot create. Derive every path from DATA_DIR unless the
# operator overrode it explicitly (docker-compose / /etc/tunnelgate.env do).
: "${TUNNELGATE_DB_URL:=sqlite:///${TUNNELGATE_DATA_DIR}/tunnelgate.db}"
: "${TUNNELGATE_AUTHORIZED_KEYS_PATH:=${TUNNELGATE_DATA_DIR}/.ssh/authorized_keys}"
# Only used when PROXY_DRIVER is nginx AND the operator did not point it at the
# mounted /etc/nginx/tunnelgate; keeping it under DATA_DIR at least stays writable.
: "${TUNNELGATE_PROXY_ROUTES_PATH:=${TUNNELGATE_DATA_DIR}/tunnelgate.routes.conf}"
export TUNNELGATE_DB_URL TUNNELGATE_AUTHORIZED_KEYS_PATH TUNNELGATE_PROXY_ROUTES_PATH

if [ ! -w "$TUNNELGATE_DATA_DIR" ]; then
    echo "FATAL: $TUNNELGATE_DATA_DIR is not writable by uid $(id -u)." >&2
    echo "Fix:  sudo chown -R 10001:10001 /var/lib/tunnelgate" >&2
    exit 1
fi

echo "tunnelgate: applying database schema"
python -m app.cli init-db

# The panel listen address is TUNNELGATE_PANEL_BIND_ADDRESS, falling back to the
# deprecated TUNNELGATE_BIND_ADDRESS and then to loopback. The chain is spelled
# out because an empty value must not reach --host: an empty --host binds
# 0.0.0.0 and [::], i.e. it publishes the panel on every interface. The
# tunnel-side listener is configured separately and never moves the panel.
PANEL_BIND_ADDRESS="${TUNNELGATE_PANEL_BIND_ADDRESS:-${TUNNELGATE_BIND_ADDRESS:-127.0.0.1}}"
export PANEL_BIND_ADDRESS

# uvicorn's own trust list follows the same address, for the same reason the unit
# derives it: a proxy in this container's network namespace that dials a non-loopback
# panel address is seen by uvicorn as having THAT address as its socket peer, and a
# loopback-only list would then keep uvicorn from rewriting the scope with the real
# client. The app widens its own equivalent list independently
# (Settings.proxy_trust_entries).
FORWARDED_ALLOW_IPS="127.0.0.1,::1"
case "$PANEL_BIND_ADDRESS" in
    127.0.0.1 | ::1 | 0.0.0.0 | :: | "") ;;
    *) FORWARDED_ALLOW_IPS="127.0.0.1,::1,$(printf %s "$PANEL_BIND_ADDRESS" | tr -d '[]')" ;;
esac
export FORWARDED_ALLOW_IPS

echo "tunnelgate: starting uvicorn on ${PANEL_BIND_ADDRESS}:${TUNNELGATE_PORT:-8080}"
exec python -m uvicorn app.main:app \
    --host "${PANEL_BIND_ADDRESS}" \
    --port "${TUNNELGATE_PORT:-8080}" \
    --proxy-headers \
    --forwarded-allow-ips "${FORWARDED_ALLOW_IPS}" \
    --ws-per-message-deflate False
