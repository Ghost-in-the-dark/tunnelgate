#!/bin/sh
# TunnelGate server bootstrap (Debian/Ubuntu).
#
# Automates docs/INSTALL_SERVER.md sections 1-6. It is idempotent: running it twice
# changes nothing the second time, and it never overwrites an existing secret.
#
# Usage:
#   sudo ./scripts/setup-server.sh --host panel.example.com --email you@example.com
#   sudo ./scripts/setup-server.sh --host panel.example.com --email you@example.com --skip-cert
#   sudo ./scripts/setup-server.sh --host panel.example.com --email you@example.com --ssh-port 9445
#   sudo ./scripts/setup-server.sh --host panel.example.com --email you@example.com --run-as tgpanel
#   sudo ./scripts/setup-server.sh --help
#
# OPTIONS:
#   --host NAME       public hostname (required)
#   --email ADDR      contact for the DNS-01 certificate hook (optional)
#   --ssh-port N      extra sshd port for routers; 22 stays listed (default 22)
#   --run-as NAME     panel service account (default tunnelgate; NAME = custom
#                     unprivileged account; the SSH login account stays tunnelgate,
#                     and sshd reads authorized_keys through NAME)
#   --data-dir DIR    data directory (default /var/lib/tunnelgate, or
#                     /var/lib/NAME/data with --run-as NAME)
#   --skip-cert       skip certificate issuance
#   -h, --help        this text
#
# What it does, in order:
#   1. installs the apt packages the panel and nginx need
#   2. creates the unprivileged tunnel user and its .ssh directory
#   3. installs deploy/sshd/tunnelgate.conf and validates it with sshd -t BEFORE reloading
#   4. creates the data dirs, writes /etc/tunnelgate.env (secrets generated, never overwritten)
#   5. builds the SPA, installs the systemd units and starts the panel
#   6. initialises the database and seeds the admin user
#   7. installs the nginx vhost and the route include directory
#   8. requests the wildcard certificate (DNS-01, optional) and reloads nginx
#
# FIREWALL - the part people get wrong:
#   Only 22/tcp (or your SSH port), 80/tcp and 443/tcp are ever opened. The tunnel pool
#   (20000-25000) and the console pool (25001-30000) stay CLOSED. Both are listeners that
#   sshd creates on 127.0.0.1 for the tunnel user; nothing outside the host can reach them,
#   and opening them would publish every router's LuCI and every console port directly to
#   the internet, bypassing the panel's authentication entirely.
#   Verify at any time with:  ss -ltnp | grep -E ':(2[0-9]{4})'
#   Every one of those sockets must show 127.0.0.1 as its local address.

set -eu

REPO=$(cd "$(dirname "$0")/.." && pwd)
HOST=""
EMAIL=""
SKIP_CERT=0
SSH_PORT=22
RUN_AS=tunnelgate
RUN_USER=tunnelgate
RUN_GROUP=tunnelgate
DATA_DIR=""
DATA_DIR_GIVEN=0

usage() {
    sed -n '2,45p' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --host) HOST=${2:?--host needs a value}; shift 2 ;;
        --email) EMAIL=${2:?--email needs a value}; shift 2 ;;
        --ssh-port) SSH_PORT=${2:?--ssh-port needs a value}; shift 2 ;;
        --run-as) RUN_AS=${2:?--run-as needs a value}; shift 2 ;;
        --data-dir) DATA_DIR=${2:?--data-dir needs a value}; DATA_DIR_GIVEN=1; shift 2 ;;
        --skip-cert) SKIP_CERT=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "unknown argument: $1" >&2; usage 2 ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    echo "run this as root (it installs packages and units)" >&2
    exit 1
fi
if [ -z "$HOST" ]; then
    echo "--host is required, e.g. --host panel.example.com" >&2
    exit 2
fi
case "$SSH_PORT" in
    ''|*[!0-9]*) echo "--ssh-port must be a number, e.g. --ssh-port 9445" >&2; exit 2 ;;
esac
if [ "$SSH_PORT" -lt 1 ] || [ "$SSH_PORT" -gt 65535 ]; then
    echo "--ssh-port must be between 1 and 65535" >&2
    exit 2
fi
if [ "$RUN_AS" != tunnelgate ] && [ "$RUN_AS" != user ]; then
    case "$RUN_AS" in
        ''|*[!a-zA-Z0-9_-]*)
            echo "--run-as must be tunnelgate or a plain account name, e.g. --run-as tgpanel" >&2
            exit 2 ;;
        root|0|sudo|systemd|nginx|ssh|sshd|dbus|daemon|bin|sys|adm|www-data|nobody)
            echo "--run-as $RUN_AS is not a usable panel service account" >&2
            exit 2 ;;
    esac
    RUN_USER=$RUN_AS
    RUN_GROUP=$RUN_AS
    if [ "$DATA_DIR_GIVEN" -eq 0 ]; then
        DATA_DIR=/var/lib/$RUN_USER/data
    fi
fi
[ -n "$DATA_DIR" ] || DATA_DIR=/var/lib/tunnelgate
# A custom account with the default data directory lands in /tmp when HOME is missing;
# both installers put the database under /var/lib so PrivateTmp=yes cannot hide it.
case "$DATA_DIR" in
    /tmp/*|/var/tmp/*)
        echo "--data-dir under $DATA_DIR cannot be used: the shipped unit sets PrivateTmp=yes" >&2
        exit 2 ;;
esac

# The shipped systemd unit hardcodes WorkingDirectory=/opt/tunnelgate. Installing from
# anywhere else would start the service in the wrong directory, so say so up front.
if [ "$REPO" != "/opt/tunnelgate" ]; then
    printf '\033[1;33m  !\033[0m repo is %s, but deploy/systemd/tunnelgate.service expects /opt/tunnelgate\n' "$REPO"
    printf '    either move the checkout to /opt/tunnelgate, or edit WorkingDirectory/ExecStart in the unit.\n'
fi

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()  { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }

ENV_FILE=/etc/tunnelgate.env
ROUTES_DIR=/etc/nginx/tunnelgate

# ------------------------------------------------------------------ 1. packages
say "installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# iproute2 is a runtime dependency, not a convenience: the monitor reads 'ss -Hltnp' to
# learn which tunnels are listening, and treats an empty answer as "cannot see anything".
apt-get install -y -qq --no-install-recommends \
    ca-certificates curl nginx python3 python3-venv python3-pip \
    sqlite3 certbot openssh-server ufw jq iproute2 >/dev/null
ok "packages present"

# ------------------------------------------------------------------ 2. tunnel user
say "creating the tunnel user"
if id tunnelgate >/dev/null 2>&1; then
    ok "user tunnelgate already exists"
else
    useradd --system --create-home --home-dir /var/lib/tunnelgate \
        --shell /usr/sbin/nologin --comment "TunnelGate reverse tunnels" tunnelgate
    ok "user tunnelgate created"
fi
if [ "$RUN_USER" = tunnelgate ]; then
    install -d -m 0755 -o tunnelgate -g tunnelgate "$DATA_DIR/.ssh"
    if [ ! -f "$DATA_DIR/.ssh/authorized_keys" ]; then
        install -m 0600 -o tunnelgate -g tunnelgate "$DATA_DIR"/.ssh/authorized_keys.tmp 2>/dev/null || true
        install -m 0600 -o tunnelgate -g tunnelgate /dev/null "$DATA_DIR/.ssh/authorized_keys"
    fi
    chown tunnelgate:tunnelgate "$DATA_DIR/.ssh/authorized_keys"
    chmod 0600 "$DATA_DIR/.ssh/authorized_keys"
else
    if ! id "$RUN_USER" >/dev/null 2>&1; then
        useradd --system --create-home --home-dir "/var/lib/$RUN_USER" \
            --shell /usr/sbin/nologin --comment "TunnelGate panel" "$RUN_USER"
        ok "user $RUN_USER created"
    else
        ok "user $RUN_USER already exists"
    fi
    install -d -m 0700 -o "$RUN_USER" -g "$RUN_GROUP" "$DATA_DIR/.ssh"
    if [ ! -f "$DATA_DIR/.ssh/authorized_keys" ]; then
        install -m 0600 -o "$RUN_USER" -g "$RUN_GROUP" /dev/null "$DATA_DIR/.ssh/authorized_keys"
    fi
    chown "$RUN_USER:$RUN_GROUP" "$DATA_DIR/.ssh/authorized_keys"
    chmod 0600 "$DATA_DIR/.ssh/authorized_keys"
fi
ok "authorized_keys ready at $DATA_DIR/.ssh/authorized_keys"

# ------------------------------------------------------------------ 3. sshd drop-in
say "installing the sshd drop-in"
if ! grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /etc/ssh/sshd_config; then
    warn "/etc/ssh/sshd_config does not include sshd_config.d - adding it at the top"
    cp /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.$(date +%s)"
    printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n' | cat - /etc/ssh/sshd_config \
        > /etc/ssh/sshd_config.new
    mv /etc/ssh/sshd_config.new /etc/ssh/sshd_config
    chmod 0644 /etc/ssh/sshd_config
fi
install -m 0644 "$REPO/deploy/sshd/tunnelgate.conf" /etc/ssh/sshd_config.d/tunnelgate.conf
if [ "$RUN_USER" != tunnelgate ]; then
    cat >/etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf <<EOF
# Written by scripts/setup-server.sh for --run-as $RUN_USER.
# sshd reads authorized_keys through the panel account's own helper: the panel's
# $DATA_DIR is 0700 $RUN_USER, which the tunnel login account cannot traverse.
Match User tunnelgate
    AuthorizedKeysFile none
    AuthorizedKeysCommand /bin/cat "$DATA_DIR/.ssh/authorized_keys"
    AuthorizedKeysCommandUser $RUN_USER
EOF
    chmod 0644 /etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf
else
    rm -f /etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf
fi
# sshd's Port directive REPLACES the default 22 rather than adding to it, so a single
# 'Port $SSH_PORT' would silently drop 22 - and the operator's own SSH session with it.
# Write both explicit Port lines in their own drop-in; the tunnel account's Match block
# in tunnelgate.conf stays byte-identical to the shipped file.
if [ "$SSH_PORT" != "22" ]; then
    cat >/etc/ssh/sshd_config.d/10-tunnelgate-port.conf <<EOF
# Written by scripts/setup-server.sh. Routers dial SSH on port $SSH_PORT.
# Port 22 stays listed: a bare Port directive replaces the default 22, and dropping
# 22 would break the operator's own SSH logins.
Port 22
Port $SSH_PORT
EOF
    chmod 0644 /etc/ssh/sshd_config.d/10-tunnelgate-port.conf
fi
# never reload a config that does not parse: a broken Match block locks the operator out
if ! sshd -t 2>/tmp/sshd_test.err; then
    echo "sshd rejected the config, NOT reloading:" >&2
    cat /tmp/sshd_test.err >&2
    echo "the broken drop-in is at /etc/ssh/sshd_config.d/tunnelgate.conf" >&2
    exit 1
fi
# Debian 13 / Ubuntu 24.04 run sshd socket-activated: ssh.socket owns the listeners and
# sshd ignores the Port lines in sshd_config, so a second port must be added to the
# socket unit or it is never opened. Only touch the unit when it is the active one.
if [ "$SSH_PORT" != "22" ] && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    install -d -m 0755 /etc/systemd/system/ssh.socket.d
    cat >/etc/systemd/system/ssh.socket.d/10-tunnelgate-port.conf <<EOF
[Socket]
ListenStream=
ListenStream=22
ListenStream=$SSH_PORT
EOF
    systemctl daemon-reload
    systemctl restart ssh.socket
fi
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
ok "sshd accepts the drop-in and was reloaded (listening on 22 and $SSH_PORT)"

# ------------------------------------------------------------------ 4. data dirs + env
say "preparing data directories and the environment file"
install -d -m 0755 -o tunnelgate -g tunnelgate "$DATA_DIR"
# A custom panel account (--run-as NAME) gets the data directory, the generated nginx
# includes and the backup directory instead; the SSH login account stays tunnelgate.
if [ "$RUN_USER" != tunnelgate ]; then
    chown "$RUN_USER:$RUN_GROUP" "$DATA_DIR"
    chmod 0755 "$DATA_DIR"
fi
# The panel writes routes.conf atomically (temp file + rename) so it must be able to
# CREATE files here; nginx reads the include as root, so 0750 is enough. A root-owned
# directory makes every monitor cycle fail with PermissionError.
install -d -m 0750 -o tunnelgate -g tunnelgate "$ROUTES_DIR"
install -d -m 0755 -o tunnelgate -g tunnelgate /var/backups/tunnelgate
if [ "$RUN_USER" != tunnelgate ]; then
    chown "$RUN_USER:$RUN_GROUP" "$ROUTES_DIR" /var/backups/tunnelgate
fi

if [ -f "$ENV_FILE" ]; then
    ok "$ENV_FILE already exists - leaving it alone"
    SECRET=$(grep -E '^TUNNELGATE_SECRET_KEY=' "$ENV_FILE" | cut -d= -f2- || true)
    ADMIN_PW=$(grep -E '^TUNNELGATE_ADMIN_PASSWORD=' "$ENV_FILE" | cut -d= -f2- || true)
else
    SECRET=$(openssl rand -base64 48 | tr -d '\n')
    ADMIN_PW=$(openssl rand -base64 24 | tr -d '\n')
    case "$ADMIN_PW" in
        *[0-9]*) ;;
        *) ADMIN_PW="${ADMIN_PW}7" ;;
    esac
    install -m 0600 /dev/null "$ENV_FILE"
    cat >"$ENV_FILE" <<EOF
TUNNELGATE_ENV=production
TUNNELGATE_LOG_LEVEL=info

# --- panel ---
TUNNELGATE_PANEL_URL=https://$HOST
TUNNELGATE_PANEL_HOST=$HOST
# The origin browsers use; every redirect the panel writes names it. Equal to PANEL_URL on
# a flat install like this one - it only has to differ when PANEL_URL goes loopback behind
# a TLS terminator (docs/INSTALL_SERVER.md section 7).
TUNNELGATE_PUBLIC_URL=https://$HOST
TUNNELGATE_SUBDOMAIN_SUFFIX=$HOST
# subdomain = <slug>.$HOST (needs a wildcard certificate). path = one gateway host and
# https://<gateway>/<slug>/ per router (ordinary certificate, nginx only). Left at
# subdomain here: switching is a deliberate change, see docs/INSTALL_SERVER.md section 0.
TUNNELGATE_ROUTE_MODE=subdomain
TUNNELGATE_COOKIE_SECURE=true
# Deliberately NO TUNNELGATE_COOKIE_DOMAIN: unset, tg_session is host-only, so it is never
# sent to <slug>.$HOST (a router's LuCI) and a compromised router cannot replay the
# operator's panel session. The router vhost also strips the header, but that is one line
# in a generated file; host-only is the structural control. docs/SECURITY.md §6.

# --- storage ---
TUNNELGATE_DB_URL=sqlite:///$DATA_DIR/tunnelgate.db
TUNNELGATE_DATA_DIR=$DATA_DIR

# --- ssh ---
# Doctor probes this from the panel, so loopback is right here. Routers are never handed
# it: a loopback value falls through to PUBLIC_URL's hostname, because a router dialling
# 127.0.0.1 would reach its own dropbear and refuse the host-key pin with "HOST KEY
# MISMATCH". Set a reachable address only when port 22 is NOT open at the public name.
TUNNELGATE_SSH_HOST=127.0.0.1
TUNNELGATE_SSH_PORT=$SSH_PORT
TUNNELGATE_SSH_USER=tunnelgate
TUNNELGATE_AUTHORIZED_KEYS_PATH=$DATA_DIR/.ssh/authorized_keys
TUNNELGATE_SSHD_RELOAD_COMMAND=

# --- listen addresses ---------------------------------------------------
# Two addresses that used to be one. The panel address is what uvicorn binds (and what the
# nginx vhost on this host dials); the tunnel address is what sshd binds for the router
# tunnels and what every authorized_keys permitlisten= is written from. Both are loopback
# here: this installer puts nginx on the same host and ships the sshd drop-in with
# GatewayPorts no, so a non-loopback tunnel address would both need that line changed by
# hand and open the tunnel pool in the firewall. Set them in this file if you need
# something else - the launcher resolves empty/unset back to 127.0.0.1.
TUNNELGATE_PANEL_BIND_ADDRESS=127.0.0.1
TUNNELGATE_TUNNEL_BIND_ADDRESS=127.0.0.1

# --- ports (both pools are sshd listeners on the address above, never opened) ---
TUNNELGATE_PORT_MIN=20000
TUNNELGATE_PORT_MAX=25000
TUNNELGATE_CONSOLE_PORT_MIN=25001
TUNNELGATE_CONSOLE_PORT_MAX=30000

# --- proxy ---
TUNNELGATE_PROXY_DRIVER=nginx
TUNNELGATE_PROXY_ROUTES_PATH=$ROUTES_DIR/routes.conf
# Empty on purpose: the systemd unit sets NoNewPrivileges, so the panel cannot sudo to
# signal the root nginx master. tunnelgate-nginx-reload.path runs the reload as root.
TUNNELGATE_PROXY_RELOAD_COMMAND=

# --- secrets (generated once, back these up separately) ---
TUNNELGATE_SECRET_KEY=$SECRET
TUNNELGATE_ADMIN_PASSWORD=$ADMIN_PW
EOF
    chmod 0600 "$ENV_FILE"
    ok "wrote $ENV_FILE"
fi

# ------------------------------------------------------------------ 5. sources + venv
if [ ! -d "$REPO/.venv" ]; then
    say "creating the virtualenv"
    python3 -m venv "$REPO/.venv"
    "$REPO/.venv/bin/pip" install --upgrade pip >/dev/null
    "$REPO/.venv/bin/pip" install -r "$REPO/requirements.txt" >/dev/null
    ok "virtualenv ready"
else
    ok "virtualenv already exists"
fi

# The panel serves the SPA itself, and web/dist is deliberately not committed, so a
# fresh clone has no UI until it is built. Skipped when a build is already there and
# no source file is newer than it (so re-running the script stays idempotent).
say "building the SPA"
build_spa=1
if [ -f "$REPO/web/dist/index.html" ]; then
    # Anything under web/ that is newer than the build and is not itself a build
    # artefact means the bundle is stale. node_modules is pruned because npm writes
    # it constantly and it never changes the output on its own.
    if [ -z "$(find "$REPO/web" \
                \( -name node_modules -o -name dist \) -prune -o \
                -type f -newer "$REPO/web/dist/index.html" -print 2>/dev/null | head -n 1)" ]; then
        build_spa=0
        ok "web/dist is up to date"
    fi
fi
if [ "$build_spa" -eq 1 ]; then
    if ! command -v npm >/dev/null 2>&1; then
        # Debian/Ubuntu ship nodejs+npm; the SPA needs Node 18 or newer.
        apt-get install -y -qq --no-install-recommends nodejs npm >/dev/null 2>&1 || true
    fi
    if command -v npm >/dev/null 2>&1; then
        ( cd "$REPO/web" && npm ci --no-audit --no-fund >/dev/null 2>&1 && npm run build >/dev/null 2>&1 ) \
            || warn "npm run build failed - run 'cd $REPO/web && npm ci && npm run build' and check the output"
        if [ -f "$REPO/web/dist/index.html" ]; then
            ok "SPA built into web/dist"
        else
            warn "no web/dist/index.html: the panel will serve the API but no UI"
        fi
    else
        warn "npm is not installed, so the UI cannot be built here."
        warn "install nodejs+npm, then: cd $REPO/web && npm ci && npm run build"
        warn "the panel still starts and serves the API without a UI"
    fi
fi

# ------------------------------------------------------------------ 6. database
say "initialising the database"
set -a; . "$ENV_FILE"; set +a
# app.cli is imported as a module, so the cwd has to be the repo, not the caller's.
cd "$REPO"
if [ "$RUN_USER" = "$(id -un)" ]; then
    "$REPO/.venv/bin/python" -m app.cli init-db
    "$REPO/.venv/bin/python" -m app.cli seed-admin --password "$TUNNELGATE_ADMIN_PASSWORD"
else
    # init-db as root would leave a root-owned sqlite file the panel account cannot write.
    runuser -u "$RUN_USER" --preserve-environment -- "$REPO/.venv/bin/python" -m app.cli init-db
    runuser -u "$RUN_USER" --preserve-environment -- "$REPO/.venv/bin/python" -m app.cli \
        seed-admin --password "$TUNNELGATE_ADMIN_PASSWORD"
fi
ok "database ready (admin user seeded from TUNNELGATE_ADMIN_PASSWORD)"

# ------------------------------------------------------------------ 7. systemd
say "installing and starting the panel service"
install -m 0644 "$REPO/deploy/systemd/tunnelgate.service" /etc/systemd/system/tunnelgate.service
if [ "$RUN_USER" != tunnelgate ]; then
    sed -i \
        -e "s#^User=tunnelgate\$#User=$RUN_USER#" \
        -e "s#^Group=tunnelgate\$#Group=$RUN_GROUP#" \
        -e "s#/var/lib/tunnelgate#$DATA_DIR#g" \
        /etc/systemd/system/tunnelgate.service
    chown -R "$RUN_USER:$RUN_GROUP" "$REPO"
fi
install -m 0644 "$REPO/deploy/systemd/tunnelgate-nginx-reload.service" \
    /etc/systemd/system/tunnelgate-nginx-reload.service
install -m 0644 "$REPO/deploy/systemd/tunnelgate-nginx-reload.path" \
    /etc/systemd/system/tunnelgate-nginx-reload.path
systemctl daemon-reload
systemctl enable --now tunnelgate
systemctl enable --now tunnelgate-nginx-reload.path
ok "panel started (127.0.0.1:8080)"

# ------------------------------------------------------------------ 8. nginx
say "installing the nginx vhost"
install -m 0644 "$REPO/deploy/nginx/tunnelgate.conf" /etc/nginx/sites-available/tunnelgate.conf
ln -sf /etc/nginx/sites-available/tunnelgate.conf /etc/nginx/sites-enabled/tunnelgate.conf
rm -f /etc/nginx/sites-enabled/default
# nginx refuses to start when an include target is missing, so seed both generated files
# own them as tunnelgate so the panel can replace them; nginx reads as root regardless
for f in "$ROUTES_DIR/routes.conf" "$ROUTES_DIR/routes.auth.conf"; do
    if [ ! -f "$f" ]; then
        printf '# GENERATED by TunnelGate - DO NOT EDIT.\n' > "$f"
    fi
    chown "$RUN_USER:$RUN_GROUP" "$f" 2>/dev/null || true
    chmod 0640 "$f"
done
# the panel regenerates these on the first monitor cycle
if ! nginx -t 2>/tmp/nginx_test.err; then
    echo "nginx rejected the shipped config:" >&2
    cat /tmp/nginx_test.err >&2
    echo "the certificate is probably missing - run again without --skip-cert, or place one at" >&2
    echo "/etc/letsencrypt/live/$HOST/{fullchain,privkey}.pem" >&2
    exit 1
fi
systemctl reload nginx
ok "nginx accepts the config and was reloaded"

# ------------------------------------------------------------------ 9. certificate
if [ "$SKIP_CERT" -eq 1 ]; then
    warn "skipping certificate issuance (--skip-cert); nginx will not be ready for traffic"
elif [ -f "/etc/letsencrypt/live/$HOST/fullchain.pem" ]; then
    ok "certificate already present"
else
    say "requesting the wildcard certificate (DNS-01)"
    echo "This needs a DNS provider plugin. Install one and run certbot yourself, e.g.:"
    echo "  apt-get install -y python3-certbot-dns-cloudflare"
    echo "  certbot certonly --dns-cloudflare -d '$HOST' -d '*.$HOST' --agree-tos -m ${EMAIL:-you@example.com}"
    warn "certificate not issued automatically (DNS credentials cannot be guessed)"

    if [ -n "$EMAIL" ]; then
        printf '#!/bin/sh\n/usr/sbin/nginx -t && /usr/sbin/nginx -s reload\n' \
            > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
        chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh
        ok "installed the certbot deploy hook that reloads nginx"
    fi
fi

# ------------------------------------------------------------------ 10. firewall
say "firewall"
if ! command -v ufw >/dev/null 2>&1; then
    warn "ufw is not installed - configure your firewall by hand"
else
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw allow "$SSH_PORT"/tcp >/dev/null
    ufw allow 80/tcp >/dev/null
    ufw allow 443/tcp >/dev/null
    # Deliberately NOT opened: 20000-25000 (LuCI tunnels) and 25001-30000 (console).
    # sshd binds those on 127.0.0.1 for the tunnelgate user; publishing them would give
    # the internet direct, unauthenticated access to every router's LuCI and every console
    # port. The panel is the only door, and it is authenticated.
    ufw --force enable >/dev/null
    ok "ufw allows only $SSH_PORT/tcp, 80/tcp, 443/tcp (tunnel and console pools stay closed)"
fi

# ------------------------------------------------------------------ 11. verify
say "verifying"
if [ -n "$SECRET" ]; then
    (cd "$REPO" && .venv/bin/python -m app.cli doctor) || warn "doctor reported a problem (see above)"
else
    warn "could not read TUNNELGATE_SECRET_KEY from $ENV_FILE - skipping doctor"
fi

echo
echo "TunnelGate is installed."
echo
echo "  panel      https://$HOST"
echo "  users      admin / the password in $ENV_FILE (TUNNELGATE_ADMIN_PASSWORD)"
echo "  env file   $ENV_FILE (mode 0600)"
echo "  data       $DATA_DIR"
echo "  routes     $ROUTES_DIR/routes.conf (generated, do not edit)"
echo
echo "Back up, separately and together: $DATA_DIR/tunnelgate.db, $DATA_DIR/.ssh/authorized_keys"
echo "and TUNNELGATE_SECRET_KEY (a password manager - losing it invalidates every console key)."
echo
echo "Tunnel and console ports stay CLOSED in the firewall. Check that sshd honours this:"
echo "  ss -ltnp | grep -E ':(2[0-9]{4})'   # every socket must be bound to 127.0.0.1"
