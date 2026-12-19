set -eu

# ---------------------------------------------------------------- where am I
# Two ways in, and they need different answers:
#   * a checkout         -> install the tree this script lives in
#   * "curl ... | sh"    -> $0 is "sh", there is no tree, so fetch one
# Treating the piped case like the checkout is not a cosmetic bug: dirname("sh") is
# ".", so a naive "sources next to the script" would resolve to / and every deploy/
# file would be missing. The detection below is the whole difference.
SCRIPT_DIR=""
case "$0" in
    */quick-install.sh) SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd || true) ;;
esac
CHECKOUT=""
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/../requirements.txt" ] && \
   [ -f "$SCRIPT_DIR/../deploy/sshd/tunnelgate.conf" ]; then
    CHECKOUT=$(cd "$SCRIPT_DIR/.." && pwd)
fi

HOST=""
GATEWAY_HOST=""
ALLOW_SHARED_ORIGIN=0
HTTP_PORT=80
PANEL_PORT=8080
PANEL_BIND=127.0.0.1
TUNNEL_BIND=127.0.0.1
PUBLIC_SCHEME=https
PROXY_HOPS=1
EDGE_PROXY=""
SSH_PORT=22
ADMIN_PASSWORD=""
INSTALL_DIR=/opt/tunnelgate
DATA_DIR=""
ENV_FILE=/etc/tunnelgate.env
SERVICE=tunnelgate
DRY_RUN=0
SKIP_FIREWALL=0
RUN_AS=""
SOURCE=""
REF=main
REPO_URL=https://github.com/Ghost-in-the-dark/tunnelgate
KEEP_SOURCE=0
NON_INTERACTIVE=0
SOURCE_TMP=""
REPO=""

usage() {
    cat <<'TUNNELGATE_USAGE_EOF'
TunnelGate quick install - TLS is terminated by YOUR OWN reverse proxy.

  curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/quick-install.sh \
    | sudo sh -s -- --host gate.example.com

Installs the panel behind a plain-HTTP port and stops before any certificate, DNS or
ACME work. You point your own proxy at it afterwards. Routers are served as
<public-url>/<slug>/ (path routing, no wildcard certificate).

ROUTER NAMES AND WHY THIS SCRIPT ASKS
  Behind a proxy that terminates TLS, this host speaks plain HTTP on ONE port and your
  proxy decides which name reaches it. Two layouts are possible, and they differ in what
  a compromised router costs you:

    separate (--gateway-host NAME)   routers on NAME, the panel on --host. Different
        origins, so a hostile router page cannot touch the panel: it can neither read
        the operator's session nor call the panel API. Needs one DNS record for NAME and
        one extra name on the certificate you already have - NOT a wildcard.

    merged (--allow-shared-origin)   routers under <public-url>/<slug>/, i.e. the panel's
        OWN origin. One name, no extra DNS or certificate, but a path is not an origin
        boundary: a hostile or compromised router page runs in the panel's origin, can
        call the panel API as the signed-in operator, and can read every other router's
        LuCI through it. docs/SECURITY.md 6.1 has the detail.

  Without --gateway-host the script asks before installing the merged layout, and with no
  terminal to ask on it refuses rather than choosing for you.

USAGE
  curl ... | sudo sh -s -- --host NAME     install by downloading the sources
  sudo ./scripts/quick-install.sh --host NAME   install from this checkout
  ... --dry-run                            print the plan, change nothing
  ... --help                               this text

QUESTIONS ASKED ON A TERMINAL (never when output is redirected)
  the public hostname, unless --host is given
  the account the PANEL SERVICE runs as (--run-as user|root|NAME, default user)
      user = a dedicated "tunnelgate" system account            [recommended]
      root = run the panel as root                              [NOT recommended]
      NAME = an existing (or to-be-created) unprivileged Linux account

OPTIONS
  --host NAME            public name a browser uses (the PANEL's name)
  --gateway-host NAME    publish routers on NAME instead of the panel's origin: one DNS
                         record plus one extra name on your certificate (no wildcard)
  --allow-shared-origin  consent to routers sharing the panel's origin (merged layout);
                         only sensible when one public name is all you have
  --run-as user|root|NAME panel service account (default: ask, then user)
                         - NAME runs the panel as that unprivileged account; the
                           tunnel login account stays "tunnelgate" and sshd reads
                           authorized_keys through NAME via AuthorizedKeysCommand
  --port N               plain-HTTP port your proxy forwards to    (default 80)
  --panel-port N         loopback port the panel listens on        (default 8080)
  --panel-bind ADDR      interface the PANEL listens on            (default 127.0.0.1)
  --tunnel-bind ADDR     interface the SSH reverse listener binds  (default 127.0.0.1)
                         - separate settings on purpose: moving one does not move the
                           other. Moving --tunnel-bind off loopback needs GatewayPorts
                           clientspecified in the sshd drop-in AND a firewall rule.
  --public-scheme http   scheme browsers use                       (default https)
  --proxy-hops N         how many proxies append X-Forwarded-For   (default 1)
  --edge-proxy ADDR      address (or CIDR network) of a proxy IN FRONT of this host's
                         nginx that appends X-Forwarded-For, e.g. NPMplus; repeatable
                         or comma-separated. Renders set_real_ip_from, real_ip_header
                         and real_ip_recursive into the vhost(s) so the panel records
                         the real client instead of that proxy. Needs nginx built with
                         http_realip_module (Debian/Ubuntu nginx has it).
  --ssh-port N           port sshd listens on for routers         (default 22)
                         - sshd keeps 22 listed as well, so your own SSH session
                           survives; a non-default port also has to be reachable
                           from the fleet (edge stream / port-forward). This script
                           never opens it in ufw: it opens only the HTTP port.
  --admin-password PW    admin password (else generated, printed nowhere)
  --source DIR           install from this checkout instead of downloading
  --ref REF              git ref to download when piped            (default main)
  --repo-url URL         repository to download from
  --keep-source          keep the downloaded tree (removed otherwise)
  --non-interactive      never prompt; fail instead of asking
  --skip-firewall        do not touch ufw
  --dry-run              print the plan, change nothing
  --install-dir DIR      sources and the virtualenv     (default /opt/tunnelgate)
  --data-dir DIR         database, keys, authorized_keys (default /var/lib/tunnelgate,
                         or /var/lib/NAME/data with --run-as NAME)
  --env-file FILE        environment file for systemd    (default /etc/tunnelgate.env)
  --service-name NAME    systemd unit and nginx site name (default tunnelgate)

The tunnel account the ROUTERS log in as is always the unprivileged "tunnelgate"
account, in every --run-as mode: it is created passwordless, shell-less and allowed
only to open reverse listeners.

FIREWALL: exactly one port is opened, the plain-HTTP one, and only if ufw exists. The
tunnel pool (20000-25000) and console pool (25001-30000) are sshd listeners and,
with the default --tunnel-bind 127.0.0.1, must stay closed: publishing them exposes
every router's LuCI directly. --tunnel-bind with anything but a loopback address is
NOT backed by a firewall rule by this script - see the warning it prints.
TUNNELGATE_USAGE_EOF
    exit "${1:-0}"
}

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  ok\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# Every mutation goes through this, so --dry-run is honest rather than aspirational.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] %s\n' "$*"
        return 0
    fi
    "$@"
}

need_value() {
    if [ $# -lt 2 ] || [ -z "$2" ]; then
        die "$1 needs a value"
    fi
}

# Replacement text in a sed "s#...#...#" command cannot contain the delimiter, and a
# bare & means "the whole match". Both would silently corrupt a rendered unit or
# vhost, so every substituted value goes through this first.
sed_repl() {
    printf '%s' "$1" | sed -e 's/[&#\\]/\\&/g'
}

# A service account name is spliced into systemd's User=/Group=, a chown, an install -o,
# the sshd AuthorizedKeysCommandUser line and the data directory path. None of them may
# be root, a path or a shell metacharacter.
check_run_as_name() {
    case "$1" in
        ''|*[!a-zA-Z0-9_-]*)
            die "--run-as must be user, root or a plain account name (got: $1)" ;;
        root|0|sudo|systemd|nginx|ssh|sshd|dbus|daemon|bin|sys|adm|www-data|nobody)
            die "--run-as $1 is not a usable panel service account" ;;
    esac
}

# The account sshd should read authorized_keys as. With the default/user mode that is
# the tunnel login account itself (the shipped drop-in, unchanged). With a custom
# account (--run-as NAME) the panel owns the key file and sshd is told to read it
# through NAME, because a 0700 directory owned by NAME is unreachable for tunnelgate.
authorized_keys_reader() {
    if [ "$RUN_AS" = custom ] && [ "$RUN_USER" != tunnelgate ]; then
        printf '%s' "$RUN_USER"
    else
        printf 'tunnelgate'
    fi
}

# Questions are asked on /dev/tty, never on stdin. "curl ... | sh" means stdin is the
# script itself, so a plain "read" there reads the next LINE OF THE SCRIPT as the
# answer and the install dies in a way that looks nothing like a bad answer.
#
# A prompt is only attempted when there is a terminal to prompt on AND output is not
# redirected: "sudo sh -s -- --host x >install.log" must not stop and wait for input
# nobody can see. Redirecting output or passing --non-interactive is the automation
# escape hatch, and both fall back to the documented default.
have_tty() {
    [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 1 ] && [ -r /dev/tty ] && [ -w /dev/tty ]
}

ask() {   # ask <prompt> <default>; prints the answer (or the default)
    if ! have_tty; then
        printf '%s' "$2"
        return 0
    fi
    printf '%s ' "$1" >/dev/tty
    ask_reply=""
    read -r ask_reply </dev/tty || ask_reply=""
    [ -n "$ask_reply" ] || ask_reply=$2
    printf '%s' "$ask_reply"
}

# ---------------------------------------------------------------- arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --host) need_value "$@"; HOST=$2; shift 2 ;;
        --host=*) HOST=${1#*=}; shift ;;
        --gateway-host) need_value "$@"; GATEWAY_HOST=$2; shift 2 ;;
        --gateway-host=*) GATEWAY_HOST=${1#*=}; shift ;;
        --allow-shared-origin) ALLOW_SHARED_ORIGIN=1; shift ;;
        --port) need_value "$@"; HTTP_PORT=$2; shift 2 ;;
        --port=*) HTTP_PORT=${1#*=}; shift ;;
        --panel-port) need_value "$@"; PANEL_PORT=$2; shift 2 ;;
        --panel-port=*) PANEL_PORT=${1#*=}; shift ;;
        --panel-bind) need_value "$@"; PANEL_BIND=$2; shift 2 ;;
        --panel-bind=*) PANEL_BIND=${1#*=}; shift ;;
        --tunnel-bind) need_value "$@"; TUNNEL_BIND=$2; shift 2 ;;
        --tunnel-bind=*) TUNNEL_BIND=${1#*=}; shift ;;
        --public-scheme) need_value "$@"; PUBLIC_SCHEME=$2; shift 2 ;;
        --public-scheme=*) PUBLIC_SCHEME=${1#*=}; shift ;;
        --proxy-hops) need_value "$@"; PROXY_HOPS=$2; shift 2 ;;
        --proxy-hops=*) PROXY_HOPS=${1#*=}; shift ;;
        --edge-proxy) need_value "$@"; EDGE_PROXY="${EDGE_PROXY:+$EDGE_PROXY,}$2"; shift 2 ;;
        --edge-proxy=*)
            _edge=${1#*=}
            [ -n "$_edge" ] || die "--edge-proxy needs a value"
            EDGE_PROXY="${EDGE_PROXY:+$EDGE_PROXY,}$_edge"
            shift ;;
        --ssh-port) need_value "$@"; SSH_PORT=$2; shift 2 ;;
        --ssh-port=*) SSH_PORT=${1#*=}; shift ;;
        --admin-password) need_value "$@"; ADMIN_PASSWORD=$2; shift 2 ;;
        --admin-password=*) ADMIN_PASSWORD=${1#*=}; shift ;;
        --run-as) need_value "$@"; RUN_AS=$2; shift 2 ;;
        --run-as=*) RUN_AS=${1#*=}; shift ;;
        --source) need_value "$@"; SOURCE=$2; shift 2 ;;
        --source=*) SOURCE=${1#*=}; shift ;;
        --ref) need_value "$@"; REF=$2; shift 2 ;;
        --ref=*) REF=${1#*=}; shift ;;
        --repo-url) need_value "$@"; REPO_URL=$2; shift 2 ;;
        --repo-url=*) REPO_URL=${1#*=}; shift ;;
        --keep-source) KEEP_SOURCE=1; shift ;;
        --non-interactive) NON_INTERACTIVE=1; shift ;;
        --install-dir) need_value "$@"; INSTALL_DIR=$2; shift 2 ;;
        --install-dir=*) INSTALL_DIR=${1#*=}; shift ;;
        --data-dir) need_value "$@"; DATA_DIR=$2; shift 2 ;;
        --data-dir=*) DATA_DIR=${1#*=}; shift ;;
        --env-file) need_value "$@"; ENV_FILE=$2; shift 2 ;;
        --env-file=*) ENV_FILE=${1#*=}; shift ;;
        --service-name) need_value "$@"; SERVICE=$2; shift 2 ;;
        --service-name=*) SERVICE=${1#*=}; shift ;;
        --skip-firewall) SKIP_FIREWALL=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage 0 ;;
        *) echo "unknown argument: $1" >&2; echo "try --help" >&2; exit 2 ;;
    esac
done

# ---------------------------------------------------------------- what to install
# Asked first, because it decides the account every later step uses.
case "$RUN_AS" in
    "") if have_tty; then
            printf '\nWhich account should the PANEL SERVICE run as?\n' >/dev/tty
            printf '  1) a dedicated "tunnelgate" system account   [recommended]\n' >/dev/tty
            printf '  2) root                                      [NOT recommended]\n' >/dev/tty
            printf '  3) a custom account name (type it)           [unprivileged]\n' >/dev/tty
            RUN_AS=$(ask 'Choice [1]:' '1')
            case "$RUN_AS" in
                1|user|USER|''|tunnelgate) RUN_AS=user ;;
                2|root|ROOT) RUN_AS=root ;;
                *) check_run_as_name "$RUN_AS"; RUN_AS_NAME=$RUN_AS; RUN_AS=custom ;;
            esac
        else
            RUN_AS=user
        fi
        ;;
    user|USER|tunnelgate) RUN_AS=user ;;
    root|ROOT) RUN_AS=root ;;
    *) check_run_as_name "$RUN_AS"; RUN_AS_NAME=$RUN_AS; RUN_AS=custom ;;
esac
RUN_USER=tunnelgate
RUN_GROUP=tunnelgate
if [ "$RUN_AS" = root ]; then
    RUN_USER=root
    RUN_GROUP=root
elif [ "$RUN_AS" = custom ]; then
    RUN_USER=$RUN_AS_NAME
    RUN_GROUP=$RUN_AS_NAME
fi
if [ -z "$DATA_DIR" ]; then
    if [ "$RUN_AS" = custom ]; then
        DATA_DIR=/var/lib/$RUN_USER/data
    else
        DATA_DIR=/var/lib/tunnelgate
    fi
fi

# ---------------------------------------------------------------- validation
if [ -z "$HOST" ]; then
    HOST=$(ask 'Public hostname a browser uses (e.g. gate.example.duckdns.org):' '')
fi
if [ -z "$HOST" ]; then
    echo "--host is required: the public name a browser uses, e.g." >&2
    echo "  --host gate.example.duckdns.org" >&2
    echo "run with --help for every option" >&2
    exit 2
fi
case "$HOST" in
    *://*) die "--host takes a bare hostname, without http:// or https:// (the scheme is --public-scheme)" ;;
    */*)   die "--host takes a bare hostname, without a path" ;;
    *:*)   die "--host takes a bare hostname, without a port; --port is the port your proxy forwards to" ;;
esac
case "$GATEWAY_HOST" in
    *://*) die "--gateway-host takes a bare hostname, without http:// or https:// (the scheme is --public-scheme)" ;;
    */*)   die "--gateway-host takes a bare hostname, without a path" ;;
    *:*)   die "--gateway-host takes a bare hostname, without a port; --port is the port your proxy forwards to" ;;
    *[!a-zA-Z0-9.-]*|'') [ -z "$GATEWAY_HOST" ] || die "--gateway-host may contain only letters, digits, dot and dash" ;;
esac
case "$PUBLIC_SCHEME" in
    http|https) ;;
    *) die "--public-scheme must be http or https" ;;
esac
case "$PROXY_HOPS" in
    ''|*[!0-9]*) die "--proxy-hops must be a whole number, 1 or more" ;;
esac
[ "$PROXY_HOPS" -ge 1 ] || die "--proxy-hops must be 1 or more"
case "$SSH_PORT" in ''|*[!0-9]*) die "--ssh-port must be a number" ;; esac
[ "$SSH_PORT" -ge 1 ] && [ "$SSH_PORT" -le 65535 ] || die "--ssh-port must be 1-65535"
case "$HTTP_PORT" in ''|*[!0-9]*) die "--port must be a number" ;; esac
case "$PANEL_PORT" in ''|*[!0-9]*) die "--panel-port must be a number" ;; esac
[ "$HTTP_PORT" -ge 1 ] && [ "$HTTP_PORT" -le 65535 ] || die "--port must be 1-65535"
[ "$PANEL_PORT" -ge 1 ] && [ "$PANEL_PORT" -le 65535 ] || die "--panel-port must be 1-65535"
[ "$HTTP_PORT" != "$PANEL_PORT" ] || die "--port and --panel-port must differ"
case "$SERVICE" in
    *[!a-zA-Z0-9_.-]*|'') die "--service-name may contain only letters, digits, dot, dash and underscore" ;;
    root|sudo|systemd|nginx|ssh|sshd|dbus)
        die "--service-name $SERVICE would collide with a system unit" ;;
esac
case "$REF" in
    *[!a-zA-Z0-9._/-]*) die "--ref may contain only letters, digits, dot, dash, slash and underscore" ;;
esac
# Both addresses end up in a unit that /bin/sh expands and in a heredoc this script
# writes, so keep them to something a shell cannot reinterpret: an IPv4 or IPv6 literal,
# or a bare host name. A URL, a path, whitespace or a host:port pair has no business
# being handed to bind(2) - and the app refuses the same shapes at start-up, so catching
# them here fails before anything is installed instead of after.
check_bind_address() {
    case "$2" in
        "") die "--$1 needs a value" ;;
        *[!A-Za-z0-9.:_-]*)
            die "--$1 must be an IP address or host name, without a scheme or a path (got: $2)" ;;
    esac
    # One colon is a port; an IPv6 literal always carries at least two.
    case "$2" in
        *:*:*) ;;
        *:*) die "--$1 takes an address only; the port has its own flag (got: $2)" ;;
    esac
}
check_bind_address panel-bind "$PANEL_BIND"
check_bind_address tunnel-bind "$TUNNEL_BIND"

# --edge-proxy is spliced into set_real_ip_from in both vhosts, so each entry must be a
# bare IPv4/IPv6 address or CIDR network: no host name, scheme, port or path. An nginx
# directive is not a place to be creative.
validate_edge_proxy() {
    case "$1" in
        ''|,*|*,) die "--edge-proxy has an empty address in the list (got: $1)" ;;
    esac
    _ep_rest=$1
    while [ -n "$_ep_rest" ]; do
        case "$_ep_rest" in
            *,*) _ep_one=${_ep_rest%%,*}; _ep_rest=${_ep_rest#*,} ;;
            *) _ep_one=$_ep_rest; _ep_rest="" ;;
        esac
        [ -n "$_ep_one" ] || die "--edge-proxy has an empty address in the list (got: $1)"
        case "$_ep_one" in
            *[!0-9A-Fa-f.:/]*)
                die "--edge-proxy takes an IP address or CIDR network, without a scheme, port or host name (got: $_ep_one)" ;;
        esac
        _ep_addr=${_ep_one%%/*}
        _ep_len=0
        case "$_ep_one" in
            */*)
                _ep_len=${_ep_one#*/}
                case "$_ep_len" in
                    ''|*[!0-9]*) die "--edge-proxy prefix length must be a number (got: $_ep_one)" ;;
                esac
                ;;
        esac
        case "$_ep_addr" in
            *:*:*)
                [ "$_ep_len" -le 128 ] || die "--edge-proxy prefix length must be 0-128 (got: $_ep_one)" ;;
            *:*|*.*)
                # One colon is host:port; a dotted IPv4 has four octets.
                case "$_ep_addr" in
                    *:*:*)
                        [ "$_ep_len" -le 128 ] || die "--edge-proxy prefix length must be 0-128 (got: $_ep_one)" ;;
                    *:*) die "--edge-proxy takes an address only; the port has its own meaning (got: $_ep_one)" ;;
                    *)
                        _ep_ok=$(printf '%s' "$_ep_addr" | awk -F. 'NF == 4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $1 <= 255 && $2 <= 255 && $3 <= 255 && $4 <= 255 { print "ok" }')
                        [ "$_ep_ok" = ok ] || die "--edge-proxy $_ep_one is not an IPv4 address or CIDR network"
                        [ "$_ep_len" -le 32 ] || die "--edge-proxy prefix length must be 0-32 (got: $_ep_one)" ;;
                esac ;;
            *)
                _ep_ok=$(printf '%s' "$_ep_addr" | awk -F. 'NF == 4 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ && $1 <= 255 && $2 <= 255 && $3 <= 255 && $4 <= 255 { print "ok" }')
                [ "$_ep_ok" = ok ] || die "--edge-proxy $_ep_one is not an IPv4 address or CIDR network"
                [ "$_ep_len" -le 32 ] || die "--edge-proxy prefix length must be 0-32 (got: $_ep_one)" ;;
        esac
    done
}
if [ -n "$EDGE_PROXY" ]; then
    validate_edge_proxy "$EDGE_PROXY"
fi

# ---------------------------------------------------------------- router layout
# Which nginx vhost(s) this run installs, and the one security decision in it. Decided
# here, before anything is written, because it changes the vhost, the env file and what
# the summary has to warn about.
#
# SEPARATE (GATEWAY_HOST set and different from HOST): routers get their own origin. The
# routes include leaves the panel vhost and a second vhost serves the gateway name on the
# SAME plain port, so the operator's proxy routes two names to one listener.
#
# MERGED (no GATEWAY_HOST, or it equals HOST): routers live on the panel's origin. One
# name, no extra DNS or certificate - but scheme+host+port is what an origin IS, so a
# hostile router page can call the panel API with the operator's session cookie and read
# every other router's LuCI. That was proven in a browser against this layout, and this
# script used to install it by default with a comment. It now needs consent, asked on a
# terminal and defaulting to NO - a "just press enter" default must not hand over the
# operator session of every future router.
case "$GATEWAY_HOST" in
    "") ;;
    *) GATEWAY_HOST=$(printf '%s' "$GATEWAY_HOST" | tr '[:upper:]' '[:lower:]') ;;
esac
host_key=$(printf '%s' "$HOST" | tr '[:upper:]' '[:lower:]' | sed -e 's/\.$//')
gateway_key=$(printf '%s' "$GATEWAY_HOST" | sed -e 's/\.$//')
if [ -n "$GATEWAY_HOST" ] && [ "$gateway_key" = "$host_key" ]; then
    # Same name twice is the merged layout with extra steps, and it is worth saying so
    # rather than silently rendering one thing while the flags suggest another.
    warn "--gateway-host is the same name as --host ($HOST): routers will share the"
    warn "  panel's origin. Give the gateway its own name, or drop --gateway-host and"
    warn "  pass --allow-shared-origin to say you meant it."
    GATEWAY_HOST=""
fi
if [ -z "$GATEWAY_HOST" ]; then
    if [ "$ALLOW_SHARED_ORIGIN" -eq 0 ]; then
        if have_tty; then
            printf '\nRouters are published under one host. Where should that be?\n' >/dev/tty
            printf '  The panel is served on %s. Publishing every router on that SAME name\n' "$HOST" >/dev/tty
            printf '  (/<slug>/) makes one origin out of both: a hostile or compromised router\n' >/dev/tty
            printf '  page can then call the panel API as the signed-in operator and read the\n' >/dev/tty
            printf '  other routers'"'"' LuCI. It is not a theoretical risk - it was reproduced in\n' >/dev/tty
            printf '  a browser.\n' >/dev/tty
            printf '  The way out is a second name: --gateway-host gate.example.com, plus one\n' >/dev/tty
            printf '  DNS record and one extra name on the certificate you already have (no\n' >/dev/tty
            printf '  wildcard). If you have only one name, scripts/setup-server.sh with a\n' >/dev/tty
            printf '  wildcard certificate is the other way out.\n' >/dev/tty
            shared_answer=$(ask 'Install with routers on the panel'"'"'s own origin? [y/N]:' 'n')
            case "$shared_answer" in
                y|Y|yes|YES|Yes) ALLOW_SHARED_ORIGIN=1 ;;
                *) die "nothing was installed: routers need their own name.
       Re-run with one of:
         --gateway-host gate.example.com   routers on their own name (one DNS record,
                                         one extra certificate name, no wildcard)
         --allow-shared-origin            accept the shared origin: a hostile router
                                         page can then act as the signed-in operator
       Or use scripts/setup-server.sh on this host with a wildcard certificate." ;;
            esac
        else
            die "refusing to install the shared-origin layout unattended: with no terminal
       to ask on, this script will not choose it for you. A compromised router page on
       the panel's own origin can call the panel API as the signed-in operator and read
       the other routers' LuCI.
       Re-run with one of:
         --gateway-host gate.example.com   routers on their own name (one DNS record,
                                         one extra name on the certificate you already
                                         have - no wildcard)
         --allow-shared-origin            accept the shared origin (in a scripted run:
                                         the documented one-name deployment)
       Or use scripts/setup-server.sh on this host with a wildcard certificate."
        fi
    else
        warn "routers will share the panel's origin (--allow-shared-origin): a compromised"
        warn "  router page can then act as the signed-in operator and read the other"
        warn "  routers' LuCI. --gateway-host NAME on a second DNS name removes this."
    fi
    ROUTER_LAYOUT=merged
else
    ROUTER_LAYOUT=separate
    ok "routers get their own name: $GATEWAY_HOST (panel stays on $HOST)"
fi

# Root is needed for what this script CHANGES - packages, a user, systemd units, nginx.
# A dry run changes nothing, so it must stay usable without sudo: an operator reading the
# plan before handing root to a script is the desired behaviour, not an error.
if [ "$DRY_RUN" -eq 1 ]; then
    [ "$(id -u)" -eq 0 ] || warn "dry run as a non-root user: the plan is complete, but the real run needs root"
else
    [ "$(id -u)" -eq 0 ] || die "run this as root: it installs packages, creates a user and writes systemd units"
fi

# ---------------------------------------------------------------- source tree
# From a checkout: use it. Piped: there is none, so download the ref and remember to
# remove it. --source forces a specific tree (offline hosts, air-gapped installs).
if [ -n "$SOURCE" ]; then
    [ -f "$SOURCE/requirements.txt" ] || die "--source $SOURCE does not look like a TunnelGate checkout (no requirements.txt there)"
    [ -d "$SOURCE/deploy" ] || die "--source $SOURCE has no deploy/ directory"
    REPO=$(cd "$SOURCE" && pwd)
elif [ -n "$CHECKOUT" ]; then
    REPO=$CHECKOUT
else
    command -v curl >/dev/null 2>&1 || die "curl is needed to download the sources; install it, or pass --source DIR"
    command -v tar >/dev/null 2>&1 || die "tar is needed to unpack the sources; install it, or pass --source DIR"
    SOURCE_TMP=$(mktemp -d "${TMPDIR:-/tmp}/tunnelgate-src.XXXXXX")
    # Only ever remove the directory mktemp just made for us - never a computed path.
    cleanup_source() {
        status=$?
        if [ "$KEEP_SOURCE" -eq 0 ] && [ -n "$SOURCE_TMP" ] && [ -d "$SOURCE_TMP" ]; then
            case "$SOURCE_TMP" in
                */tunnelgate-src.*) rm -rf -- "$SOURCE_TMP" ;;
            esac
        fi
        exit "$status"
    }
    trap cleanup_source EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    say "downloading $REF from $REPO_URL"
    if ! curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 \
            "$REPO_URL/archive/$REF.tar.gz" | tar -xzf - -C "$SOURCE_TMP" --strip-components=1; then
        die "could not download $REPO_URL (ref: $REF).
       Pass --ref with an existing branch or tag, --repo-url for a fork, or
       --source DIR to install from a checkout you already have."
    fi
    [ -f "$SOURCE_TMP/requirements.txt" ] || die "the archive for $REF is not a TunnelGate tree (no requirements.txt)"
    REPO=$SOURCE_TMP
    ok "sources downloaded to $REPO"
fi
[ -f "$REPO/requirements.txt" ] || die "no sources at $REPO: is this a full checkout?"

if [ "$RUN_AS" = root ]; then
    warn "the panel service will run as ROOT (--run-as root). This is NOT recommended:"
    warn "  the panel holds every router key and the operator database, and the shipped"
    warn "  unit's sandboxing is there to contain exactly that. Everything it writes"
    warn "  (database, authorized_keys, generated routes) will be root-owned, so a"
    warn "  later switch to the dedicated account needs a chown -R of $DATA_DIR."
    warn "  The account the ROUTERS log in as stays the unprivileged 'tunnelgate'"
    warn "  account either way, so this does not widen what a router key can do."
elif [ "$RUN_AS" = custom ]; then
    warn "the panel service will run as the custom account '$RUN_USER':"
    warn "  it is created if missing (passwordless, shell-less) and owns $DATA_DIR;"
    warn "  the account the ROUTERS log in as stays the unprivileged 'tunnelgate'"
    warn "  account, and sshd reads authorized_keys through '$RUN_USER'."
fi

# Derived once, so nothing can drift half-way through the run.
ROUTES_DIR=/etc/nginx/tunnelgate
if [ "$SERVICE" = "tunnelgate" ]; then
    ROUTES=$ROUTES_DIR/routes.conf
else
    ROUTES=$ROUTES_DIR/$SERVICE.routes.conf
fi
AUTH_ROUTES=$ROUTES_DIR/$(basename "$ROUTES" .conf).auth.conf
VHOST_AVAILABLE=/etc/nginx/sites-available/$SERVICE.conf
VHOST_ENABLED=/etc/nginx/sites-enabled/$SERVICE.conf
# The gateway vhost is only installed in the separate layout. Its name sorts AFTER
# $SERVICE.conf in sites-enabled (tunnelgate-gateway-* < tunnelgate.conf), which matters:
# includes are processed in glob order, so the panel vhost's listen default_server is
# parsed first and the gateway block cannot accidentally claim the default server.
GATEWAY_VHOST_AVAILABLE=/etc/nginx/sites-available/$SERVICE-gateway.conf
GATEWAY_VHOST_ENABLED=/etc/nginx/sites-enabled/$SERVICE-gateway.conf
AUTHORIZED_KEYS=$DATA_DIR/.ssh/authorized_keys
# The panel's DIAL address. --panel-bind is a BIND address: 0.0.0.0 and :: are not
# destinations (connecting to them only works by accident), so they dial loopback while a
# specific address is dialled as itself. IPv6 literals get brackets because this string is
# spliced into a URL and into proxy_pass.
PANEL_DIAL=$PANEL_BIND
case "$PANEL_BIND" in
    0.0.0.0|::|'[::]') PANEL_DIAL=127.0.0.1 ;;
esac
case "$PANEL_DIAL" in
    '['*']') ;;
    *:*) PANEL_DIAL="[$PANEL_DIAL]" ;;
esac
PANEL_URL=http://$PANEL_DIAL:$PANEL_PORT
# Is the tunnel listener on loopback? With the shipped "GatewayPorts no" sshd ignores a
# non-loopback -R bind address, so a non-loopback --tunnel-bind only works once the
# operator flips the drop-in to clientspecified - and then that port range needs a
# firewall rule this script does not add. Both facts are said out loud below.
TUNNEL_BIND_LOOPBACK=1
case "$TUNNEL_BIND" in
    127.*|localhost|'::1'|'[::1]') TUNNEL_BIND_LOOPBACK=1 ;;
    *) TUNNEL_BIND_LOOPBACK=0 ;;
esac
if [ "$HTTP_PORT" = "80" ]; then
    PUBLIC_AUTHORITY=$HOST
else
    PUBLIC_AUTHORITY=$HOST:$HTTP_PORT
fi
PUBLIC_URL=$PUBLIC_SCHEME://$PUBLIC_AUTHORITY
if [ "$ROUTER_LAYOUT" = separate ]; then
    ROUTER_URL_HOST=$GATEWAY_HOST
else
    ROUTER_URL_HOST=$HOST
fi
if [ "$HTTP_PORT" = "80" ]; then
    ROUTER_AUTHORITY=$ROUTER_URL_HOST
else
    ROUTER_AUTHORITY=$ROUTER_URL_HOST:$HTTP_PORT
fi
ROUTER_PUBLIC_URL=$PUBLIC_SCHEME://$ROUTER_AUTHORITY
if [ "$PUBLIC_SCHEME" = "https" ]; then
    COOKIE_SECURE=true
else
    COOKIE_SECURE=false
fi

SED_INSTALL=$(sed_repl "$INSTALL_DIR")
SED_ENV=$(sed_repl "$ENV_FILE")
SED_DATA=$(sed_repl "$DATA_DIR")
SED_ROUTES=$(sed_repl "$ROUTES")
SED_AUTH_ROUTES=$(sed_repl "$AUTH_ROUTES")
SED_HOST=$(sed_repl "$HOST")
if [ "$ROUTER_LAYOUT" = separate ]; then
    SED_ROUTER_HOST=$(sed_repl "$GATEWAY_HOST")
else
    SED_ROUTER_HOST=$SED_HOST
fi
SED_SERVICE=$(sed_repl "$SERVICE")
SED_RUN_USER=$(sed_repl "$RUN_USER")
SED_RUN_GROUP=$(sed_repl "$RUN_GROUP")
SED_PANEL_DIAL=$(sed_repl "$PANEL_DIAL")
KEY_READER=$(authorized_keys_reader)

say "installing TunnelGate ($SERVICE)"
printf '     public name   %s\n' "$PUBLIC_URL"
printf '     this host     http://0.0.0.0:%s  ->  panel %s\n' "$HTTP_PORT" "$PANEL_URL"
if [ "$ROUTER_LAYOUT" = separate ]; then
    printf '     routers       %s/<slug>/   (path mode, own name: separate origin)\n' "$ROUTER_PUBLIC_URL"
else
    printf '     routers       %s/<slug>/   (path mode, MERGED layout: the panel\047s origin)\n' "$ROUTER_PUBLIC_URL"
fi
printf '     service user  %s%s\n' "$RUN_USER" "$( [ "$RUN_AS" = root ] && printf '   (NOT recommended)' || [ "$RUN_AS" = custom ] && printf '   (custom unprivileged account)' || printf '   (dedicated account)')"
printf '     ssh account   tunnelgate  (routers log in here; always unprivileged)\n'
if [ "$RUN_AS" = custom ]; then
    printf '     key reader    %s  (sshd reads authorized_keys through it; tunnelgate cannot\n' "$KEY_READER"
    printf '                                     traverse %s)\n' "$DATA_DIR"
fi
printf '     sources       %s\n' "$INSTALL_DIR"
printf '     data          %s\n' "$DATA_DIR"
printf '     environment   %s\n' "$ENV_FILE"
printf '     panel bind    %s (nginx here dials %s)\n' "$PANEL_BIND" "$PANEL_DIAL"
printf '     tunnel bind   %s (sshd reverse listeners)\n' "$TUNNEL_BIND"
printf '     ssh dial      %s:%s (sshd listens on 22 and %s)\n' "$HOST" "$SSH_PORT" "$SSH_PORT"
if [ "$DRY_RUN" -eq 1 ]; then
    warn "DRY RUN: nothing will be installed, written or started"
fi

# Run a command as the account the PANEL SERVICE will use. In --run-as root mode
# that is plain execution; in the default mode it drops to the tunnelgate account, so
# the database, the venv and web/dist end up owned by the account that reads them.
# Defined before the first use (the SPA build) rather than next to the database step.
as_panel() {
    if [ "$RUN_AS" = root ]; then
        "$@"
        return $?
    fi
    runuser -u "$RUN_USER" --preserve-environment -- "$@"
}

# ---------------------------------------------------------------- 1. preflight
say "checking the host"
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}${ID_LIKE:-}" in
        *debian*|*ubuntu*) ok "${PRETTY_NAME:-Debian-family system}" ;;
        *) warn "${PRETTY_NAME:-unknown distribution}: this script uses apt and Debian paths" ;;
    esac
else
    warn "cannot read /etc/os-release; assuming a Debian-family system"
fi

# The two shipped vhosts both declare "map $http_upgrade $connection_upgrade", and
# nginx allows one map per target variable. Installing this one on top of the TLS one
# would either silently drop the panel's upgrade handling or fail "nginx -t" with a
# message that names neither file.
if [ -e /etc/nginx/sites-enabled/tunnelgate.conf ] && [ "$VHOST_ENABLED" != /etc/nginx/sites-enabled/tunnelgate.conf ]; then
    die "the TLS vhost (deploy/nginx/tunnelgate.conf) is already enabled on this host.
       This script installs the plain-HTTP vhost for a proxy that terminates TLS
       elsewhere, and the two cannot coexist: both declare the same map.
       Remove it first (rm /etc/nginx/sites-enabled/tunnelgate.conf), or use
       scripts/setup-server.sh if you wanted certificates on THIS host."
fi
if [ -e /etc/nginx/conf.d/tunnelgate.conf ]; then
    die "/etc/nginx/conf.d/tunnelgate.conf exists. Use one vhost only: this script
       writes $VHOST_AVAILABLE and enables it from sites-enabled."
fi

if command -v ss >/dev/null 2>&1; then
    if ss -Hltn "sport = :$HTTP_PORT" 2>/dev/null | grep -q .; then
        warn "something already listens on :$HTTP_PORT - nginx -t will reject the vhost"
        warn "  pass --port N to listen somewhere else"
    fi
    if ss -Hltn "sport = :$PANEL_PORT" 2>/dev/null | grep -q .; then
        warn "something already listens on :$PANEL_PORT (the panel port)"
        warn "  pass --panel-port N, or stop that process"
    fi
fi
# The shipped unit sets PrivateTmp=yes, which gives the service its own /tmp. A data
# directory under /tmp therefore cannot be mounted into the namespace, and the unit
# dies with "Failed to set up mount namespacing: ... No such file or directory" -
# a message that names the data dir but not the reason.
case "$DATA_DIR" in
    /tmp/*|/var/tmp/*)
        die "--data-dir under $DATA_DIR cannot be used by the service: the shipped
       unit sets PrivateTmp=yes, so systemd cannot mount a /tmp path into the
       namespace and the panel dies with status 226/NAMESPACE. Use /var/lib/... ."
        ;;
esac
case "$INSTALL_DIR" in
    /tmp/*|/var/tmp/*) warn "--install-dir is under /tmp: PrivateTmp=yes means the service sees its own /tmp, so $INSTALL_DIR may be invisible to it. Use /opt/... ." ;;
esac

[ -f "$REPO/requirements.txt" ] || die "$REPO/requirements.txt is missing: is this a full checkout?"
[ -f "$REPO/deploy/sshd/tunnelgate.conf" ] || die "$REPO/deploy/sshd/tunnelgate.conf is missing"
[ -f "$REPO/deploy/nginx/tunnelgate-behind-proxy.conf" ] || die "$REPO/deploy/nginx/tunnelgate-behind-proxy.conf is missing"
# Only needed by the separate layout, but checked here with the other sources so the
# failure names the file before anything is installed rather than halfway through
# section 9 with the database already seeded.
if [ "$ROUTER_LAYOUT" = separate ]; then
    [ -f "$REPO/deploy/nginx/tunnelgate-gateway-behind-proxy.conf" ] ||
        die "$REPO/deploy/nginx/tunnelgate-gateway-behind-proxy.conf is missing: --gateway-host installs it as the routers' vhost"
fi

# ---------------------------------------------------------------- 2. packages
say "installing packages"
export DEBIAN_FRONTEND=noninteractive
if [ "$DRY_RUN" -eq 0 ]; then
    apt-get update -qq
    # iproute2 is a runtime dependency, not a convenience: the monitor reads
    # "ss -Hltnp" to learn which tunnels are listening and treats an empty answer as
    # "cannot see anything". openssh-server is the tunnel endpoint. Deliberately no
    # certbot (TLS is the proxy's job here) and no ufw dependency.
    apt-get install -y -qq --no-install-recommends \
        ca-certificates curl rsync nginx openssl python3 python3-venv python3-pip \
        sqlite3 openssh-server openssh-client iproute2 >/dev/null
    ok "packages present"
    if ! command -v npm >/dev/null 2>&1; then
        apt-get install -y -qq --no-install-recommends nodejs npm >/dev/null 2>&1 || true
    fi
    if command -v npm >/dev/null 2>&1; then
        ok "node $(node --version 2>/dev/null || echo '?') / npm $(npm --version 2>/dev/null || echo '?')"
    else
        warn "no npm: the SPA cannot be built here, so the panel will serve the API and no UI"
        warn "install nodejs and npm, then re-run this script"
    fi
fi

# ---------------------------------------------------------------- 3. tunnel user
say "creating the tunnel user"
if id tunnelgate >/dev/null 2>&1; then
    ok "user tunnelgate already exists"
else
    run useradd --system --create-home --home-dir /var/lib/tunnelgate \
        --shell /usr/sbin/nologin --comment "TunnelGate reverse tunnels" tunnelgate
    ok "user tunnelgate created"
fi
# A useradd-created account carries '!' in the shadow password field, and sshd with
# "UsePAM no" then refuses it outright with "account is locked" - which looks exactly
# like a broken key. '*' keeps password logins impossible while public-key auth works.
if [ "$DRY_RUN" -eq 0 ]; then
    usermod -p '*' tunnelgate 2>/dev/null || true
fi
# The account the ROUTERS authenticate as is always this one, never root, whichever
# account runs the panel: a router key is a credential held by a device on somebody's
# network, and the drop-in in deploy/sshd gives it exactly one power (open a reverse
# listener). --run-as root does not change that.
#
# sshd does not read authorized_keys as root: it switches to an account first and then opens
# the file. With the shipped drop-in that account is the tunnel login account (tunnelgate),
# so both .ssh and the file must be traversable/readable as tunnelgate and `.ssh` stays owned
# by it in user/root modes. With `--run-as NAME` the panel's own 0700 data directory is not
# reachable by tunnelgate, so the key file and its `.ssh` belong to NAME and the drop-in
# gets AuthorizedKeysFile none + AuthorizedKeysCommand /bin/cat <path> +
# AuthorizedKeysCommandUser NAME. Either way the panel rewrites the owner to match.
#
if [ "$RUN_AS" = custom ]; then
    if id "$RUN_USER" >/dev/null 2>&1; then
        ok "user $RUN_USER already exists"
    else
        run useradd --system --create-home --home-dir "/var/lib/$RUN_USER" \
            --shell /usr/sbin/nologin --comment "TunnelGate panel" "$RUN_USER"
        ok "user $RUN_USER created"
    fi
    if [ "$DRY_RUN" -eq 0 ]; then
        usermod -p '*' "$RUN_USER" 2>/dev/null || true
    fi
fi
# The DATA DIR itself follows the panel's account (that is where the database lives).
run install -d -m 0755 -o "$RUN_USER" -g "$RUN_GROUP" "$DATA_DIR"
if [ "$RUN_AS" != custom ]; then
    run install -d -m 0700 -o tunnelgate -g tunnelgate "$DATA_DIR/.ssh"
    if [ ! -f "$AUTHORIZED_KEYS" ]; then
        run install -m 0600 -o tunnelgate -g tunnelgate /dev/null "$AUTHORIZED_KEYS"
    else
        # An earlier run (or a hand-made file) may already have the wrong owner: fix it.
        run chown tunnelgate:tunnelgate "$AUTHORIZED_KEYS"
        run chmod 0600 "$AUTHORIZED_KEYS"
    fi
else
    run install -d -m 0700 -o "$KEY_READER" -g "$KEY_READER" "$DATA_DIR/.ssh"
    if [ ! -f "$AUTHORIZED_KEYS" ]; then
        run install -m 0600 -o "$KEY_READER" -g "$KEY_READER" /dev/null "$AUTHORIZED_KEYS"
    else
        run chown "$KEY_READER:$KEY_READER" "$AUTHORIZED_KEYS"
        run chmod 0600 "$AUTHORIZED_KEYS"
    fi
fi
ok "authorized_keys at $AUTHORIZED_KEYS (readable by sshd as $KEY_READER)"

# ---------------------------------------------------------------- 4. sshd
say "installing the sshd drop-in"
if ! grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /etc/ssh/sshd_config 2>/dev/null; then
    warn "/etc/ssh/sshd_config does not include sshd_config.d - adding it at the top"
    if [ "$DRY_RUN" -eq 0 ]; then
        cp /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak.$(date +%s)"
        printf 'Include /etc/ssh/sshd_config.d/*.conf\n\n' | cat - /etc/ssh/sshd_config \
            > /etc/ssh/sshd_config.new
        mv /etc/ssh/sshd_config.new /etc/ssh/sshd_config
        chmod 0644 /etc/ssh/sshd_config
    fi
fi
run install -d -m 0755 /etc/ssh/sshd_config.d
if [ "$DRY_RUN" -eq 0 ]; then
    install -m 0644 "$REPO/deploy/sshd/tunnelgate.conf" /etc/ssh/sshd_config.d/tunnelgate.conf
    # The shipped drop-in opens authorized_keys as the tunnel login account itself.
    # When the panel runs as a custom account (--run-as NAME) its 0700 data directory is
    # unreachable for tunnelgate, so sshd is told to read the key file through the helper
    # account instead. This lives in its own drop-in: sshd merges every Match block for
    # the same user, and deploy/sshd/tunnelgate.conf stays byte-identical to docs.
    if [ "$RUN_AS" = custom ] && [ "$KEY_READER" != tunnelgate ]; then
        cat >/etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf <<EOF
# Written by scripts/quick-install.sh for --run-as $RUN_USER.
# sshd reads authorized_keys through the panel account's own helper: the panel's
# $DATA_DIR is 0700 $KEY_READER, which the tunnel login account cannot traverse.
Match User tunnelgate
    AuthorizedKeysFile none
    AuthorizedKeysCommand /bin/cat "$AUTHORIZED_KEYS"
    AuthorizedKeysCommandUser $KEY_READER
EOF
        chmod 0644 /etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf
    else
        rm -f /etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf
    fi
    # sshd's own Port directive REPLACES the default 22, so a single 'Port $SSH_PORT'
    # would silently drop 22 - and with it the operator's own SSH session. Write both
    # explicit Port lines in their own drop-in so the tunnel account's Match block in
    # tunnelgate.conf stays byte-identical to the shipped file.
    if [ "$SSH_PORT" != "22" ]; then
        cat >/etc/ssh/sshd_config.d/10-tunnelgate-port.conf <<EOF
# Written by scripts/quick-install.sh. Routers dial SSH on port $SSH_PORT.
# Port 22 stays listed: a bare Port directive replaces the default 22, and dropping
# 22 would break the operator's own SSH logins.
Port 22
Port $SSH_PORT
EOF
        chmod 0644 /etc/ssh/sshd_config.d/10-tunnelgate-port.conf
    fi
    # sshd -t refuses to run without its privilege-separation directory, which ssh.service
    # normally creates at boot. On a host where sshd is not running yet, "Missing privilege
    # separation directory: /run/sshd" would abort the install for no real reason.
    install -d -m 0755 /run/sshd
    # Never reload a config that does not parse: a broken Match block locks the operator
    # out of the machine, and the symptom looks like a network fault, not a config fault.
    if ! sshd -t 2>/tmp/tg-sshd.err; then
        echo "sshd rejected the configuration, NOT reloading:" >&2
        cat /tmp/tg-sshd.err >&2
        echo "the drop-in is at /etc/ssh/sshd_config.d/tunnelgate.conf" >&2
        exit 1
    fi
    # Reload, then PROVE that :22 still answers. Both halves matter:
    #   - sshd -t passing does not mean the listener comes back. On some LXC images the
    #     first reload after a drop-in appears dies with "fatal: Cannot bind any address"
    #     and systemd has to restart the unit. Without a listener check the install would
    #     report success while new SSH logins are refused, which on a box the operator is
    #     reaching over SSH looks like a network fault, not an install step.
    #   - Escalating to restart is a last resort, not the default: a reload keeps every
    #     existing connection alive even on hosts where KillMode=stop-on-failure would
    #     tear down children on a restart. Only take it when :22 is actually gone.
    ssh_listening() {
        # Both 22 (the operator's own logins) and $SSH_PORT (what routers dial) must be
        # present: a reload that returns while one of them is gone is a failure.
        ss -ltn 2>/dev/null | grep -Eq '[:.]22[[:space:]]' || return 1
        ss -ltn 2>/dev/null | grep -Eq "[:.]${SSH_PORT}[[:space:]]" || return 1
    }
    wait_for_ssh() {
        attempt=0
        while [ "$attempt" -lt 10 ]; do
            ssh_listening && return 0
            attempt=$((attempt + 1))
            sleep 1
        done
        return 1
    }
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
    # On Debian 13 (and Ubuntu 24.04+) sshd is socket-activated: ssh.socket owns the
    # listening sockets and sshd gets its descriptors from systemd, ignoring the Port
    # lines in sshd_config. A second port therefore has to be added to the socket unit,
    # or it is never opened. Only do this when ssh.socket is really the active unit.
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
    if wait_for_ssh; then
        ok "sshd accepts the drop-in, was reloaded and :22 is listening (routers dial :$SSH_PORT)"
    elif systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null; then
        if wait_for_ssh; then
            ok "sshd accepts the drop-in; a reload lost the listener and a restart restored it"
        else
            warn "sshd -t accepts the drop-in, but nothing is listening on :$SSH_PORT after a restart."
            warn "  KEEP THIS SHELL OPEN - your session survives, new logins do not."
            warn "  Recover with: systemctl restart ssh"
            warn "  Then: journalctl -u ssh -n 50 --no-pager; sshd -T | grep -i permitlisten"
        fi
    else
        warn "could not reload or restart ssh/sshd."
        warn "  KEEP THIS SHELL OPEN. Check: systemctl status ssh; sshd -t"
    fi
fi
if [ "$SSH_PORT" != "22" ]; then
    warn "routers will dial SSH on $HOST:$SSH_PORT; sshd now listens on 22 AND $SSH_PORT"
    warn "  this script opened only $HTTP_PORT in ufw and cannot configure your edge:"
    warn "  make $SSH_PORT reachable from the fleet yourself (ufw allow $SSH_PORT/tcp,"
    warn "  a port-forward, or an edge TCP stream) before installing a router."
fi

# ---------------------------------------------------------------- 5. dirs + env
say "preparing directories and the environment file"
# The panel writes routes.conf with write-temp-then-rename, so it needs CREATE on the
# DIRECTORY. A root:root 0755 directory makes every monitor cycle fail with
# PermissionError while the panel keeps serving stale routes and looks healthy.
run install -d -m 0750 -o "$RUN_USER" -g "$RUN_GROUP" "$ROUTES_DIR"
run install -d -m 0755 -o "$RUN_USER" -g "$RUN_GROUP" /var/backups/tunnelgate
run install -d -m 0755 "$(dirname "$ENV_FILE")"
run install -d -m 0755 "$INSTALL_DIR"

if [ -f "$ENV_FILE" ]; then
    ok "$ENV_FILE already exists - leaving it alone"
    SECRET=$(grep -E '^TUNNELGATE_SECRET_KEY=' "$ENV_FILE" | cut -d= -f2- || true)
    ADMIN_PW=$(grep -E '^TUNNELGATE_ADMIN_PASSWORD=' "$ENV_FILE" | cut -d= -f2- || true)
    if ! grep -q '^TUNNELGATE_COOKIE_SECURE=' "$ENV_FILE"; then
        if [ "$DRY_RUN" -eq 0 ]; then
            printf '\nTUNNELGATE_COOKIE_SECURE=%s\n' "$COOKIE_SECURE" >>"$ENV_FILE"
        fi
        ok "added TUNNELGATE_COOKIE_SECURE=$COOKIE_SECURE"
    fi
else
    if [ -n "$ADMIN_PASSWORD" ]; then
        ADMIN_PW=$ADMIN_PASSWORD
    else
        ADMIN_PW=$(openssl rand -base64 24 | tr -d '/+=\n' | cut -c1-24)
        case "$ADMIN_PW" in
            *[0-9]*) ;;
            *) ADMIN_PW="${ADMIN_PW}7" ;;
        esac
    fi
    SECRET=$(openssl rand -base64 48 | tr -d '\n')
    if [ "$DRY_RUN" -eq 0 ]; then
        install -m 0600 /dev/null "$ENV_FILE"
        cat >"$ENV_FILE" <<ENVEOF
# TunnelGate - written by scripts/quick-install.sh on $(date -u '+%Y-%m-%dT%H:%M:%SZ').
# This script never overwrites an existing environment file: edit in place instead.
# Full reference: docs/INSTALL_SERVER.md section 5.
TUNNELGATE_ENV=production
TUNNELGATE_LOG_LEVEL=info

# --- panel ---------------------------------------------------------------
# PANEL_URL is what THIS host's nginx forwards to. Loopback on purpose: a public
# name here would make nginx dial out through your proxy and back, so every
# request would arrive twice and the redirects would fight the proxy.
TUNNELGATE_PANEL_URL=$PANEL_URL
# The name a BROWSER uses, i.e. what your proxy answers on. Every redirect the
# panel writes names it, and it is the address in the routers' install command.
TUNNELGATE_PANEL_HOST=$HOST
TUNNELGATE_PUBLIC_URL=$PUBLIC_URL
TUNNELGATE_SUBDOMAIN_SUFFIX=$HOST
TUNNELGATE_COOKIE_SECURE=$COOKIE_SECURE

# --- router addressing ---------------------------------------------------
# path: every router is <gateway>/<slug>/ - one name for the fleet, no wildcard
# DNS and no per-router certificate. That is the point of this install shape.
TUNNELGATE_ROUTE_MODE=path
# Whether this nginx serves PLAIN HTTP to your proxy (true) or terminates TLS
# itself (false, the panel default). It describes the hop nginx serves, NOT the
# scheme a browser uses: the browser gets https from your proxy, which is why
# TUNNELGATE_PUBLIC_URL above stays https. With this true, a gateway on its own
# name keeps its server block in the installer's vhost instead of in the file the
# panel regenerates - a listen port written into routes.conf would be lost on the
# next router change.
TUNNELGATE_PROXY_PLAIN_HTTP=true
ENVEOF
        # The router addressing block differs by layout, and the difference is the
        # whole point: it decides which vhost includes routes.conf and whether the
        # routers share the panel's origin. Written here, after the heredoc, so the
        # choice is made once in shell rather than twice in prose.
        if [ "$ROUTER_LAYOUT" = separate ]; then
            cat >>"$ENV_FILE" <<ENVEOF
# The routers' OWN name. It is a different origin from PANEL_HOST above, which is
# what stops a hostile router page from calling the panel API as the operator.
# routes.conf declares locations only and is included INSIDE this vhost's server
# block ($GATEWAY_VHOST_AVAILABLE), which is on the SAME plain port as the panel.
# One DNS record plus one extra name on your certificate - never a wildcard.
TUNNELGATE_GATEWAY_HOST=$GATEWAY_HOST
ENVEOF
        else
            cat >>"$ENV_FILE" <<ENVEOF
# Equal to PANEL_HOST, i.e. the MERGED layout (installed with
# --allow-shared-origin): routes.conf holds locations only and is included INSIDE
# the panel server block, which is what deploy/nginx/tunnelgate-behind-proxy.conf
# does. A path is not an origin boundary (docs/SECURITY.md 6.1): a hostile router
# page shares this origin and can act as the signed-in operator. Set this to a
# name of its own - plus one DNS record and one certificate name - to remove that.
TUNNELGATE_GATEWAY_HOST=$HOST
ENVEOF
        fi

        # Everything below is layout-independent, so it is one heredoc appended after the
        # branch above. It MUST stay inside a heredoc: an earlier revision closed the
        # heredoc before this block, which turned every one of these lines into a shell
        # assignment instead of a line in the environment file. The script still "worked"
        # (assignments do not fail), so the only symptom was a panel that started with
        # none of these settings and fell back to defaults - an authorized_keys path that
        # sshd never read and a tunnel port range nobody had opened.
        cat >>"$ENV_FILE" <<ENVEOF

# --- real client addresses ----------------------------------------------
# The only peer the panel sees is this host's nginx, which is loopback and is
# therefore trusted. Anything else falls back to the socket peer.
# Single quotes are deliberate: the value is a JSON list, and this file is read by
# systemd AND sourced by sh. Unquoted, sh tries to expand it as a glob and the
# installer dies mid-run; double-quoted, systemd leaves the inner quotes in and the
# panel fails to parse the list.
TUNNELGATE_TRUSTED_PROXIES='["127.0.0.1", "::1"]'
# How many proxies append X-Forwarded-For. This host's nginx is one of them and
# always appends. With 1 the address in the audit log and the login rate-limit
# bucket is the last entry nginx appended: the real client when --edge-proxy
# resolved it, otherwise YOUR PROXY's, which is unforgeable. Set 2 only once your
# edge appends the client address AND :$HTTP_PORT is reachable from that edge
# alone; otherwise a client can type any address it likes into the header and the
# panel believes it.
TUNNELGATE_FORWARDED_ALLOW_HOPS=$PROXY_HOPS

# --- storage ------------------------------------------------------------
TUNNELGATE_DB_URL=sqlite:///$DATA_DIR/tunnelgate.db
TUNNELGATE_DATA_DIR=$DATA_DIR

# --- ssh ----------------------------------------------------------------
# Doctor probes THIS address from the panel, so loopback is right when sshd shares
# the host. Routers are never handed it: a loopback value falls through to
# PUBLIC_URL's hostname, because a router dialling 127.0.0.1 would reach its own
# dropbear and the installer would refuse with "HOST KEY MISMATCH". If port 22 is
# NOT reachable at the public name (a proxy that only forwards 443, or a LAN-only
# fleet), set this to an address routers CAN reach - that is the one case where it
# must not stay 127.0.0.1. TUNNELGATE_SSH_PORT is the port routers dial; --ssh-port
# changed it here and sshd listens on 22 and that port.
TUNNELGATE_SSH_HOST=127.0.0.1
TUNNELGATE_SSH_PORT=$SSH_PORT
TUNNELGATE_SSH_USER=tunnelgate
TUNNELGATE_AUTHORIZED_KEYS_PATH=$AUTHORIZED_KEYS
# Empty: authorized_keys is re-read on the next authentication, so a new key
# works without a reload.
TUNNELGATE_SSHD_RELOAD_COMMAND=

# --- listen addresses ---------------------------------------------------
# Two addresses, two sockets, on purpose:
#   PANEL_BIND_ADDRESS  what uvicorn binds, i.e. what this host's nginx dials.
#   TUNNEL_BIND_ADDRESS what sshd binds for the router tunnels: it becomes the -R bind
#                       address the agent sends and every authorized_keys permitlisten=.
# Moving one does not move the other. Both default to loopback because there is nothing
# in front of the tunnel pool: sshd only honours a non-loopback -R bind with
# "GatewayPorts clientspecified" in the drop-in, and the port range would then need a
# firewall rule this installer does not add.
TUNNELGATE_PANEL_BIND_ADDRESS=$PANEL_BIND
TUNNELGATE_TUNNEL_BIND_ADDRESS=$TUNNEL_BIND

# --- ports --------------------------------------------------------------
TUNNELGATE_PORT=$PANEL_PORT
TUNNELGATE_PORT_MIN=20000
TUNNELGATE_PORT_MAX=25000
TUNNELGATE_CONSOLE_PORT_MIN=25001
TUNNELGATE_CONSOLE_PORT_MAX=30000
TUNNELGATE_CONSOLE_ENABLED=true

# --- proxy --------------------------------------------------------------
TUNNELGATE_PROXY_DRIVER=nginx
TUNNELGATE_PROXY_ROUTES_PATH=$ROUTES
# Empty on purpose: the panel unit sets NoNewPrivileges=yes, so the panel cannot
# signal the root nginx master. $SERVICE-nginx-reload.path does that, as root.
TUNNELGATE_PROXY_RELOAD_COMMAND=

# --- secrets ------------------------------------------------------------
# Generated once. Back these up separately: losing SECRET_KEY invalidates every
# stored console key; ADMIN_PASSWORD can be reset with "app.cli seed-admin".
TUNNELGATE_SECRET_KEY=$SECRET
TUNNELGATE_ADMIN_PASSWORD=$ADMIN_PW
ENVEOF
        chmod 0600 "$ENV_FILE"
        ok "wrote $ENV_FILE"
    else
        printf '  [dry-run] generate %s (mode 0600) with a fresh SECRET_KEY and admin password\n' "$ENV_FILE"
    fi
fi

# ---------------------------------------------------------------- 6. sources
say "installing the sources into $INSTALL_DIR"
if [ "$REPO" = "$INSTALL_DIR" ]; then
    ok "already running from $INSTALL_DIR"
else
    if [ "$DRY_RUN" -eq 0 ]; then
        # --delete keeps an upgrade honest. The exclusions are what the install owns or
        # rebuilds: a venv is not portable, node_modules is regenerated, data is not
        # source, .git is not deployed.
        rsync -a --delete \
            --exclude '.venv/' --exclude 'web/node_modules/' --exclude 'web/dist/' \
            --exclude 'data/' --exclude '.git/' --exclude '*.db' --exclude '*.db-wal' \
            --exclude '*.db-shm' --exclude '__pycache__/' --exclude '*.pyc' \
            "$REPO/" "$INSTALL_DIR/"
        ok "sources copied"
    fi
fi
run chown -R "$RUN_USER:$RUN_GROUP" "$INSTALL_DIR"

say "creating the virtualenv"
if [ -x "$INSTALL_DIR/.venv/bin/python" ]; then
    ok "virtualenv already exists"
elif [ "$DRY_RUN" -eq 0 ]; then
    python3 -m venv "$INSTALL_DIR/.venv"
    "$INSTALL_DIR/.venv/bin/pip" install --upgrade pip >/dev/null
    "$INSTALL_DIR/.venv/bin/pip" install -r "$INSTALL_DIR/requirements.txt" >/dev/null
    chown -R "$RUN_USER:$RUN_GROUP" "$INSTALL_DIR/.venv"
    ok "virtualenv ready"
fi

say "building the SPA"
if [ -f "$INSTALL_DIR/web/dist/index.html" ] && \
   [ -z "$(find "$INSTALL_DIR/web" \( -name node_modules -o -name dist \) -prune -o \
            -type f -newer "$INSTALL_DIR/web/dist/index.html" -print 2>/dev/null | head -n 1)" ]; then
    ok "web/dist is up to date"
elif [ "$DRY_RUN" -eq 1 ]; then
    printf '  [dry-run] build the SPA as tunnelgate in %s\n' "$INSTALL_DIR/web"
elif command -v npm >/dev/null 2>&1; then
    # As the service user: a foreign-owned node_modules or dist is a permission trap on
    # the next upgrade (npm ci refuses, and the panel cannot read what root wrote).
    if as_panel env HOME="$DATA_DIR" sh -c \
            "cd '$INSTALL_DIR/web' && npm ci --no-audit --no-fund >/dev/null 2>&1 && npm run build >/dev/null 2>&1"; then
        ok "SPA built into web/dist"
    else
        warn "the SPA build failed; run it by hand to see why:"
        warn "  cd $INSTALL_DIR/web && npm ci && npm run build"
    fi
    [ -f "$INSTALL_DIR/web/dist/index.html" ] || warn "no web/dist/index.html: the panel will serve the API and no UI"
fi

# ---------------------------------------------------------------- 7. database
# The panel owns its database: running these as the wrong account leaves a file the
# service user cannot write, and the first write fails at runtime.
panel_cli() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '  [dry-run] (as %s) app.cli %s\n' "$RUN_USER" "$*"
        return 0
    fi
    as_panel "$INSTALL_DIR/.venv/bin/python" -m app.cli "$@"
}

say "initialising the database"
if [ "$DRY_RUN" -eq 1 ]; then
    printf '  [dry-run] (as %s) init-db, then seed-admin, against sqlite://%s\n' "$RUN_USER" "$DATA_DIR/tunnelgate.db"
else
    set -a
    # shellcheck disable=SC1090
    . "$ENV_FILE"
    set +a
    cd "$INSTALL_DIR"
    panel_cli init-db || die "init-db failed (see the error above)"
    if [ -n "${ADMIN_PW:-}" ]; then
        panel_cli seed-admin --password "$ADMIN_PW" >/dev/null || die "seed-admin failed"
        ok "admin user seeded from TUNNELGATE_ADMIN_PASSWORD"
    else
        warn "no admin password available; run: $INSTALL_DIR/.venv/bin/python -m app.cli seed-admin"
    fi
fi

# ---------------------------------------------------------------- 8. systemd
say "installing the systemd units"
if [ "$DRY_RUN" -eq 0 ]; then
    # The shipped units hardcode /opt/tunnelgate, /etc/tunnelgate.env and the default
    # routes path. Rewriting them keeps one source of truth in deploy/systemd while
    # still allowing a second instance on the same host.
    render_service() {
        sed -e "s#/opt/tunnelgate#$SED_INSTALL#g" \
            -e "s#/etc/tunnelgate\.env#$SED_ENV#g" \
            -e "s#/var/lib/tunnelgate#$SED_DATA#g" \
            -e "s#/etc/nginx/tunnelgate/routes\.auth\.conf#$SED_AUTH_ROUTES#g" \
            -e "s#/etc/nginx/tunnelgate/routes\.conf#$SED_ROUTES#g" \
            -e "s#--port 8080#--port $PANEL_PORT#g" \
            -e "s#^User=tunnelgate\$#User=$SED_RUN_USER#" \
            -e "s#^Group=tunnelgate\$#Group=$SED_RUN_GROUP#" \
            "$1"
    }
    # --run-as root: the shipped unit's sandbox assumes an unprivileged account. On root
    # it stops protecting anything, and two directives actively misbehave:
    # ProtectHome=yes hides /root from the panel, and CapabilityBoundingSet= (empty) strips
    # even root's capabilities, so writes that rely on CAP_DAC_OVERRIDE fail with EPERM
    # while the UID still says root - a confusing failure inside somebody else's service.
    # The privileged-sandbox lines are therefore removed BY NAME (not the whole block: the
    # restart policy, timeouts and EnvironmentFile are unchanged), and a comment records
    # the trade so a later "why is this unit unlike the documented one" has an answer.
    render_root_unit() {
        render_service "$REPO/deploy/systemd/tunnelgate.service" \
            | sed -e '/^NoNewPrivileges=/d' \
                  -e '/^PrivateDevices=/d' \
                  -e '/^ProtectSystem=/d' \
                  -e '/^ProtectHome=/d' \
                  -e '/^ProtectKernel/d' \
                  -e '/^ProtectControlGroups=/d' \
                  -e '/^ProtectClock=/d' \
                  -e '/^ProtectHostname=/d' \
                  -e '/^ProtectProc=/d' \
                  -e '/^Restrict/d' \
                  -e '/^LockPersonality=/d' \
                  -e '/^MemoryDenyWriteExecute=/d' \
                  -e '/^SystemCall/d' \
                  -e '/^CapabilityBoundingSet=/d' \
                  -e '/^UMask=/d'
    }
    if [ "$RUN_AS" = root ]; then
        # The note goes at the TOP of the unit, where a reader looking at "why is this file
        # unlike the documented one" starts. printf '%s\n' prints one argument per line, so
        # the sentence mentioning the data directory is its own printf with the path
        # substituted - otherwise the path lands on a line of its own.
        {
            printf '%s\n' \
                '# INSTALLED WITH --run-as root: the sandbox directives from' \
                '# deploy/systemd/tunnelgate.service were removed because the panel runs as root' \
                '# and they protect nothing there. Restoring them means creating the tunnelgate'
            printf '# account, "chown -R tunnelgate:tunnelgate %s",\n' "$DATA_DIR"
            printf '%s\n' '# re-running the installer without --run-as root, or editing this unit by hand.'
            printf '\n'
            render_root_unit
        } >"/etc/systemd/system/$SERVICE.service"
    else
        render_service "$REPO/deploy/systemd/tunnelgate.service" >"/etc/systemd/system/$SERVICE.service"
    fi
    render_service "$REPO/deploy/systemd/tunnelgate-nginx-reload.service" \
        >"/etc/systemd/system/$SERVICE-nginx-reload.service"
    sed -e "s#Unit=tunnelgate-nginx-reload\.service#Unit=$SED_SERVICE-nginx-reload.service#" \
        -e "s#/etc/nginx/tunnelgate/routes\.auth\.conf#$SED_AUTH_ROUTES#g" \
        -e "s#/etc/nginx/tunnelgate/routes\.conf#$SED_ROUTES#g" \
        "$REPO/deploy/systemd/tunnelgate-nginx-reload.path" \
        >"/etc/systemd/system/$SERVICE-nginx-reload.path"
    chmod 0644 "/etc/systemd/system/$SERVICE.service" \
        "/etc/systemd/system/$SERVICE-nginx-reload.service" \
        "/etc/systemd/system/$SERVICE-nginx-reload.path"
    systemctl daemon-reload
    systemctl enable "$SERVICE" >/dev/null 2>&1 || true
    systemctl restart "$SERVICE"
    systemctl enable --now "$SERVICE-nginx-reload.path" >/dev/null 2>&1 || true
    # "systemctl restart" returns as soon as the unit is ACTIVE, so a panel that dies on
    # its first bind - the panel port already taken, a DATABASE_URL it cannot open - still
    # looks started here. A live test hit exactly that: the script printed "started,
    # listening on ..." and exited 0 while the service was in auto-restart, and the first
    # sign of trouble was a 404 from nginx three sections later. Ask the panel instead.
    attempt=0
    panel_ready=0
    while [ "$attempt" -lt 10 ]; do
        if curl -fsS -o /dev/null --max-time 2 "$PANEL_URL/api/v1/health" 2>/dev/null; then
            panel_ready=1
            break
        fi
        attempt=$((attempt + 1))
        sleep 1
    done
    if [ "$panel_ready" -eq 1 ]; then
        ok "$SERVICE started and answers on $PANEL_URL"
    else
        echo "the panel did not answer on $PANEL_URL within 10s:" >&2
        journalctl -u "$SERVICE" -n 20 --no-pager >&2 2>/dev/null || true
        die "the unit is installed but the panel is not serving.
       The usual cause is something already listening on :$PANEL_PORT (the preflight
       warning names it if so): pick another port with --panel-port N and run again.
       To look instead of reinstalling:
         systemctl status $SERVICE
         journalctl -u $SERVICE -n 50 --no-pager"
    fi
fi

# ---------------------------------------------------------------- 9. nginx
# Rewrites the panel vhost's one routes include line, reading the template on stdin.
#
# In the MERGED layout the line becomes the operator's routes path. In the SEPARATE
# layout the line becomes a comment, and that removal is the security fix, not a
# tidy-up: the gateway has a vhost of its own, and an include left in the panel vhost
# would keep every /<slug>/ reachable on the panel's own origin - the shared origin the
# second name exists to remove. Commented rather than deleted so the rendered file
# still says where the routers went.
#
# awk rather than sed on purpose. The replacement is three lines and contains "#" and
# "/", and inside a sed "s###" expression a bare & means "the whole match", so an
# unescaped operator value silently corrupts the vhost instead of failing. A line that
# no longer matches exits 3, so a future template edit stops the install here rather
# than shipping a panel vhost that quietly includes the routers again.
render_routes_include() {
    if [ "$ROUTER_LAYOUT" = separate ]; then
        replacement="    # Routers are on $GATEWAY_HOST, not on this name. Their vhost is
    # $GATEWAY_VHOST_AVAILABLE, and including this file HERE as
    # well would put every /<slug>/ back on the panel's own origin -
    # the origin sharing the second name exists to remove."
    else
        replacement="    include $ROUTES;"
    fi
    awk -v repl="$replacement" '
        index($0, "    include /etc/nginx/tunnelgate/routes.conf;") == 1 {
            count = split(repl, line, "\n")
            for (i = 1; i <= count; i++) print line[i]
            replaced = 1
            next
        }
        { print }
        END { exit replaced ? 0 : 3 }
    '
}

# Rewrites the realip marker in a vhost template, reading the template on stdin.
#
# With --edge-proxy the marker becomes set_real_ip_from lines plus real_ip_header and
# real_ip_recursive: nginx then resolves $remote_addr from X-Forwarded-For, trusting
# only the configured edge address(es), so the panel records the real client instead
# of the edge. Without it the marker stays a comment that says exactly what the audit
# log will record. Like render_routes_include, a missing marker exits 3 so a template
# edit stops the install instead of shipping an unreviewed vhost.
render_edge_proxy() {
    if [ -n "$EDGE_PROXY" ]; then
        replacement="    # Real client address: the edge proxy appends the client to X-Forwarded-For,
    # so trust that header only from the addresses below; \$remote_addr is then the
    # client before this nginx appends it again for the panel."
        _old_ifs=$IFS
        IFS=,
        for _addr in $EDGE_PROXY; do
            replacement="$replacement
    set_real_ip_from $_addr;"
        done
        IFS=$_old_ifs
        replacement="$replacement
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;"
    else
        replacement="    # No --edge-proxy was given: \$remote_addr stays this host's peer, so the
    # audit log records your proxy's address, shared by every client. If a proxy
    # in front of this one appends X-Forwarded-For, re-run with
    # --edge-proxy <that proxy's address> (or add these lines by hand):
    #   set_real_ip_from 192.0.2.10;
    #   real_ip_header X-Forwarded-For;
    #   real_ip_recursive on;"
    fi
    awk -v repl="$replacement" '
        index($0, "    #@@EDGE_PROXY_REALIP@@") == 1 {
            count = split(repl, line, "\n")
            for (i = 1; i <= count; i++) print line[i]
            replaced = 1
            next
        }
        { print }
        END { exit replaced ? 0 : 3 }
    '
}

say "installing the plain-HTTP vhost on :$HTTP_PORT"
if [ "$DRY_RUN" -eq 0 ]; then
    # Substitutions: the listen port, the panel upstream, the name the CSP names for
    # the console WebSocket, then the routes include line and the realip marker (see
    # above).
    if ! sed -e "s#listen 80 default_server;#listen $HTTP_PORT default_server;#" \
        -e "s#listen \[::\]:80 default_server;#listen [::]:$HTTP_PORT default_server;#" \
        -e "s#127\.0\.0\.1:8080#$SED_PANEL_DIAL:$PANEL_PORT#g" \
        -e "s#panel\.example\.com#$SED_HOST#g" \
        "$REPO/deploy/nginx/tunnelgate-behind-proxy.conf" | render_routes_include >"$VHOST_AVAILABLE"
    then
        rm -f "$VHOST_AVAILABLE"
        die "$REPO/deploy/nginx/tunnelgate-behind-proxy.conf no longer has the
       routes include line this installer rewrites. Refusing to install a panel
       vhost whose router locations were not resolved."
    fi
    if ! render_edge_proxy <"$VHOST_AVAILABLE" >"$VHOST_AVAILABLE.new"; then
        rm -f "$VHOST_AVAILABLE" "$VHOST_AVAILABLE.new"
        die "$REPO/deploy/nginx/tunnelgate-behind-proxy.conf no longer has the
       edge-proxy marker line this installer rewrites. Refusing to install a
       vhost whose realip settings were not resolved."
    fi
    mv "$VHOST_AVAILABLE.new" "$VHOST_AVAILABLE"
    chmod 0644 "$VHOST_AVAILABLE"
    ln -sf "$VHOST_AVAILABLE" "$VHOST_ENABLED"
    if [ "$ROUTER_LAYOUT" = separate ]; then
        # Same port as the panel vhost, on purpose: one listener, and the operator's
        # proxy routes both names to it. No default_server (the panel vhost owns the
        # default) and no map (that lives in the panel vhost's http context).
        sed -e "s#^    listen 80;\$#    listen $HTTP_PORT;#" \
            -e "s#^    listen \[::\]:80;\$#    listen [::]:$HTTP_PORT;#" \
            -e "s#server_name gateway\.example\.com;#server_name $SED_ROUTER_HOST;#" \
            -e "s#/etc/nginx/tunnelgate/routes\.conf#$SED_ROUTES#g" \
            "$REPO/deploy/nginx/tunnelgate-gateway-behind-proxy.conf" >"$GATEWAY_VHOST_AVAILABLE"
        if ! render_edge_proxy <"$GATEWAY_VHOST_AVAILABLE" >"$GATEWAY_VHOST_AVAILABLE.new"; then
            rm -f "$GATEWAY_VHOST_AVAILABLE" "$GATEWAY_VHOST_AVAILABLE.new"
            die "$REPO/deploy/nginx/tunnelgate-gateway-behind-proxy.conf no longer has
           the edge-proxy marker line this installer rewrites. Refusing to install
           a gateway vhost whose realip settings were not resolved."
        fi
        mv "$GATEWAY_VHOST_AVAILABLE.new" "$GATEWAY_VHOST_AVAILABLE"
        chmod 0644 "$GATEWAY_VHOST_AVAILABLE"
        ln -sf "$GATEWAY_VHOST_AVAILABLE" "$GATEWAY_VHOST_ENABLED"
    fi
    # nginx refuses to start when an include target is missing, so seed both generated
    # files before the first nginx -t. They belong to the panel's account: the write is
    # temp+rename inside a directory that account owns.
    for f in "$ROUTES" "$AUTH_ROUTES"; do
        if [ ! -f "$f" ]; then
            printf '# GENERATED by TunnelGate - DO NOT EDIT.\n' >"$f"
        fi
        chown tunnelgate:tunnelgate "$f" 2>/dev/null || true
        chmod 0640 "$f"
    done
    # The stock Debian vhost claims :80 as default_server, so it collides with the
    # listen line above when --port is 80. Moved aside (never deleted: it is a
    # distribution file), and moved straight back if nginx rejects the result, so a
    # failed install leaves the web server exactly as it found it.
    moved_default=""
    if [ -e /etc/nginx/sites-enabled/default ]; then
        moved_default=/etc/nginx/sites-available/default.disabled.$(date +%s)
        mv /etc/nginx/sites-enabled/default "$moved_default"
        ok "moved the stock nginx default vhost aside"
    fi
    if ! nginx -t 2>/tmp/tg-nginx.err; then
        echo "nginx rejected the configuration:" >&2
        cat /tmp/tg-nginx.err >&2
        echo "the vhost is at $VHOST_AVAILABLE" >&2
        if [ -n "$moved_default" ]; then
            mv "$moved_default" /etc/nginx/sites-enabled/default
            echo "restored /etc/nginx/sites-enabled/default" >&2
        fi
        exit 1
    fi
    # Reload, or start when it is not running. On a host where something else holds
    # :80 (a container, usually) nginx.service is failed while a stray master serves
    # traffic; a bare "systemctl reload" then prints "nginx.service is not active,
    # cannot reload" and the install stops with an unhelpful message.
    if systemctl is-active --quiet nginx; then
        systemctl reload nginx
        ok "nginx accepts the vhost and was reloaded"
    elif systemctl start nginx 2>/dev/null; then
        ok "nginx accepts the vhost and was started"
    else
        warn "nginx -t accepts the vhost, but nginx.service could not be started."
        warn "  Something else already owns :$HTTP_PORT (a container?). Point your"
        warn "  reverse proxy at that listener, or move it and run: systemctl start nginx"
    fi
fi

# ---------------------------------------------------------------- 10. firewall
say "firewall"
if [ "$SKIP_FIREWALL" -eq 1 ]; then
    warn "skipped (--skip-firewall). Open exactly one port yourself: $HTTP_PORT/tcp"
elif [ "$DRY_RUN" -eq 0 ] && command -v ufw >/dev/null 2>&1; then
    ufw allow "$HTTP_PORT"/tcp >/dev/null
    ufw --force enable >/dev/null
    # Deliberately NOT opened: 20000-25000 (LuCI tunnels) and 25001-30000 (console).
    # Both are sshd listeners on the tunnel bind address for the tunnel user, and with
    # the default that address is 127.0.0.1. Publishing them gives the internet direct,
    # unauthenticated access to every router's LuCI and every console port, which
    # bypasses the panel's authentication entirely.
    if [ "$TUNNEL_BIND_LOOPBACK" -eq 1 ]; then
        ok "ufw allows $HTTP_PORT/tcp only; the tunnel and console pools stay closed"
    else
        ok "ufw allows $HTTP_PORT/tcp"
        warn "--tunnel-bind $TUNNEL_BIND is NOT loopback, so the tunnel and console pools"
        warn "  are reachable from wherever sshd binds them and ufw does NOT block them:"
        warn "  ufw allow 20000:25000/tcp and ufw allow 25001:30000/tcp are YOUR call now,"
        warn "  and they publish every router's LuCI and every console port directly."
    fi
else
    warn "ufw is not installed, so no firewall rule was added."
    warn "Open $HTTP_PORT/tcp to your proxy and NOTHING ELSE. In particular do NOT open"
    warn "20000-25000 (tunnel pool) or 25001-30000 (console pool): both are sshd"
    warn "listeners, and exposing them bypasses the panel entirely."
fi
# Said in both branches, because it is true in both and it is the half an operator cannot
# do from this script: the sshd drop-in is installed verbatim with GatewayPorts no.
if [ "$TUNNEL_BIND_LOOPBACK" -eq 0 ]; then
    warn "--tunnel-bind $TUNNEL_BIND also needs the sshd drop-in changed, or sshd will"
    warn "  silently bind 127.0.0.1 and every router tunnel will land in the wrong place:"
    warn "  set 'GatewayPorts clientspecified' in /etc/ssh/sshd_config.d/tunnelgate.conf,"
    warn "  run 'sshd -t && systemctl reload ssh', and check with:"
    warn "  ss -ltnp | grep -E ':(2[0-9]{4})'"
fi

# ---------------------------------------------------------------- 11. verify
say "verifying"
if [ "$DRY_RUN" -eq 1 ]; then
    warn "dry run: nothing was started, so there is nothing to verify"
else
    health=http://127.0.0.1:$HTTP_PORT/api/v1/health
    attempt=0
    code=""
    while [ "$attempt" -lt 15 ]; do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$health" 2>/dev/null || true)
        [ "$code" = "200" ] && break
        attempt=$((attempt + 1))
        sleep 1
    done
    if [ "$code" = "200" ]; then
        ok "the panel answers through nginx: $health -> 200"
    else
        warn "no 200 from $health (last code: ${code:-none})"
        warn "  systemctl status $SERVICE"
        warn "  journalctl -u $SERVICE -n 50 --no-pager"
        warn "  tail -n 50 /var/log/nginx/error.log"
    fi
    cd "$INSTALL_DIR"
    panel_cli doctor 2>/dev/null | tail -n 8 || true
fi

# ---------------------------------------------------------------- 12. summary
# The two layouts need different words here, and the words are the point: the merged
# one has to say what a compromised router can DO, and the separate one has to say what
# keeps it that way plus the one thing the operator must do at the proxy. Assembled into
# variables so the rest of the summary stays one readable heredoc.
if [ "$ROUTER_LAYOUT" = separate ]; then
    SUMMARY_ROUTERS="$ROUTER_PUBLIC_URL/<slug>/   (own name: separate origin from the panel)"
    SUMMARY_SECURITY="  * Routers are published on $GATEWAY_HOST, a different origin from the panel, so a
    hostile or compromised router page cannot act as you: the session cookie is not
    sent to that name and its panel API calls are cross-origin 401s. Keep it that way.
    Do not add routes.conf to the panel vhost (this script removes that include for
    this reason), and do not aim the gateway name at the panel server block."
    SUMMARY_EDGE="
  This host now serves TWO names on one port. Your proxy needs a server block (or an
  SNI/host rule) for $GATEWAY_HOST as well, forwarding to the same address and port:
  one certificate with both names as SANs covers it - still no wildcard.
"
else
    SUMMARY_ROUTERS="$ROUTER_PUBLIC_URL/<slug>/   (the panel's OWN origin: merged layout)"
    SUMMARY_SECURITY="  * Routers share the panel's origin in this layout (path mode, one name), so a
    hostile or compromised router page can act as a signed-in operator AND read the
    other routers' LuCI through that same origin. Read docs/SECURITY.md 6.1 before
    adding routers you do not physically control. The way out is a name of their own:
    re-run with --gateway-host gate.example.com - one DNS record and one extra name
    on the certificate you already have (no wildcard) - or use scripts/setup-server.sh
    on this host with a wildcard certificate."
    SUMMARY_EDGE=""
fi
# The pool paragraph is only true while the tunnel listener is loopback, so it is
# assembled the same way the layout prose is: the summary must not claim a firewall
# guarantee the settings just removed.
if [ "$TUNNEL_BIND_LOOPBACK" -eq 1 ]; then
    SUMMARY_TUNNEL="  * The tunnel and console pools stay CLOSED. Confirm sshd honours the drop-in:
      ss -ltnp | grep -E ':(2[0-9]{4})'     # every socket must be bound to 127.0.0.1"
else
    SUMMARY_TUNNEL="  * The tunnel listeners bind $TUNNEL_BIND, NOT loopback, so the pools are exposed
    to every network that can reach this host and this installer added NO firewall
    rule for them. Before the first router connects you must:
      - set 'GatewayPorts clientspecified' in /etc/ssh/sshd_config.d/tunnelgate.conf
        (the shipped drop-in says 'GatewayPorts no', which makes sshd ignore the
        non-loopback bind address and listen on 127.0.0.1 instead), then
        'sshd -t && systemctl reload ssh';
      - decide who may reach 20000-25000 and 25001-30000, e.g.
        'ufw allow from <your network> to any port 20000:25000 proto tcp' - opening
        them to the world publishes every router's LuCI and every console port.
      ss -ltnp | grep -E ':(2[0-9]{4})'     # verify the bind address you asked for"
fi
if [ -n "$EDGE_PROXY" ]; then
    SUMMARY_REALIP="  * The audit log records the real client address: nginx trusts X-Forwarded-For only
    from $EDGE_PROXY (--edge-proxy) and resolves \$remote_addr before the panel sees it.
    Keep that list to your edge proxy - anything reaching :$HTTP_PORT from one of those
    addresses can claim any client address."
else
    SUMMARY_REALIP="  * The audit log records the address your proxy reports. With --proxy-hops 1 that is
    the proxy's own, which is unforgeable but shared by every client. If a proxy in
    front of this one appends X-Forwarded-For, re-run with --edge-proxy <its address>
    so the panel records the real client instead."
fi
cat <<SUMMARY

TunnelGate is installed on this host.

  through nginx (your proxy forwards here)   http://<this host>:$HTTP_PORT
  panel listens on                           $PANEL_BIND:$PANEL_PORT  (nginx dials $PANEL_DIAL)
  tunnel listeners bind                      $TUNNEL_BIND (sshd, ports 20000-30000)
  routers dial ssh at                        $HOST:$SSH_PORT  (from PUBLIC_URL; the environment
                                             file keeps ssh host at 127.0.0.1 for doctor's probe)
  public name                                $PUBLIC_URL
  routers                                    $SUMMARY_ROUTERS
  admin user                                 admin
  admin password                             $ENV_FILE -> TUNNELGATE_ADMIN_PASSWORD (mode 0600)
  environment                                $ENV_FILE
  data                                       $DATA_DIR
  routes                                     $ROUTES  (generated, never edit)
  services                                   $SERVICE.service, $SERVICE-nginx-reload.path
  logs                                       journalctl -u $SERVICE -f

NEXT: point your reverse proxy at http://<this host>:$HTTP_PORT

  It must forward the Host header AND pass the client address and the original
  scheme, or every audit row and rate limit names the proxy and the session cookie
  is not marked Secure:

      proxy_set_header Host              \$host;
      proxy_set_header X-Real-IP         \$remote_addr;
      proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto \$scheme;

  nginx on your edge:

      server {
          listen 443 ssl;
          http2 on;
          server_name $PUBLIC_AUTHORITY;
          ssl_certificate     /etc/letsencrypt/live/$HOST/fullchain.pem;
          ssl_certificate_key /etc/letsencrypt/live/$HOST/privkey.pem;
          client_max_body_size 64m;
          location / {
              proxy_pass http://<this host>:$HTTP_PORT;
              proxy_http_version 1.1;
              proxy_set_header Host              \$host;
              proxy_set_header X-Real-IP         \$remote_addr;
              proxy_set_header X-Forwarded-For   \$proxy_add_x_forwarded_for;
              proxy_set_header X-Forwarded-Proto \$scheme;
              proxy_set_header Upgrade           \$http_upgrade;
              proxy_set_header Connection        "upgrade";
              proxy_read_timeout 3600s;
              proxy_buffering off;
          }
      }

  Caddy on your edge:

      $PUBLIC_AUTHORITY {
          reverse_proxy http://<this host>:$HTTP_PORT
      }
$SUMMARY_EDGE

  Two things your edge must not do:
    * must not strip X-Forwarded-For. Without it the panel cannot record a client
      address, and every login shares one rate-limit bucket.
    * must not expose :$HTTP_PORT on this host to the internet. It speaks plain HTTP
      and has no client authentication of its own; your proxy is its only peer.

  Verify end to end once the edge is up:

      curl -fsS $PUBLIC_URL/api/v1/health

SECURITY NOTES
$SUMMARY_SECURITY
$SUMMARY_REALIP
$SUMMARY_TUNNEL
  * Routers dial ssh at $HOST:$SSH_PORT - the public name, which is right only if that
    port is reachable there. If your proxy forwards just 80/443, or the fleet is LAN-only,
    set the ssh host/port in $ENV_FILE to an address routers CAN reach (a LAN address is
    a perfectly good answer) and restart $SERVICE. A port other than 22 must also be
    opened at your edge (a TCP stream, a port-forward, or ufw allow $SSH_PORT/tcp);
    quick-install.sh cannot do that for you. Leaving the host loopback is not an option
    the panel silently works around: a router told to dial 127.0.0.1 reaches its OWN
    sshd and the install fails on the host-key pin with "HOST KEY MISMATCH".
  * Back up, separately and together: $DATA_DIR/tunnelgate.db,
    $DATA_DIR/.ssh/authorized_keys, and TUNNELGATE_SECRET_KEY from $ENV_FILE.
    Losing the secret key invalidates every stored console key.

SUMMARY
