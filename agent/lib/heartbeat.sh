#!/bin/sh
# TunnelGate - heartbeat sender (procd instance "heartbeat", runs every 60 s).
#
# Responsibilities
#   * POST metadata to the panel so a quiet tunnel still proves the router is alive;
#   * adopt the heartbeat_url the panel puts in its "desired" payload, so a panel that moved
#     does not orphan routers that are already installed;
#   * adopt the ssh endpoint the panel puts in desired.ssh (host, port, username, host key
#     fingerprint), so a router whose tunnel dials the old panel follows a move without a
#     re-install; the host key is verified against the fingerprint before anything changes;
#   * consume the console key registration delivered in the response: when the serial in
#     UCI is behind the serial shipped by the panel, rewrite the tunnelgate-console line in
#     /etc/dropbear/authorized_keys, bump the stored serial and report console_installed;
#   * report the router's own SSH (dropbear) host key fingerprint so the panel can pin it and
#     refuse a console dial before the key has ever been seen (no trust on first use);
#   * self-update when the panel advertises a newer agent in desired.agent_update: download the
#     tar.gz bundle, verify its checksum AND its usign (Ed25519) signature against the public
#     key pinned in UCI by the installer (agent_pubkey), then atomically replace the agent's own
#     scripts, never restarting the tunnel.
#
# TLS: the panel connection is verified unless tls_verify is exactly "0" (a self-signed panel
# certificate). Only that option adds -k / --no-check-certificate.
#
# The console key pair is created by the panel at bootstrap exchange (and backfilled on the
# next heartbeat for routers that predate that), so the installer cannot know the public half -
# this loop is the delivery channel.

CONFIG_FILE=${TG_CONFIG:-/etc/config/tunnelgate}
# The release file the capability check reads (overridable so a test can say "pretend 19.07").
OPENWRT_RELEASE_FILE=${TG_OPENWRT_RELEASE:-/etc/openwrt_release}
# The JSON reader is installed next to the other agent files; the installer writes
# its exact path into UCI (TG_LIB_DIR overrides it, for tests and odd layouts).
LIB_DIR=${TG_LIB_DIR:-}
CLIENT_VERSION="1.7"
DEFAULT_KEYS=${TG_KEYS:-/etc/dropbear/authorized_keys}
CONSOLE_MARK=tunnelgate-console
# rpcd ACL definitions whose top-level groups the LuCI session is granted (tests override).
RPCD_ACL_DIR=${TG_RPCD_ACL_DIR:-/usr/share/rpcd/acl.d}

# Private working directory for this run. It is created LAZILY (only when something is actually
# written) with umask 077 and mode 0700, and removed on exit and on SIGTERM.
#
# Why not "/tmp/tunnelgate-heartbeat-body.$$": that file carries the API token in clear, and the
# name is predictable, so any local user can pre-create it as a symlink to a file they can read -
# or to one root can overwrite - and win the race. This process runs as root every 60 seconds, so
# it is the perfect target for exactly that. The pid in the old name made the race easy, not safe.
TMP_DIR=""
TMP_BODY=""
RESPONSE=""

# The fetcher is probed once, for the same reason as in install.sh: stock OpenWrt has no curl,
# and its uclient-fetch has no --header before 24.10.
FETCHER=""
if command -v curl >/dev/null 2>&1; then
    FETCHER=curl
elif command -v wget >/dev/null 2>&1; then
    FETCHER=wget
fi

umask 077

# make_tmp_dir: create the private directory on first use. mktemp -d refuses a path that already
# exists, which is what closes the symlink race; 0700 means another user cannot even list it.
make_tmp_dir() {
    [ -n "$TMP_DIR" ] && return 0
    TMP_DIR=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/tunnelgate-hb.$$.XXXXXX" 2>/dev/null) || {
        TMP_DIR=""
        return 1
    }
    chmod 0700 "$TMP_DIR" 2>/dev/null
    TMP_BODY="$TMP_DIR/heartbeat.json"
    RESPONSE="$TMP_DIR/response.json"
}

# shellcheck disable=SC2329  # invoked from the traps below
cleanup() {
    if [ -n "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR" 2>/dev/null
    fi
    TMP_DIR=""
    TMP_BODY=""
    RESPONSE=""
}

# SIGTERM is how the init script stops this instance, so the exit path that removes the directory
# has to run on a signal too. Exit 143 = killed by SIGTERM, the conventional value.
# shellcheck disable=SC2329  # invoked from the traps below
on_signal() {
    cleanup
    trap - EXIT INT TERM
    exit 143
}

trap cleanup EXIT
trap on_signal INT TERM


log() {
    logger -t tunnelgate "$*" 2>/dev/null
    printf '[tunnelgate] %s\n' "$*" >&2
}

cfg_get() {
    _tg_value=""
    if command -v uci >/dev/null 2>&1; then
        _tg_value=$(uci -q get "tunnelgate.main.$1" 2>/dev/null)
    else
        _tg_value=$(sed -n "s/^[[:space:]]*option[[:space:]]*$1[[:space:]]*'\(.*\)'[[:space:]]*\$/\1/p" \
            "$CONFIG_FILE" 2>/dev/null | head -n 1)
    fi
    printf '%s' "$_tg_value"
}

# The JSON reader lives in one place: /usr/lib/tunnelgate/json.sh (installed by install.sh,
# same file as agent/lib/json.sh in the repo, which tests/test_installer.py exercises).
if [ -z "$LIB_DIR" ]; then
    LIB_DIR=/usr/lib/tunnelgate
    _cfg_lib=$(cfg_get json_lib)
    if [ -n "$_cfg_lib" ]; then
        LIB_DIR=$(dirname "$_cfg_lib")
    fi
fi

if [ -r "$LIB_DIR/json.sh" ]; then
    . "$LIB_DIR/json.sh"
else
    # Without the reader a console registration cannot be consumed; the heartbeat
    # itself still works, so this is a warning rather than a fatal error.
    log "warning: $LIB_DIR/json.sh is missing, console key registration disabled"
    json_get() { return 2; }
fi

# TLS policy for the panel connection (see docs/INSTALL_ROUTER.md).
#
# TG_TLS_VERIFY wins when the installer started this process; at runtime the UCI option the
# installer wrote is the source of truth, so 'uci set tunnelgate.main.tls_verify=0' plus
# '/etc/init.d/tunnelgate restart' changes the behaviour without re-installing.
#
# ONLY the exact string "0" disables verification: "1", "yes", "2", "false", "" and anything
# else mean VERIFY, because a value we do not understand must not downgrade the connection that
# carries the API token.
TLS_VERIFY=1
_tls_value=${TG_TLS_VERIFY:-}
if [ -z "$_tls_value" ]; then
    _tls_value=$(cfg_get tls_verify)
fi
if [ "$_tls_value" = "0" ]; then
    TLS_VERIFY=0
fi

# Same capability question as in install.sh, and the same honest answer: MEASURED for the
# 19.07 generation (uclient-fetch there accepts a self-signed certificate; a wrong hostname is
# still caught), NOT proven safe for every 21.02+ point release, and unparsable versions are
# treated as unverified rather than as modern. Returns 0 when the chain probably is not checked.
# Do NOT use it to refuse the heartbeat: the installer already refuses a fresh install on such a
# stack, and a router installed before that check must not silently lose its liveness signal.
# This process only NAGS, once per boot.
tls_stack_cannot_verify() {
    [ "$FETCHER" = "wget" ] || return 1 # curl links its own SSL and does validate
    _rel=""
    if [ -r "$OPENWRT_RELEASE_FILE" ]; then
        _rel=$(sed -n "s/^DISTRIB_RELEASE='\(.*\)'/\1/p" "$OPENWRT_RELEASE_FILE" | head -n 1)
    fi
    _major=${_rel%%.*}
    # "[0-9]*" also matches "19x" and the numeric test then returns 2, which reads as "safe".
    case "$_major" in
    "" | *[!0-9]*) return 0 ;;
    esac
    [ "$_major" -lt 21 ]
}

cfg_set() {
    if command -v uci >/dev/null 2>&1; then
        uci -q set "tunnelgate.main.$1=$2" && uci -q commit tunnelgate
        return $?
    fi
    # Fallback for a host without uci (test suite, or a stripped image): rewrite the option in
    # place so the serial really is persisted and the next heartbeat does not reinstall the same
    # console key forever.
    #
    # NO sed here. The value goes into a sed REPLACEMENT, where & means "the whole match",
    # \1 is a backreference and the delimiter (whatever it is) terminates the expression - so a
    # URL with a query string (&) or a value containing | or \ corrupted or broke the rewrite,
    # silently, on the one path that exists precisely for hosts where nothing else works. awk
    # takes the value as DATA, so nothing in it is special.
    [ -r "$CONFIG_FILE" ] || return 1
    _tmp="$CONFIG_FILE.tg-new.$$"
    TG_OPT_NAME=$1 TG_OPT_VALUE=$2 awk '
        BEGIN { name = ENVIRON["TG_OPT_NAME"]; value = ENVIRON["TG_OPT_VALUE"]; done = 0 }
        {
            # Match the option line by its second field, so a value that looks like an option is
            # not mistaken for one.
            if (!done && $1 == "option" && $2 == name) {
                printf "\toption %s \047%s\047\n", name, value
                done = 1
                next
            }
            print
        }
        END { if (!done) printf "\toption %s \047%s\047\n", name, value }
    ' "$CONFIG_FILE" >"$_tmp" 2>/dev/null || {
        rm -f "$_tmp"
        return 1
    }
    chmod 0600 "$_tmp" && mv "$_tmp" "$CONFIG_FILE"
}

# json_quote <value> -> JSON string literal (no jq on OpenWrt).
json_quote() {
    printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\n\r\t')"
}

# --- passwordless LuCI session ---------------------------------------------------------------
# The panel opens LuCI without a password by injecting the cookie of an rpcd session this
# agent minted over ubus. rpcd keeps sessions and their ACLs in memory, so a reboot drops them
# and the next heartbeat re-mints one. Nothing here may stop the heartbeat: a router without
# rpcd/LuCI still reports liveness, and the panel falls back to the operator's own cookies.
LUCI_SESSION=""
LUCI_SESSION_SEND=0

# luci_valid_hex32 <value>: session ids and tokens are 32 lowercase hex characters.
luci_valid_hex32() {
    printf '%s' "$1" | grep -Eqx '[0-9a-f]{32}'
}

# luci_ubus_call <object> <method> <json>: response lands in the private temp directory.
luci_ubus_call() {
    [ -n "$TMP_DIR" ] || return 1
    ubus -t 5 call "$1" "$2" "$3" >"$TMP_DIR/luci-ubus.json" 2>/dev/null
}

# luci_acl_groups: every top-level ACL group in the rpcd ACL directory, one per line, in file
# order and deduplicated. This has to be a character-level scan: a line regex also matches
# nested keys such as "description", "read", "write" and "file". Only strings followed by
# ":" at brace depth 1 are top-level keys; malformed names are skipped.
luci_acl_groups() {
    [ -d "$RPCD_ACL_DIR" ] || return 0
    set --
    for _luci_json in "$RPCD_ACL_DIR"/*.json; do
        [ -r "$_luci_json" ] || continue
        set -- "$@" "$_luci_json"
    done
    [ "$#" -gt 0 ] || return 0
    awk '
        function is_group(k) { return k ~ /^[A-Za-z0-9_.-]+$/ }
        BEGIN { depth = 0; in_str = 0; esc = 0; is_key = 0; pending = 0; key = "" }
        {
            line = $0
            n = length(line)
            for (i = 1; i <= n; i++) {
                c = substr(line, i, 1)
                if (in_str) {
                    if (esc) {
                        if (is_key) key = key c
                        esc = 0
                    } else if (c == "\\") {
                        esc = 1
                    } else if (c == "\"") {
                        in_str = 0
                        if (is_key) { is_key = 0; pending = 1 }
                    } else if (is_key) {
                        key = key c
                    }
                    continue
                }
                if (pending) {
                    if (c == " " || c == "\t" || c == "\r") continue
                    if (c == ":") {
                        if (key != "" && is_group(key) && !(key in seen)) {
                            seen[key] = 1
                            print key
                        }
                    }
                    key = ""
                    pending = 0
                }
                if (c == "\"") {
                    in_str = 1
                    if (depth == 1) { is_key = 1; key = "" }
                    else { is_key = 0 }
                } else if (c == "{") {
                    depth++
                } else if (c == "}") {
                    depth--
                }
            }
        }
    ' "$@"
}

# luci_random_token: 32 lowercase hex characters from the kernel UUID, or /dev/urandom.
luci_random_token() {
    _luci_rnd=""
    if [ -r /proc/sys/kernel/random/uuid ]; then
        _luci_rnd=$(tr -d '-' </proc/sys/kernel/random/uuid 2>/dev/null)
    fi
    if ! luci_valid_hex32 "$_luci_rnd"; then
        _luci_rnd=$(dd if=/dev/urandom bs=16 count=1 2>/dev/null |
            hexdump -v -e '/1 "%02x"' 2>/dev/null | tr -d ' \n')
    fi
    if ! luci_valid_hex32 "$_luci_rnd"; then
        _luci_rnd=$(md5sum /proc/sys/kernel/random/uuid 2>/dev/null | cut -d' ' -f1)
    fi
    printf '%s' "$_luci_rnd"
}

# ensure_luci_session: reuse the stored rpcd session while it is alive, otherwise mint one with
# the scopes LuCI needs. It decides what the heartbeat body reports:
#   LUCI_SESSION_SEND=1, LUCI_SESSION=<sid>  -> "luci_session":"<sid>"
#   LUCI_SESSION_SEND=1, LUCI_SESSION=""     -> "luci_session":"" (a stored session went bad;
#                                              the panel clears what it had and falls back to
#                                              the operator's own cookies)
#   LUCI_SESSION_SEND=0                       -> field omitted (no rpcd support, nothing stored)
# luci_cgi_io_missing: true when the stored rpcd session lacks any of the four cgi-io
# tuples LuCI's cgi-download, cgi-exec, cgi-upload and cgi-backup check. Only an explicit
# "access":false counts as missing; a failed ubus call leaves the session alone, as a
# broken rpcd is not something a grant fixes. Every tuple is checked so a partially
# granted session is completed too, and the grant itself is scoped to those tuples
# instead of rpcd's wildcard pair.
luci_cgi_io_missing() {
    _luci_probe_sid="$1"
    for _luci_op in download:read exec:read upload:write backup:read; do
        _luci_obj=${_luci_op%%:*}
        _luci_func=${_luci_op##*:}
        _luci_probe="{\"ubus_rpc_session\":\"$_luci_probe_sid\",\"scope\":\"cgi-io\",\"object\":\"$_luci_obj\",\"function\":\"$_luci_func\"}"
        if ! luci_ubus_call session access "$_luci_probe"; then
            return 1
        fi
        if grep -q '"access"[[:space:]]*:[[:space:]]*false' "$TMP_DIR/luci-ubus.json"; then
            return 0
        fi
    done
    return 1
}

ensure_luci_session() {
    LUCI_SESSION=""
    LUCI_SESSION_SEND=0
    [ -n "$TMP_DIR" ] || make_tmp_dir || return 0
    _luci_stored=$(cfg_get luci_sid)
    _luci_has_stored=0
    [ -n "$_luci_stored" ] && _luci_has_stored=1

    if ! command -v ubus >/dev/null 2>&1; then
        if [ "$_luci_has_stored" = "1" ]; then
            cfg_set luci_sid "" >/dev/null 2>&1
            LUCI_SESSION_SEND=1
        fi
        return 0
    fi

    # A stored sid is only reused when it has the right shape AND the live session still
    # carries a token: rpcd answers get for an unknown sid with an error, while an empty shell
    # session has an empty values object.
    if [ "$_luci_has_stored" = "1" ] && luci_valid_hex32 "$_luci_stored"; then
        if luci_ubus_call session get "{\"ubus_rpc_session\":\"$_luci_stored\"}"; then
            _luci_live_token=$(json_get values.token "$TMP_DIR/luci-ubus.json" 2>/dev/null)
            if [ -n "$_luci_live_token" ]; then
                # Agents up to 1.3 minted sessions without the cgi-io scope, and a live
                # session is never re-minted. Add the missing tuples in place, never a
                # wildcard: cgi-io also exposes upload and backup, which LuCI's graphs on
                # /cgi-bin/cgi-download and cgi-exec do not need.
                if luci_cgi_io_missing "$_luci_stored"; then
                    _luci_cgio='["download","read"],["exec","read"],["upload","write"],["backup","read"]'
                    _luci_grant="{\"ubus_rpc_session\":\"$_luci_stored\",\"scope\":\"cgi-io\",\"objects\":[$_luci_cgio]}"
                    luci_ubus_call session grant "$_luci_grant" ||
                        log "could not add the cgi-io scope to the luci session"
                fi
                LUCI_SESSION=$_luci_stored
                LUCI_SESSION_SEND=1
                return 0
            fi
        fi
    fi

    _luci_sid=""
    _luci_minted=0
    if luci_ubus_call session create '{"timeout":0}'; then
        _luci_sid=$(json_get ubus_rpc_session "$TMP_DIR/luci-ubus.json" 2>/dev/null)
        if luci_valid_hex32 "$_luci_sid"; then
            _luci_token=$(luci_random_token)
            if luci_valid_hex32 "$_luci_token"; then
                _luci_set="{\"ubus_rpc_session\":\"$_luci_sid\",\"values\":{\"token\":\"$_luci_token\",\"username\":\"root\"}}"
                if luci_ubus_call session set "$_luci_set"; then
                    _luci_ok=1
                    for _luci_scope in ubus uci file; do
                        _luci_wild='["*","*"]'
                        _luci_grant="{\"ubus_rpc_session\":\"$_luci_sid\",\"scope\":\"$_luci_scope\",\"objects\":[$_luci_wild]}"
                        if ! luci_ubus_call session grant "$_luci_grant"; then
                            _luci_ok=0
                        fi
                    done
                    if [ "$_luci_ok" = "1" ]; then
                        _luci_cgio='["download","read"],["exec","read"],["upload","write"],["backup","read"]'
                        _luci_grant="{\"ubus_rpc_session\":\"$_luci_sid\",\"scope\":\"cgi-io\",\"objects\":[$_luci_cgio]}"
                        if ! luci_ubus_call session grant "$_luci_grant"; then
                            _luci_ok=0
                        fi
                    fi
                    if [ "$_luci_ok" = "1" ]; then
                        luci_acl_groups >"$TMP_DIR/luci-groups" 2>/dev/null
                        _luci_objects=""
                        while IFS= read -r _luci_group; do
                            [ -n "$_luci_group" ] || continue
                            if [ -n "$_luci_objects" ]; then
                                _luci_objects="$_luci_objects,"
                            fi
                            _luci_objects="${_luci_objects}[\"$_luci_group\",\"read\"],[\"$_luci_group\",\"write\"]"
                        done <"$TMP_DIR/luci-groups"
                        if [ -n "$_luci_objects" ]; then
                            _luci_grant="{\"ubus_rpc_session\":\"$_luci_sid\",\"scope\":\"access-group\",\"objects\":[$_luci_objects]}"
                            if ! luci_ubus_call session grant "$_luci_grant"; then
                                _luci_ok=0
                            fi
                        fi
                    fi
                    if [ "$_luci_ok" = "1" ] && cfg_set luci_sid "$_luci_sid"; then
                        _luci_minted=1
                    fi
                fi
            fi
        fi
    fi

    if [ "$_luci_minted" = "1" ]; then
        LUCI_SESSION=$_luci_sid
        LUCI_SESSION_SEND=1
        log "luci session established"
        return 0
    fi

    # A stored session that cannot be validated or replaced is cleared, and the empty value
    # tells the panel to drop its copy so it falls back to normal cookies.
    if [ "$_luci_has_stored" = "1" ]; then
        cfg_set luci_sid "" >/dev/null 2>&1
        LUCI_SESSION_SEND=1
    fi
    return 0
}

# post <url> <token> <body-file> <output-file> -> HTTP status on stdout ("" when unreachable)
post() {
    _tg_url=$1
    _tg_token=$2
    _tg_body=$3
    _tg_out=$4

    rm -f "$_tg_out" 2>/dev/null

    case "$FETCHER" in
    curl)
        # -k only when tls_verify is exactly 0; there is no global switch.
        _tg_k=""
        if [ "$TLS_VERIFY" = "0" ]; then
            _tg_k="-k"
        fi
        # NO credential on the command line: -H and -u both expose the API token in
        # /proc/PID/cmdline to every local user, and this process starts again every 60 s. The
        # body already carries api_token, and the panel accepts it there (which is also the only
        # channel a pre-24.10 uclient-fetch has). Verified against the live panel with a
        # body-only POST.
        _tg_code=$(curl -q -sS ${_tg_k:+"$_tg_k"} -o "$_tg_out" -w '%{http_code}' --max-time 30 -X POST \
            -H "Content-Type: application/json" \
            --data-binary "@$_tg_body" \
            "$_tg_url" 2>/dev/null)
        case "$_tg_code" in
        000 | "") return 0 ;;
        *)
            printf '%s' "$_tg_code"
            return 0
            ;;
        esac
        ;;
    wget)
        _tg_err="$_tg_out.err.$$"
        _tg_ncc=""
        if [ "$TLS_VERIFY" = "0" ]; then
            _tg_ncc="--no-check-certificate"
        fi
        wget -O "$_tg_out" ${_tg_ncc:+"$_tg_ncc"} --post-file="$_tg_body" --timeout=30 "$_tg_url" 2>"$_tg_err"
        _tg_rc=$?
        _tg_code=$(sed -n \
            -e 's/.*HTTP error \([0-9][0-9][0-9]\).*/\1/p' \
            -e 's/.*awaiting response\.\.\. \([0-9][0-9][0-9]\).*/\1/p' \
            -e 's/.*ERROR \([0-9][0-9][0-9]\).*/\1/p' \
            "$_tg_err" 2>/dev/null | tail -n 1)
        rm -f "$_tg_err"
        if [ -n "$_tg_code" ]; then
            printf '%s' "$_tg_code"
            return 0
        fi
        [ "$_tg_rc" = "0" ] && printf '200'
        return 0
        ;;
    esac
    return 1
}

# The router's LAN address (br-lan), reported so the panel can show where the router
# lives on its own network. Not the address the panel observes the request coming from:
# behind NAT or an edge proxy that is a WAN address or the proxy's, never the LAN one.
detect_lan_ip() {
    _lan=""
    if command -v ip >/dev/null 2>&1; then
        _lan=$(ip -4 -o addr show dev br-lan 2>/dev/null | sed -n 's/.* inet \([0-9][0-9.]*\)\/.*/\1/p' | head -n 1)
        [ -n "$_lan" ] || _lan=$(ip -4 -o addr show scope global 2>/dev/null | sed -n 's/.* inet \([0-9][0-9.]*\)\/.*/\1/p' | head -n 1)
    fi
    if [ -z "$_lan" ] && command -v ubus >/dev/null 2>&1; then
        _lan=$(ubus call network.interface.lan status 2>/dev/null | sed -n 's/.*"address": "\([0-9][0-9.]*\)".*/\1/p' | head -n 1)
    fi
    printf '%s' "$_lan" | tr -cd '0-9.' | cut -c1-64
}

# dropbear_host_key_fingerprint -> "SHA256:..." of the router's SSH host key, empty when unknown.
# The panel's SSH client tries ed25519 before ecdsa or rsa, so the fingerprint of the first key
# file in that order is the key the panel will actually see. The panel pins the first value it
# receives and refuses to open the console while it has none.
# OpenWrt's dropbear stores its private host keys in dropbear's own binary format, which OpenSSH
# ssh-keygen refuses ("is not a public key file"), so the key is read with dropbearkey -y first;
# the ssh-keygen path stays as a fallback for an OpenSSH-format key file.
# dropbear only prints SHA256 fingerprints since 2022.82; older dropbear (OpenWrt 19.07, 21.02)
# prints md5. The public key line is stable in both, so the SHA256 is computed from its blob
# here (busybox has base64 and sha256sum). The raw hex-to-bytes conversion uses awk printf "%c"
# because OpenWrt has no xxd.
dropbear_host_key_fingerprint() {
    _hk_dir=${TG_DROPBEAR_DIR:-/etc/dropbear}
    for _hk_name in dropbear_ed25519_host_key dropbear_ecdsa_host_key dropbear_rsa_host_key; do
        _hk_file="$_hk_dir/$_hk_name"
        [ -r "$_hk_file" ] || continue
        _hk_fp=""
        _hk_pub=""
        if command -v dropbearkey >/dev/null 2>&1; then
            _hk_pub=$(dropbearkey -y -f "$_hk_file" 2>/dev/null | awk '/^(ssh-|ecdsa-)/ { print $2; exit }')
        fi
        if [ -n "$_hk_pub" ] && command -v base64 >/dev/null 2>&1 && command -v sha256sum >/dev/null 2>&1; then
            _hk_hex=$(printf '%s' "$_hk_pub" | base64 -d 2>/dev/null | sha256sum 2>/dev/null | awk '{ print $1 }')
            if [ "${#_hk_hex}" -eq 64 ]; then
                _hk_fp="SHA256:$(printf '%s' "$_hk_hex" | LC_ALL=C awk 'BEGIN { hex = "0123456789abcdef" }
                    {
                        line = tolower($0)
                        for (i = 1; i <= length(line); i += 2)
                            printf "%c", (index(hex, substr(line, i, 1)) - 1) * 16 + (index(hex, substr(line, i + 1, 1)) - 1)
                    }' | base64 2>/dev/null | tr -d '\n=')"
            fi
        fi
        if [ -z "$_hk_fp" ] && command -v dropbearkey >/dev/null 2>&1; then
            _hk_fp=$(dropbearkey -y -f "$_hk_file" 2>/dev/null | awk '/^Fingerprint:/ { print $2; exit }')
        fi
        case "$_hk_fp" in
        SHA256:*) printf '%s' "$_hk_fp"; return 0 ;;
        esac
        if command -v ssh-keygen >/dev/null 2>&1; then
            _hk_fp=$(ssh-keygen -lf "$_hk_file" 2>/dev/null | awk 'NR == 1 { print $2 }')
        fi
        case "$_hk_fp" in
        SHA256:*) printf '%s' "$_hk_fp"; return 0 ;;
        esac
    done
    return 0
}

# send_heartbeat [console_installed_flag] -> prints HTTP status
send_heartbeat() {
    _hostname=$(uname -n 2>/dev/null)
    _model=""
    [ -r /tmp/sysinfo/model ] && _model=$(head -n 1 /tmp/sysinfo/model)
    _openwrt=""
    if [ -r "$OPENWRT_RELEASE_FILE" ]; then
        _openwrt=$(sed -n "s/^DISTRIB_RELEASE='\(.*\)'/\1/p" "$OPENWRT_RELEASE_FILE" | head -n 1)
    fi
    _uptime=$(cut -d. -f1 /proc/uptime 2>/dev/null)
    [ -n "$_uptime" ] || _uptime=0
    _lan_ip=$(detect_lan_ip)
    # Nothing below can work without the private directory, and a credential must never be
    # written to a path this process did not create itself.
    make_tmp_dir || {
        log "cannot create a private temporary directory under ${TMPDIR:-/tmp}; refusing to write the API token to a predictable path"
        return 2
    }
    {
        printf '{"hostname":%s' "$(json_quote "$_hostname")"
        printf ',"model":%s' "$(json_quote "$_model")"
        printf ',"openwrt_version":%s' "$(json_quote "$_openwrt")"
        printf ',"uptime_seconds":%s' "$_uptime"
        [ -n "$_lan_ip" ] && printf ',"lan_ip":%s' "$(json_quote "$_lan_ip")"
        printf ',"client_version":%s' "$(json_quote "$CLIENT_VERSION")"
        [ "$1" = "1" ] && printf ',"console_installed":true'
        # The rpcd session the panel injects as LuCI's cookie (or "" to clear a stale one).
        if [ "${LUCI_SESSION_SEND:-0}" = "1" ]; then
            printf ',"luci_session":%s' "$(json_quote "$LUCI_SESSION")"
        fi
        # The router's own dropbear host key, so the panel can pin it before any console dial.
        if [ -n "$console_host_key_fingerprint" ]; then
            printf ',"console_host_key_fingerprint":%s' "$(json_quote "$console_host_key_fingerprint")"
        fi
        # The credential in the body: the only channel a pre-24.10 uclient-fetch can use.
        printf ',"api_token":%s' "$(json_quote "$api_token")"
        printf '}\n'
    } >"$TMP_BODY"

    post "$heartbeat_url" "$api_token" "$TMP_BODY" "$RESPONSE"
}

# verify_bundle_signature <bundle-file> <signature-b64> <pubkey-b64>
# Check the bundle's usign Ed25519 signature against the public key the installer pinned.
# Both values are base64 of the usign binary structs (public key 42 bytes,
# signature 74 bytes); usign(1) reads those two-line files and verifies in one call.
# Returns 0 when the signature verifies, 1 when it does not, 2 when usign is missing (or the
# scratch directory cannot be made) - the caller decides whether that is acceptable. Prints nothing.
verify_bundle_signature() {
    _vb_file=$1
    _vb_sig=$2
    _vb_pub=$3
    command -v usign >/dev/null 2>&1 || return 2
    _vb_dir=$(mktemp -d "${TMPDIR:-/tmp}/tunnelgate-usign.$$.XXXXXX" 2>/dev/null) || return 2
    chmod 0700 "$_vb_dir" 2>/dev/null
    printf 'untrusted comment: public key\n%s\n' "$_vb_pub" >"$_vb_dir/pub"
    printf 'untrusted comment: signed by key\n%s\n' "$_vb_sig" >"$_vb_dir/sig"
    if usign -V -q -m "$_vb_file" -p "$_vb_dir/pub" -x "$_vb_dir/sig" >/dev/null 2>&1; then
        rm -rf "$_vb_dir" 2>/dev/null
        return 0
    fi
    rm -rf "$_vb_dir" 2>/dev/null
    return 1
}

# self_update_agent <version> <url> <sha256> <signature>
# Download the deterministic tar.gz bundle the panel advertises, verify the archive checksum,
# the usign signature against the pinned agent_pubkey, and every per-file checksum, then
# atomically replace this agent's own scripts. The tunnel is
# deliberately left alone: /usr/bin/ssh-loop is replaced on disk and picked up on the next
# reconnect, and the procd heartbeat loop re-executes /usr/bin/tunnelgate-heartbeat every 60 s,
# so an upgrade never drops a live session. Any failure leaves the old files in place.
self_update_agent() {
    _su_version=$1
    _su_url=$2
    _su_sha=$3
    _su_sig=$4
    if [ "$_su_version" = "$CLIENT_VERSION" ]; then
        return 0
    fi
    if ! command -v sha256sum >/dev/null 2>&1; then
        log "agent update $CLIENT_VERSION -> $_su_version skipped: sha256sum is not installed"
        return 0
    fi
    _su_work="$TMP_DIR/agent-update"
    rm -rf "$_su_work" 2>/dev/null
    if ! mkdir -p "$_su_work/extract" 2>/dev/null; then
        log "agent update failed: cannot create $_su_work"
        return 0
    fi
    _su_body="$_su_work/request.json"
    printf '{"api_token":%s}\n' "$(json_quote "$api_token")" >"$_su_body"
    _su_code=$(post "$_su_url" "$api_token" "$_su_body" "$_su_work/bundle.tgz")
    case "$_su_code" in
    2??) ;;
    "") log "agent update failed: no HTTP status downloading $_su_url"; return 0 ;;
    *) log "agent update failed: HTTP $_su_code downloading $_su_url"; return 0 ;;
    esac
    _su_actual=$(sha256sum "$_su_work/bundle.tgz" 2>/dev/null | awk '{print $1}')
    if [ "$_su_actual" != "$_su_sha" ]; then
        log "agent update failed: bundle checksum mismatch (expected $_su_sha, got $_su_actual)"
        return 0
    fi
    if [ -z "$_su_sig" ]; then
        log "agent update failed: the panel did not sign the bundle"
        return 0
    fi
    _su_pub=$(cfg_get agent_pubkey)
    if [ -z "$_su_pub" ]; then
        log "agent update failed: no agent_pubkey pinned in UCI (reinstall the agent to pin the signing key)"
        return 0
    fi
    _su_sig_rc=0
    verify_bundle_signature "$_su_work/bundle.tgz" "$_su_sig" "$_su_pub" || _su_sig_rc=$?
    if [ "$_su_sig_rc" = "2" ]; then
        log "agent update failed: bundle signature could not be verified (usign is not installed)"
        return 0
    fi
    if [ "$_su_sig_rc" != "0" ]; then
        log "agent update failed: bundle signature does not match the pinned agent key"
        return 0
    fi
    if ! tar -tzf "$_su_work/bundle.tgz" >"$_su_work/entries" 2>/dev/null; then
        log "agent update failed: bundle is not a readable tar.gz"
        return 0
    fi
    while IFS= read -r _su_entry; do
        case "$_su_entry" in
        VERSION | SHA256SUMS | json.sh | ssh-loop | tunnelgate-heartbeat | tunnelgate-uninstall | tunnelgate.init) ;;
        *) log "agent update failed: unexpected archive member '$_su_entry'"; return 0 ;;
        esac
    done <"$_su_work/entries"
    if ! tar -xzf "$_su_work/bundle.tgz" -C "$_su_work/extract" 2>/dev/null; then
        log "agent update failed: cannot extract bundle"
        return 0
    fi
    _su_new_version=$(tr -d '\r\n' <"$_su_work/extract/VERSION" 2>/dev/null)
    if [ "$_su_new_version" != "$_su_version" ]; then
        log "agent update failed: bundle version '$_su_new_version' != advertised '$_su_version'"
        return 0
    fi
    if ! (cd "$_su_work/extract" && sha256sum -c SHA256SUMS >/dev/null 2>&1); then
        log "agent update failed: per-file checksum verification failed"
        return 0
    fi
    _su_loop=${TG_LOOP_BIN:-/usr/bin/ssh-loop}
    _su_hb=${TG_HB_BIN:-/usr/bin/tunnelgate-heartbeat}
    _su_uninstall=${TG_UNINSTALL_BIN:-/usr/bin/tunnelgate-uninstall}
    _su_init=${TG_INITD:-/etc/init.d/tunnelgate}
    _su_install_one() {
        _su_src=$1
        _su_dest=$2
        _su_tmp="$_su_dest.tg-new.$$"
        cp "$_su_src" "$_su_tmp" 2>/dev/null || return 1
        chmod 0755 "$_su_tmp" 2>/dev/null || { rm -f "$_su_tmp"; return 1; }
        mv "$_su_tmp" "$_su_dest" 2>/dev/null || { rm -f "$_su_tmp"; return 1; }
        return 0
    }
    _su_failed=0
    _su_install_one "$_su_work/extract/json.sh" "$LIB_DIR/json.sh" || _su_failed=1
    _su_install_one "$_su_work/extract/ssh-loop" "$_su_loop" || _su_failed=1
    _su_install_one "$_su_work/extract/tunnelgate-uninstall" "$_su_uninstall" || _su_failed=1
    _su_install_one "$_su_work/extract/tunnelgate.init" "$_su_init" || _su_failed=1
    # The heartbeat last: replacing the file does not disturb the script already running, and
    # the procd loop picks the new bytes up on its next 60 s iteration.
    _su_install_one "$_su_work/extract/tunnelgate-heartbeat" "$_su_hb" || _su_failed=1
    if [ "$_su_failed" = "1" ]; then
        log "agent update $CLIENT_VERSION -> $_su_version incomplete: one or more files could not be replaced"
        return 0
    fi
    if cfg_set client_version "$_su_version"; then
        log "agent updated $CLIENT_VERSION -> $_su_version (tunnel not restarted)"
    else
        log "agent files updated to $_su_version but UCI client_version could not be persisted"
    fi
    return 0
}

# ssh_host_key_pin <host> <port> <fingerprint-before-hash> -> 0 when the host answered with
# exactly the key the panel named and known_hosts now pins it. Never accepts a key that merely
# contains the wanted fingerprint, and never reports an unreachable host as a mismatch.
ssh_host_key_pin() {
    _kh_host=$1
    _kh_port=$2
    _kh_want=$3
    if ! command -v ssh-keyscan >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
        log "desired ssh endpoint $_kh_host:$_kh_port not verified: ssh-keyscan or ssh-keygen is missing"
        return 1
    fi
    _kh_known=$(cfg_get known_hosts_path)
    [ -n "$_kh_known" ] || _kh_known=${TG_KNOWN_HOSTS:-/root/.ssh/known_hosts}
    _kh_scan="$TMP_DIR/keyscan"
    _kh_pool=""
    _kh_reachable=0
    for _kh_t in ed25519 rsa ecdsa; do
        if ssh-keyscan -T 10 -p "$_kh_port" -t "$_kh_t" "$_kh_host" >"$_kh_scan" 2>/dev/null &&
            [ -s "$_kh_scan" ]; then
            _kh_reachable=1
            _kh_pool=$(
                while IFS= read -r _kh_cand; do
                    case "$_kh_cand" in
                    "" | "#"*) continue ;;
                    esac
                    _kh_fp=$(printf '%s\n' "$_kh_cand" | ssh-keygen -lf - 2>/dev/null | awk 'NR == 1 { print $2 }')
                    if [ "$_kh_fp" = "$_kh_want" ]; then
                        printf '%s\n' "$_kh_cand"
                    fi
                done <"$_kh_scan"
            )
            if [ -n "$_kh_pool" ]; then
                break
            fi
        fi
    done
    rm -f "$_kh_scan"
    if [ -z "$_kh_pool" ]; then
        if [ "$_kh_reachable" = "1" ]; then
            log "desired ssh endpoint $_kh_host:$_kh_port answered with a host key that does not match $_kh_want"
        else
            log "desired ssh endpoint $_kh_host:$_kh_port is unreachable: ssh-keyscan got no answer at all"
        fi
        return 1
    fi
    _kh_dir=$(dirname "$_kh_known")
    mkdir -p "$_kh_dir" 2>/dev/null
    chmod 0700 "$_kh_dir" 2>/dev/null
    [ -f "$_kh_known" ] || : >"$_kh_known" 2>/dev/null
    chmod 0600 "$_kh_known" 2>/dev/null
    _kh_hostpat=$_kh_host
    [ "$_kh_port" = "22" ] || _kh_hostpat="[$_kh_host]:$_kh_port"
    _kh_tmp="$_kh_known.tg-new.$$"
    grep -vF "$_kh_hostpat " "$_kh_known" >"$_kh_tmp" 2>/dev/null || : >"$_kh_tmp"
    printf '%s\n' "$_kh_pool" >>"$_kh_tmp" || {
        rm -f "$_kh_tmp"
        return 1
    }
    chmod 0600 "$_kh_tmp" 2>/dev/null
    if ! mv "$_kh_tmp" "$_kh_known" 2>/dev/null; then
        rm -f "$_kh_tmp"
        return 1
    fi
    return 0
}

# restart_ssh_loop signals the running loop so it re-reads UCI and dials the new endpoint.
# procd respawns it (the loop traps SIGTERM and kills its own ssh child). The pidfile is what
# the init script asks procd to write; pidof and /proc are fallbacks for a procd that did not.
restart_ssh_loop() {
    _rl_pid=""
    _rl_pidfile=${TG_LOOP_PIDFILE:-/var/run/tunnelgate.pid}
    if [ -r "$_rl_pidfile" ]; then
        _rl_pid=$(tr -cd '0-9' <"$_rl_pidfile" 2>/dev/null)
    fi
    if [ -z "$_rl_pid" ] && command -v pidof >/dev/null 2>&1; then
        _rl_pid=$(pidof ssh-loop 2>/dev/null | awk '{ print $1 }')
    fi
    if [ -n "$_rl_pid" ] && kill -TERM "$_rl_pid" 2>/dev/null; then
        log "tunnel reconnect requested: signalled ssh-loop pid $_rl_pid"
    else
        log "tunnel reconnect pending: no running ssh-loop to signal; it will read the new endpoint on its next start"
    fi
    return 0
}

# adopt_ssh_endpoint: follow desired.ssh when it names a different ssh endpoint. The endpoint
# is only written after the host's key has been verified against the panel's fingerprint; a
# wrong key, an unreachable host or a missing fingerprint leaves the stored config untouched.
adopt_ssh_endpoint() {
    _ae_host=$(json_get desired.ssh.host "$RESPONSE")
    [ -n "$_ae_host" ] || return 0
    _ae_port=$(json_get desired.ssh.port "$RESPONSE")
    _ae_user=$(json_get desired.ssh.username "$RESPONSE")
    _ae_fp=$(json_get desired.ssh.host_key_fingerprint "$RESPONSE")
    case "$_ae_host" in
    -* | *[!A-Za-z0-9._:%-]*)
        log "ignoring desired ssh host: not a host name or address"
        return 0
        ;;
    esac
    case "$_ae_port" in
    "" | *[!0-9]*)
        log "ignoring desired ssh endpoint: port is not a number"
        return 0
        ;;
    esac
    if [ "$_ae_port" -lt 1 ] || [ "$_ae_port" -gt 65535 ]; then
        log "ignoring desired ssh endpoint: port out of range"
        return 0
    fi
    [ -n "$_ae_user" ] || _ae_user=root
    case "$_ae_user" in
    -* | *[!A-Za-z0-9._-]*)
        log "ignoring desired ssh endpoint: invalid user name"
        return 0
        ;;
    esac
    case "$_ae_fp" in
    "")
        log "panel moved the ssh endpoint to $_ae_user@$_ae_host:$_ae_port but named no host key fingerprint; refusing to move the tunnel"
        return 0
        ;;
    SHA256:*) ;;
    *)
        log "ignoring desired ssh host key fingerprint: not a SHA256 fingerprint"
        return 0
        ;;
    esac
    case "$_ae_fp" in
    *[!A-Za-z0-9+/=:]*)
        log "ignoring desired ssh host key fingerprint: contains unexpected characters"
        return 0
        ;;
    esac
    _ae_cur_host=$(cfg_get ssh_host)
    _ae_cur_port=$(cfg_get ssh_port)
    _ae_cur_user=$(cfg_get ssh_user)
    [ -n "$_ae_cur_port" ] || _ae_cur_port=22
    [ -n "$_ae_cur_user" ] || _ae_cur_user=root
    if [ "$_ae_host" = "$_ae_cur_host" ] && [ "$_ae_port" = "$_ae_cur_port" ] &&
        [ "$_ae_user" = "$_ae_cur_user" ]; then
        return 0
    fi
    if ! ssh_host_key_pin "$_ae_host" "$_ae_port" "$_ae_fp"; then
        log "panel moved the ssh endpoint to $_ae_user@$_ae_host:$_ae_port but its host key could not be verified; keeping the stored endpoint"
        return 0
    fi
    if cfg_set ssh_host "$_ae_host" && cfg_set ssh_port "$_ae_port" && cfg_set ssh_user "$_ae_user"; then
        log "panel moved: ssh endpoint updated to $_ae_user@$_ae_host:$_ae_port"
        restart_ssh_loop
    else
        log "panel moved the ssh endpoint to $_ae_user@$_ae_host:$_ae_port but UCI could not be updated"
    fi
    return 0
}

heartbeat_url=$(cfg_get heartbeat_url)
api_token=$(cfg_get api_token)
console_enabled=$(cfg_get console_enabled)
console_host_key_fingerprint=$(dropbear_host_key_fingerprint)
keys_path=$(cfg_get console_authorized_keys_path)
[ -n "$keys_path" ] || keys_path=$DEFAULT_KEYS

if [ -z "$heartbeat_url" ] || [ -z "$api_token" ]; then
    log "heartbeat disabled: heartbeat_url or api_token missing in $CONFIG_FILE"
    exit 0
fi

if [ -z "$FETCHER" ]; then
    log "heartbeat disabled: neither curl nor wget is installed, so $heartbeat_url cannot be reached"
    exit 0
fi

# One warning per boot, not one per minute: this process is restarted every 60 s and a warning
# that shouts every minute is a warning nobody reads.
if [ "$TLS_VERIFY" = "0" ]; then
    # The marker file is EMPTY and its name is the whole message: it carries no URL, no token and
    # nothing else that would be worth keeping private, which is why these two stay in /tmp while
    # everything that held a credential moved into the private directory.
    _tls_warned=${TG_TLS_WARN_FILE:-/tmp/.tunnelgate-tls-warning}
    if [ ! -e "$_tls_warned" ]; then
        log "WARNING: TLS certificate verification is OFF for $heartbeat_url (tunnelgate.main.tls_verify=0). Anyone who can answer for that host receives the API token. Restore it with: uci set tunnelgate.main.tls_verify=1 && uci commit tunnelgate && /etc/init.d/tunnelgate restart"
        : >"$_tls_warned" 2>/dev/null
    fi
fi

# The 19.07-generation nag. Separate marker file from the tls_verify=0 warning: they describe
# different situations and one must not suppress the other.
if [ "$TLS_VERIFY" = "1" ] && tls_stack_cannot_verify; then
    _cap_warned=${TG_TLS_CAP_WARN_FILE:-/tmp/.tunnelgate-tls-capability-warning}
    if [ ! -e "$_cap_warned" ]; then
        log "WARNING: this router's OpenWrt release cannot check a certificate chain (measured on the 19.07 generation: such a fetcher accepts a self-signed certificate), so the panel at $heartbeat_url is not authenticated even though tls_verify=1. The API token is only as safe as the path to the panel. OpenWrt 21.02 or newer verifies a chain; if the panel uses a self-signed certificate, turn the check off in Settings > Agent endpoint so the acknowledgement is recorded"
        : >"$_cap_warned" 2>/dev/null
    fi
fi

# Create the directory in THIS shell, not inside send_heartbeat: that runs in a $(...) subshell,
# so a directory created only there would leave RESPONSE empty in the parent and every
# json_get "$RESPONSE" below would read nothing. make_tmp_dir is idempotent, so the guard inside
# send_heartbeat still covers a direct call.
if ! make_tmp_dir; then
    log "cannot create a private temporary directory under ${TMPDIR:-/tmp}; refusing to write the API token to a predictable path"
    exit 1
fi

ensure_luci_session

http_code=$(send_heartbeat 0)
case "$http_code" in
2??) ;;
"") log "heartbeat failed: no HTTP status (DNS, TLS or network problem)"; exit 0 ;;
*) log "heartbeat failed: HTTP $http_code"; exit 0 ;;
esac

# --- desired state ------------------------------------------------------------------------
# The panel can move (new hostname, TLS terminating in front, another port). An installed
# router cannot be re-installed from here, so the heartbeat response carries the address it
# should use from now on; adopting it is what keeps a fleet alive across a panel move.
desired_url=$(json_get desired.heartbeat_url "$RESPONSE")
if [ -n "$desired_url" ] && [ "$desired_url" != "$heartbeat_url" ]; then
    case "$desired_url" in
    http://* | https://*)
        if cfg_set heartbeat_url "$desired_url"; then
            log "panel moved: heartbeat_url updated to $desired_url"
        else
            log "panel moved to $desired_url but UCI could not be updated"
        fi
        ;;
    *) log "ignoring desired heartbeat_url '$desired_url': not an http(s) URL" ;;
    esac
fi

# --- agent self-update --------------------------------------------------------------------
# The panel advertises desired.agent_update while this router runs an older agent. The bundle
# is fetched with the same API token as this heartbeat; an invalid URL or checksum leaves the
# installed agent untouched.
desired_agent_version=$(json_get desired.agent_update.version "$RESPONSE")
desired_agent_url=$(json_get desired.agent_update.url "$RESPONSE")
desired_agent_sha=$(json_get desired.agent_update.sha256 "$RESPONSE")
desired_agent_sig=$(json_get desired.agent_update.signature "$RESPONSE")
if [ -n "$desired_agent_version" ] && [ -n "$desired_agent_url" ] && [ -n "$desired_agent_sha" ]; then
    case "$desired_agent_url" in
    http://* | https://*)
        self_update_agent "$desired_agent_version" "$desired_agent_url" "$desired_agent_sha" "$desired_agent_sig"
        ;;
    *) log "ignoring desired agent_update URL '$desired_agent_url': not an http(s) URL" ;;
    esac
fi

# --- ssh endpoint -------------------------------------------------------------------------
# The tunnel endpoint the router dials is adopted here, after self-update has put any new
# ssh-loop bytes on disk and before the console flow (which may exit early). The endpoint
# only changes once the host key matches the panel's fingerprint (adopt_ssh_endpoint).
adopt_ssh_endpoint

# --- console key registration -------------------------------------------------------------
# Only when the panel enabled the console for this router; otherwise this is a no-op.
[ "$console_enabled" = "1" ] || exit 0

new_serial=$(json_get console.serial "$RESPONSE")
[ -n "$new_serial" ] || exit 0
[ "$new_serial" -gt 0 ] 2>/dev/null || exit 0
stored_serial=$(cfg_get console_serial)
[ -n "$stored_serial" ] || stored_serial=0
if ! [ "$new_serial" -gt "$stored_serial" ] 2>/dev/null; then
    exit 0
fi

public_key=$(json_get console.public_key "$RESPONSE")
if [ -z "$public_key" ]; then
    log "console registration serial=$new_serial carries no public key, ignoring"
    exit 0
fi
console_user=$(json_get console.user "$RESPONSE")
[ -n "$console_user" ] || console_user=root
# console.allowed_from is still sent by the panel, and is deliberately not read: dropbear
# cannot express it (see the from= note on the line below), so honouring it is impossible and
# silently pretending otherwise is worse than saying so here.
# The panel always sends /etc/dropbear/authorized_keys, which dropbear only reads for root. A
# NON-root console account needs its own ~/.ssh/authorized_keys, so that file wins over the one
# in the response whenever UCI names a non-root user: the installer decided this at install time
# and wrote the effective path into UCI, and the panel's constant must not undo it.
reg_keys_path=$(cfg_get console_authorized_keys_path)
if [ -z "$reg_keys_path" ]; then
    reg_keys_path=$(json_get console.authorized_keys_path "$RESPONSE")
fi
[ -n "$reg_keys_path" ] || reg_keys_path=$keys_path

key_type=$(printf '%s' "$public_key" | awk '{print $1}')
key_body=$(printf '%s' "$public_key" | awk '{print $2}')
if [ -z "$key_body" ]; then
    log "console registration serial=$new_serial carries a malformed public key, ignoring"
    exit 0
fi
[ -n "$key_type" ] || key_type=ssh-ed25519

# The pty restriction is intentionally absent: an interactive shell is the whole point of
# this key. Port/agent/X11 forwarding stay denied.
#
# There is deliberately NO from="..." here, even though the panel sends an allowed_from value
# and older releases wrote it. dropbear does not implement the from= authorized_keys option at
# all (its svr-authpubkeyoptions.c handles no-pty, restrict, command=, permitopen, permitlisten,
# environment=, no-port-forwarding, no-agent-forwarding and no-X11-forwarding - nothing else),
# and an unknown option makes it DISCARD THE WHOLE LINE with "Bad public key options". The
# router then rejects the panel's console key, and because the panel has already recorded the
# key as installed the operator sees a console that never opens. Measured on dropbear
# (OpenWrt 25.x): the same line with from= fails paramiko auth, the same line without it opens
# a shell.
#
# Dropping it costs nothing in defence: the panel dials the router's console listener on the
# router's own loopback (the SSH reverse forward terminates there), so the peer address is
# already 127.0.0.1 and cannot be spoofed from off the device.
line="no-port-forwarding,no-agent-forwarding,no-X11-forwarding $key_type $key_body $CONSOLE_MARK"

mkdir -p "$(dirname "$reg_keys_path")" 2>/dev/null
touch "$reg_keys_path" 2>/dev/null
chmod 700 "$(dirname "$reg_keys_path")" 2>/dev/null
chmod 600 "$reg_keys_path" 2>/dev/null

# Rewrite atomically (temp file + rename): a half-written authorized_keys would lock the
# operator out of dropbear, which is exactly the state nobody can debug remotely.
tmp_keys="$reg_keys_path.tg-new.$$"
if [ -r "$reg_keys_path" ]; then
    grep -v " $CONSOLE_MARK\$" "$reg_keys_path" >"$tmp_keys" 2>/dev/null
else
    : >"$tmp_keys"
fi
printf '%s\n' "$line" >>"$tmp_keys"
chmod 600 "$tmp_keys"
if mv "$tmp_keys" "$reg_keys_path" 2>/dev/null; then
    log "console key installed for user $console_user (serial $new_serial)"
    cfg_set console_serial "$new_serial" || log "could not persist console_serial in UCI"
else
    log "failed to install console key into $reg_keys_path"
    rm -f "$tmp_keys"
    exit 0
fi

# Tell the panel the key is in place (sets Router.console_installed_at). HeartbeatIn does not
# declare console_installed, so the panel reads the flag off the raw request body; a second
# heartbeat is the only way to signal "installed" after the first one delivered the key.
http_code=$(send_heartbeat 1)
case "$http_code" in
2??) ;;
*) log "console_installed report failed: HTTP ${http_code:-none}" ;;
esac
exit 0
                _hk_fp="SHA256:$(printf '%s' "$_hk_hex" | LC_ALL=C awk 'BEGIN { hex = "0123456789abcdef" }
                    {
                        line = tolower($0)
                        for (i = 1; i <= length(line); i += 2)
                            printf "%c", (index(hex, substr(line, i, 1)) - 1) * 16 + (index(hex, substr(line, i + 1, 1)) - 1)
                    }' | base64 2>/dev/null | tr -d '\n=')"
