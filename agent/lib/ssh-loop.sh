#!/bin/sh
# TunnelGate router agent - reverse-tunnel supervisor loop.
#
# Why a loop and not autossh: autossh is another package to install and to keep working on
# top of a firmware upgrade, and it gives no control over the reconnect policy. procd already
# supervises processes; a plain loop with a fixed back-off covers "reconnect forever", keeps
# the failure modes visible in logread and needs no extra binary on the router.
#
# Installed by the panel-served agent/install.sh as /usr/bin/ssh-loop (mode 0755).
# Configuration is read from /etc/config/tunnelgate (UCI section "main"), so an operator can
# change ports or the panel host without re-running the installer.
#
# This script never prints, echoes or logs the private key: the key is only ever passed to
# ssh(1) through -i.

RETRY_SECONDS=10
DEFAULT_KEY=/root/.ssh/tunnelgate_ed25519
DEFAULT_KNOWN_HOSTS=/root/.ssh/known_hosts
CONFIG_FILE=${TG_CONFIG:-/etc/config/tunnelgate}

umask 077

# Private directory for ssh's stderr capture, created lazily on the first connection attempt.
#
# The file only ever holds ssh(1) diagnostics (host key warnings, "remote port forwarding
# failed", DNS errors) - no key material, no token - so this is not a credential fix. It is a
# symlink fix: "/tmp/tunnelgate-ssh-$$.log" with a predictable name let any local user pre-create
# it and have root truncate or append to a file of their choosing. The cost of closing that is
# one mktemp -d per reconnect.
TMP_DIR=""
SSH_PID=""

make_tmp_dir() {
    [ -n "$TMP_DIR" ] && return 0
    TMP_DIR=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/tunnelgate-ssh.$$.XXXXXX" 2>/dev/null) || {
        TMP_DIR=""
        return 1
    }
    chmod 0700 "$TMP_DIR" 2>/dev/null
}

cleanup() {
    [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR" 2>/dev/null
    TMP_DIR=""
}

# procd stops this process with SIGTERM: without a handler the trap on EXIT still fires under
# dash/busybox ash, but an explicit handler makes the intent readable.
on_signal() {
    # The ssh child must not survive the loop: procd stops this process to restart the
    # tunnel (agent self-update, an endpoint change from the panel), and an orphaned ssh
    # would keep the old reverse forwards alive against a stale config.
    if [ -n "$SSH_PID" ]; then
        kill "$SSH_PID" 2>/dev/null
    fi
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

# cfg_get <option> -> value on stdout (empty when unset).
# Uses uci when it exists; falls back to a tiny parser so the script stays testable on a
# non-OpenWrt host (and so a corrupted /etc/config still yields a readable error).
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

# bracket_addr <address> -> address usable inside -R / PermitListen.
# sshd needs an IPv6 literal in brackets ("[::1]:8080"); a bare "::1:8080" makes sshd
# discard the whole forward (and the panel's authorized_keys line is built the same way).
bracket_addr() {
    case "$1" in
        *:*) printf '[%s]' "$1" ;;
        *) printf '%s' "$1" ;;
    esac
}

ssh_host=$(cfg_get ssh_host)
ssh_port=$(cfg_get ssh_port)
ssh_user=$(cfg_get ssh_user)
tunnel_port=$(cfg_get tunnel_port)
local_port=$(cfg_get local_port)
# The bind address the panel sent in the exchange (persisted here by the installer). It is
# authoritative: the panel renders every PermitListen= from its tunnel setting alone, so if
# this script second-guessed it - e.g. "prefer a local value when the panel sent loopback" -
# the router would ask for a forward sshd has already refused. Default only when absent.
bind_address=$(cfg_get bind_address)
key_path=$(cfg_get key_path)
known_hosts=$(cfg_get known_hosts_path)
console_enabled=$(cfg_get console_enabled)
console_port=$(cfg_get console_port)
console_target_port=$(cfg_get console_target_port)

[ -n "$ssh_host" ] || {
    log "no ssh_host configured in $CONFIG_FILE, refusing to start"
    exit 1
}
[ -n "$tunnel_port" ] || {
    log "no tunnel_port configured in $CONFIG_FILE, refusing to start"
    exit 1
}
[ -n "$ssh_port" ] || ssh_port=22
[ -n "$ssh_user" ] || ssh_user=root
[ -n "$local_port" ] || local_port=80
[ -n "$bind_address" ] || bind_address=127.0.0.1
[ -n "$key_path" ] || key_path=$DEFAULT_KEY
[ -n "$known_hosts" ] || known_hosts=$DEFAULT_KNOWN_HOSTS
[ -n "$console_target_port" ] || console_target_port=22

[ -r "$key_path" ] || {
    log "private key $key_path is missing or unreadable; re-run the installer"
    exit 1
}

log "agent starting (ssh $ssh_user@$ssh_host:$ssh_port, tunnel $(bracket_addr "$bind_address"):$tunnel_port -> 127.0.0.1:$local_port)"

while :; do
    # A private directory per reconnect; if it cannot be created, skip the capture rather than
    # fall back to a predictable path (the diagnostics are useful, not essential).
    if make_tmp_dir; then
        stderr_file="$TMP_DIR/ssh.log"
    else
        stderr_file=""
    fi
    if [ -n "$stderr_file" ]; then
        : >"$stderr_file"
    fi

    # One SSH connection carries BOTH reverse listeners. The panel authorizes exactly these
    # two ports on a single public key (one permitlisten per port), so a second connection
    # for the console would be rejected - and would double the supervised processes for no
    # gain. See agent/README.md ("console") for the trust model.
    set -- ssh -N -T \
        -i "$key_path" \
        -o BatchMode=yes \
        -o ExitOnForwardFailure=yes \
        -o ServerAliveInterval=30 \
        -o ServerAliveCountMax=3 \
        -o StrictHostKeyChecking=yes \
        -o UserKnownHostsFile="$known_hosts" \
        -o ConnectTimeout=20 \
        -o LogLevel=ERROR \
        -p "$ssh_port" \
        -R "$(bracket_addr "$bind_address"):$tunnel_port:127.0.0.1:$local_port"

    if [ "$console_enabled" = "1" ] && [ -n "$console_port" ]; then
        set -- "$@" -R "127.0.0.1:$console_port:127.0.0.1:$console_target_port"
        log "console listener enabled (127.0.0.1:$console_port -> 127.0.0.1:$console_target_port)"
    fi

    set -- "$@" "$ssh_user@$ssh_host"

    # Run ssh in the background and wait for it: under dash/busybox ash a signal sent to the
    # loop is delivered only when the foreground child exits, so a connected tunnel would
    # ignore SIGTERM (and a panel-driven endpoint change would not reconnect) for as long as
    # the session lives. wait(1) is interruptible by a trap.
    if [ -n "$stderr_file" ]; then
        "$@" 2>"$stderr_file" &
    else
        "$@" 2>/dev/null &
    fi
    SSH_PID=$!
    wait "$SSH_PID"
    rc=$?
    SSH_PID=""

    # ssh(1) diagnostics (host key mismatch, "remote port forwarding failed", DNS errors) are
    # the only useful text and contain no key material - forward them to syslog ourselves,
    # because the procd instance runs with stderr 0 to keep the log format uniform.
    if [ -n "$stderr_file" ] && [ -s "$stderr_file" ]; then
        log "ssh: $(tr '\n' ' ' <"$stderr_file" | cut -c1-400)"
    fi
    rm -f "$stderr_file"

    log "ssh exited rc=$rc, reconnecting in ${RETRY_SECONDS}s"
    sleep "$RETRY_SECONDS" &
    SSH_PID=$!
    wait "$SSH_PID"
    SSH_PID=""
done
