"""Key material: the router tunnel key (public half only here) and the console key (sealed).

Two separate key pairs exist per router and they point in opposite directions:

* **tunnel key** - the ROUTER owns the private half. It is generated during exchange and handed
  back once; the panel keeps only the public line so it can render authorized_keys. Losing it
  means rotating.
* **console key** - the PANEL owns the private half, because the panel is the SSH client when an
  operator opens a shell. It is sealed with AES-256-GCM (security.encrypt_secret) before it is
  written to the database and only unsealed for the lifetime of one handshake.

Nothing in this module logs key material. The authorized_keys file is rewritten atomically and
only ever contains lines that can do nothing but open the two allocated reverse listeners.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import logging
import os
import pwd
import shlex
import subprocess
import tempfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings, bracket_address, get_settings, utcnow
from ..models import Router, RouterLuciSession
from ..schemas import ConsoleRegistration
from ..security import (
    KeyPair,
    authorized_key_line,
    encrypt_secret,
    generate_ed25519_keypair,
)

log = logging.getLogger(__name__)

API_TOKEN_PREFIX = "tg_"
CONSOLE_KEY_COMMENT = "tunnelgate-console"
ROUTER_AUTHORIZED_KEYS_PATH = "/etc/dropbear/authorized_keys"
CONSOLE_REMOTE_USER = "root"
ROUTER_SHELL = "/bin/ash"


def tunnel_comment(router: Router) -> str:
    """Comment embedded in the public key, so ssh logs name the router, not an id."""
    return f"tunnelgate:{router.slug}"


def api_token(public_key: str | None) -> str | None:
    """Derive the heartbeat token from the router public key.

    The token is deliberately not a stored secret: it is a pure function of the public key, so
    it needs no column, no rotation ceremony and no plaintext at rest, and by itself it can only
    report that one router metadata.
    """
    if not public_key:
        return None
    digest = hashlib.sha256(public_key.strip().encode()).hexdigest()
    return API_TOKEN_PREFIX + digest[:40]


def api_token_matches(router: Router, supplied: str | None) -> bool:
    expected = api_token(router.public_key)
    if not expected or not supplied:
        return False
    return hmac.compare_digest(expected, supplied.strip())


def issue_key(db: Session, router: Router) -> KeyPair:
    """Generate a fresh tunnel key pair and store ONLY the public half.

    The private half is returned to the caller, travels to the router once and is then gone:
    it is never written to the database, a file, a cache or a log line.
    """
    keypair = generate_ed25519_keypair(tunnel_comment(router))
    router.public_key = keypair.public_line
    router.key_fingerprint = keypair.fingerprint
    router.key_serial = int(router.key_serial or 0) + 1
    router.revoked_at = None
    db.flush()
    log.info("issued tunnel key %s for router %s", keypair.fingerprint, router.slug)
    return keypair


def _line_for_router(router: Router, settings: Settings) -> str | None:
    """Render the single authorized_keys line for one router, or None when it cannot have one."""
    if not router.public_key or router.status == "revoked" or router.revoked_at is not None:
        return None
    if not router.remote_port:
        return None
    # The TUNNEL listener address comes from the setting ALONE, never from the row.
    #
    # The row has a bind_address column whose default is "127.0.0.1", so every router created
    # before this setting existed carries that literal. Reading it here made the whole setting a
    # no-op on an upgraded database: the key line said permitlisten="127.0.0.1:<port>" while sshd
    # ran GatewayPorts clientspecified, the agent asked for the LAN address, sshd refused it, and
    # the only symptom was a router that never came online. The column is a record of what a
    # router was handed at its last exchange, not an input to the renderer - it is not editable
    # through the API (RouterUpdate has no such field), so it cannot express an override anyway.
    # The console listener stays on loopback regardless, because its other end is the panel
    # dialling in from this same host and it must never be reachable from elsewhere.
    bind = settings.tunnel_listen_address
    extra = ""
    console_port = getattr(router, "console_port", None)
    if console_port and settings.console_enabled:
        # Second listener: panel loopback -> router dropbear. Added as an extra option because
        # authorized_key_line takes a single bind address for the tunnel listener.
        extra = (
            f'permitlisten="{bracket_address(settings.console_bind_address)}:{int(console_port)}"'
        )
    try:
        return authorized_key_line(
            router.public_key,
            bind_address=bind,
            ports=int(router.remote_port),
            comment=tunnel_comment(router),
            extra_options=extra,
        )
    except ValueError:
        log.warning("router %s has no usable listener port; skipping its key line", router.slug)
        return None


def render_authorized_keys(db: Session, settings: Settings | None = None) -> str:
    """The complete authorized_keys body for every router that still holds a key."""
    s = settings or get_settings()
    routers = db.execute(select(Router).order_by(Router.slug)).scalars().all()
    lines = [line for router in routers if (line := _line_for_router(router, s))]
    return "".join(line + "\n" for line in lines)


def _reload_sshd(settings: Settings) -> None:
    """Ask sshd to re-read authorized_keys. Best effort: never fail the caller over this."""
    command = (settings.sshd_reload_command or "").strip()
    if not command:
        return
    # No shell: the command is split into argv and executed directly. That removes the shell
    # metacharacter surface (pipes, redirection, ;, backticks, $()) from a value that runs in
    # the panel process. The cost is that shell syntax no longer works - a pipe or redirect is
    # passed as literal arguments to argv[0]; use a single executable with arguments.
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        log.warning("sshd reload command is not a valid command line (%s): %s", exc, command)
        return
    if not argv:
        return
    try:
        subprocess.run(
            argv,
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        # OSError includes FileNotFoundError / PermissionError; the panel must keep serving
        # even when the reload helper is missing or refuses, so this is a warning, never a raise.
        log.warning("sshd reload command failed: %s", command, exc_info=True)


def ssh_account_ids(settings: Settings) -> tuple[int, int] | None:
    """(uid, gid) of the account sshd drops to when it reads authorized_keys.

    sshd does NOT read this file as root: it switches to the target account first and then
    opens the file, so the account must be able to traverse the directory and read the file.
    That is why an authorized_keys file left root-owned at mode 0600 locks out every router
    with a bare "Permission denied (publickey)" - the log line is only
    "Could not open user '<user>' authorized keys: Permission denied".
    """
    try:
        entry = pwd.getpwnam(authorized_keys_reader(settings))
    except (ImportError, KeyError):
        return None
    return entry.pw_uid, entry.pw_gid


SSHD_DROPIN_DIR = Path("/etc/ssh/sshd_config.d")


def authorized_keys_command_user(text: str) -> str | None:
    """The account named by AuthorizedKeysCommandUser, when the drop-in uses a helper.

    With the shipped drop-in sshd opens authorized_keys as the SSH login account itself.
    A host whose panel runs as a different unprivileged account (for example --run-as tgpanel)
    nevertheless keeps 'tunnelgate' as the login account: the drop-in then sets
    AuthorizedKeysCommand /bin/cat <path> + AuthorizedKeysCommandUser <panel account>, so
    sshd never has to traverse a directory that account cannot read. Both directives are
    needed; a stray CommandUser alone is not a valid sshd configuration.
    """
    command = None
    user = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        if key == "authorizedkeyscommand":
            command = value
        elif key == "authorizedkeyscommanduser":
            user = value.split()[0] if value.split() else None
    if command and user:
        return user
    return None


def authorized_keys_reader(settings: Settings) -> str:
    """The account sshd reads authorized_keys as: helper user if configured, else ssh_user.

    Both the shipped drop-in (tunnelgate.conf) and the optional helper drop-in
    (tunnelgate-authorized-keys.conf) are consulted: sshd merges every Match block for the
    same user, so the helper directives may live in either file.
    """
    try:
        files = sorted(SSHD_DROPIN_DIR.glob("*tunnelgate*.conf"))
    except OSError:
        files = []
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        user = authorized_keys_command_user(text)
        if user:
            return user
    return settings.ssh_user


def _stat_mode(path: Path) -> int | None:
    try:
        return path.stat().st_mode
    except OSError:
        return None


def _readable_as(
    mode: int, uid: int, gid: int, account: tuple[int, int], *, execute: bool = False
) -> bool:
    """Can this object be traversed/read by the account sshd drops to?

    Judged from the mode bits, not from who is asking. os.access() cannot answer this: the
    caller is usually root (or the panel's own account) and root passes every check, which is
    exactly the question that must not be asked.
    """
    if account[0] == 0:
        return True
    if account[0] == uid:
        bits = (mode >> 6) & 0o7
    elif account[1] == gid:
        bits = (mode >> 3) & 0o7
    else:
        bits = mode & 0o7
    needed = 0o4 | (0o1 if execute else 0)
    return bits & needed == needed


def authorized_keys_owner(target: Path, settings: Settings) -> tuple[int, int] | None:
    """Which uid/gid a rewritten authorized_keys file must end up with.

    sshd's ability to read the file depends on this, so the writer must not drift it: an
    existing file keeps its owner when that owner can actually read it, and is handed to the
    SSH account in every other case. Only root can chown, which is exactly the case that needs
    it: a panel running as root writes a root-owned temp file, renames it over the target, and
    would otherwise take the whole fleet offline.

    The repair branch matters as much as the preservation one. A file already left root-owned
    by an earlier version cannot be repaired by "keep the current owner" - that would preserve
    the outage forever. Deciding on the mode bits (not on who is asking) means the account that
    sshd drops to is the one that ends up owning the file.
    """
    account = ssh_account_ids(settings)
    try:
        info = target.stat()
    except OSError:
        return account
    parent_mode = _stat_mode(target.parent)
    if account is None or parent_mode is None:
        return info.st_uid, info.st_gid
    if not _readable_as(parent_mode, info.st_uid, info.st_gid, account, execute=True):
        return account
    if not _readable_as(info.st_mode, info.st_uid, info.st_gid, account):
        return account
    return info.st_uid, info.st_gid


def repair_authorized_keys_dir(settings: Settings) -> bool:
    """Hand the directory sshd must walk through to the SSH account, if it cannot reach it.

    Fixing the file alone is not enough: a root-owned .ssh at 0700 blocks the traversal no
    matter who owns the file inside it, and that is the state an older release leaves behind
    when the panel itself runs as root. Only root can repair it, and it is checked from the
    SSH account's point of view so a correct directory is left untouched. Returns True when a
    repair happened, so the caller can log it once instead of silently changing ownership.
    """
    account = ssh_account_ids(settings)
    if account is None:
        return False
    parent = Path(settings.authorized_keys_path).parent
    parent_mode = _stat_mode(parent)
    if parent_mode is None:
        return False
    info = parent.stat()
    if _readable_as(parent_mode, info.st_uid, info.st_gid, account, execute=True):
        return False
    with contextlib.suppress(OSError):
        os.chown(parent, account[0], account[1])
        os.chmod(parent, 0o700)
        log.warning(
            "authorized_keys directory %s was not reachable by %s; took ownership of it so "
            "sshd can read the keys again",
            parent,
            authorized_keys_reader(settings),
        )
        return True
    return False


def write_authorized_keys(db: Session, settings: Settings | None = None) -> int:
    """Atomically replace the authorized_keys file. Returns the number of lines written.

    Atomicity matters: sshd may read this file at any moment, so a partially written file would
    lock operators out of their own routers. The content is written to a sibling temp file,
    chmod-ed, fsync-ed and then renamed over the target in one step.
    """
    s = settings or get_settings()
    body = render_authorized_keys(db, s)
    target = Path(s.authorized_keys_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    mode = int(s.authorized_keys_mode)
    can_chown = hasattr(os, "geteuid") and os.geteuid() == 0
    if can_chown:
        repair_authorized_keys_dir(s)
    owner = authorized_keys_owner(target, s) if can_chown else None
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".authorized_keys.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(body)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, mode)
        if owner is not None:
            # Rename replaces the directory entry, not the inode, so the fresh temp file would
            # bring its own (root) ownership along. Restore it before the file becomes visible.
            with contextlib.suppress(OSError):
                os.chown(tmp_name, owner[0], owner[1])
        os.replace(tmp_name, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise
    _reload_sshd(s)
    return body.count("\n")


def revoke_router_key(db: Session, router: Router) -> None:
    """Drop the tunnel key of one router and rewrite authorized_keys immediately.

    Order matters: the file is rewritten BEFORE the row is touched downstream, so there is no
    window in which the database says "revoked" while a live line still grants a listener.
    """
    router.public_key = None
    router.key_fingerprint = None
    # revoked_at marks "this row has no usable key right now". It is cleared again by issue_key,
    # so a rotate-then-reinstall cycle (rotate sets it, the exchange clears it) stays coherent,
    # while the monitor`s revoked_at IS NULL filter keeps skipped from probing a keyless router.
    router.revoked_at = utcnow()
    luci_session = db.get(RouterLuciSession, router.id)
    if luci_session is not None:
        db.delete(luci_session)
    db.flush()
    write_authorized_keys(db)
    log.info("revoked tunnel key for router %s", router.slug)


def sync_authorized_keys(db: Session, router: Router | None = None) -> int:
    """Rewrite authorized_keys after a change. The router argument is informative only."""
    count = write_authorized_keys(db)
    if router is not None:
        log.debug("authorized_keys rewritten for router %s (%s lines)", router.slug, count)
    return count


# ------------------------------------------------------------------ console key
def issue_console_key(db: Session, router: Router) -> KeyPair:
    """Create (or re-create) the panel-owned console key, sealed at rest.

    The private half is sealed with AES-256-GCM under the panel master key and stored in
    console_key_sealed; the public half is delivered to the router through the heartbeat so it
    can authorise the panel in its own authorized_keys.
    """
    from . import ports as ports_service

    keypair = generate_ed25519_keypair(f"{CONSOLE_KEY_COMMENT}:{router.slug}")
    router.console_public_key = keypair.public_line
    router.console_key_sealed = encrypt_secret(keypair.private_openssh)
    router.console_key_fingerprint = keypair.fingerprint
    router.console_key_serial = int(router.console_key_serial or 0) + 1
    router.console_installed_at = None
    if not router.console_port:
        router.console_port = ports_service.allocate_port(db, kind=ports_service.KIND_CONSOLE)
    db.flush()
    log.info(
        "issued console key %s (serial %s) for router %s",
        keypair.fingerprint,
        router.console_key_serial,
        router.slug,
    )
    return keypair


def console_remote_user(settings: Settings | None = None) -> str:
    """The account the panel logs in as on the router.

    One operator decision, not a per-router column: dropbear on OpenWrt has root and optionally
    an admin user, and a per-router value would let a typo silently break one console while
    every other router still works. `TUNNELGATE_CONSOLE_SSH_USER` is the single switch
    (docs/SECURITY.md describes creating a dedicated account and pointing this at it).

    This is the ONLY place the console login may come from. The key registration ships it to
    the router, so the installer, the heartbeat and the panel dial cannot disagree.
    """
    s = settings or get_settings()
    value = str(getattr(s, "console_ssh_user", CONSOLE_REMOTE_USER) or "").strip()
    return value or CONSOLE_REMOTE_USER


def console_key_registration(router: Router) -> ConsoleRegistration | None:
    """The router-side key registration, while it has not been delivered yet.

    Delivery is one-shot per key version: a heartbeat that carries the registration is the
    moment the panel stops advertising it, which keeps heartbeat traffic idempotent instead of
    rewriting the router authorized_keys on every poll.
    """
    if not getattr(router, "has_console_key", False):
        return None
    if getattr(router, "console_installed_at", None) is not None:
        return None
    return ConsoleRegistration(
        serial=int(router.console_key_serial or 1),
        user=console_remote_user(),
        public_key=router.console_public_key or "",
        fingerprint=router.console_key_fingerprint or "",
        authorized_keys_path=ROUTER_AUTHORIZED_KEYS_PATH,
        shell=ROUTER_SHELL,
    )


def install_console_key_on_router(router: Router) -> str:
    """POSIX-sh snippet the installer appends to the router to authorise the panel.

    Kept next to the key service so the script and the heartbeat registration cannot drift: both
    describe the same file, the same comment and the same restrictions.
    """
    public_key = router.console_public_key or ""
    if not public_key:
        return ""
    line = f"{public_key.strip()} {CONSOLE_KEY_COMMENT}:{router.slug}"
    return "\n".join(
        [
            "  # console: allow the panel to open a shell here",
            f"  TG_CK={shell_quote(line)}",
            f"  mkdir -p $(dirname {ROUTER_AUTHORIZED_KEYS_PATH})",
            f"  touch {ROUTER_AUTHORIZED_KEYS_PATH}",
            f"  grep -qF \"$(echo $TG_CK | cut -d' ' -f2)\" {ROUTER_AUTHORIZED_KEYS_PATH} \\",
            f'    || echo "$TG_CK" >> {ROUTER_AUTHORIZED_KEYS_PATH}',
            f"  chmod 600 {ROUTER_AUTHORIZED_KEYS_PATH}",
        ]
    )


def shell_quote(value: str) -> str:
    """Single-quote a value for POSIX sh (the only quoting busybox ash always honours)."""
    return "'" + value.replace("'", "'\\''") + "'"
