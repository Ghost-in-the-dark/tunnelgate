"""Per-user PIN policy for protected opens (console and LuCI).

The PIN is a short numeric secret the user sets while signed in. It is a step-up check, not a
second sign-in: the panel session still authenticates the caller, and the PIN is asked for again
after a short reuse window whenever a console or a LuCI page is opened.

The reuse window belongs to the panel session that proved the PIN (one row in user_pin_passes
per user + session), not to the account: a second session of the same account - a stolen
cookie or another browser - has to enter the PIN again instead of inheriting the open window.

The reusable window is operator-tunable through Settings.pin_reuse_seconds
(TUNNELGATE_PIN_REUSE_SECONDS, defaulted by PIN_REUSE_SECONDS below and bounded in
app/config.py). The remaining constants (6 digits, 5 attempts, 5-minute lockout) are not
operator-tunable by design.
"""

from __future__ import annotations

import re
from datetime import timedelta

from sqlalchemy import delete as sa_delete
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import utcnow
from ..models import PanelSession, User, UserPin, UserPinPass
from ..security import hash_password, rehash_password, verify_password
from .mfa import user_has_mfa

# A 6-digit numeric PIN: the shape asked for in the requirement. Kept strict so a pasted password
# or an empty string can never be stored as a PIN.
PIN_LENGTH = 6
PIN_RE = re.compile(r"^\d{6}$")
# Default how long a successful PIN entry keeps console/LuCI opens unlocked for this user.
# The effective value comes from Settings.pin_reuse_seconds (TUNNELGATE_PIN_REUSE_SECONDS);
# this constant is the default and the fallback for callers that do not pass a window.
PIN_REUSE_SECONDS = 60
# Lockout after consecutive wrong PIN entries. Scoped per user, cleared on a correct PIN.
MAX_PIN_ATTEMPTS = 5
PIN_LOCK_SECONDS = 300

PIN_NOT_SET = "pin_not_set"
PIN_REQUIRED = "pin_required"
PIN_LOCKED = "pin_locked"
MFA_REQUIRED = "mfa_required"


def pin_is_well_formed(pin: str) -> bool:
    return isinstance(pin, str) and bool(PIN_RE.fullmatch(pin))


def get_pin(db: Session, user_id: int) -> UserPin | None:
    return db.get(UserPin, user_id)


def pin_is_locked(row: UserPin | None) -> bool:
    return row is not None and row.locked_until is not None and row.locked_until > utcnow()


def _mark_pass(db: Session, user_id: int, session_id: str, now) -> None:
    row_pass = db.get(UserPinPass, (user_id, session_id))
    if row_pass is None:
        db.add(UserPinPass(user_id=user_id, session_id=session_id, verified_at=now))
    else:
        row_pass.verified_at = now
    db.flush()


def _prune_passes(db: Session, user_id: int) -> None:
    """Drop pass rows whose panel session can no longer authenticate (revoked or expired)."""
    now = utcnow()
    dead = select(PanelSession.id).where(
        (PanelSession.revoked_at.is_not(None)) | (PanelSession.expires_at <= now)
    )
    db.execute(
        sa_delete(UserPinPass).where(
            UserPinPass.user_id == user_id, UserPinPass.session_id.in_(dead)
        )
    )


def pin_verified_recently(
    db: Session,
    row: UserPin | None,
    reuse_seconds: int | None = None,
    *,
    session_id: str | None = None,
) -> bool:
    """Whether the reuse window is open.

    With `session_id` the window belongs to that panel session: it is open only when THIS
    session proved the PIN within the window. A second session of the same account has no
    pass row and asks again. Without `session_id` the check falls back to the legacy per-user
    `last_verified_at` timestamp; the router-cookie path of the gate uses the configured PIN
    and MFA only (the cookie itself was minted after a verified PIN).
    """
    if row is None:
        return False
    window = PIN_REUSE_SECONDS if reuse_seconds is None else int(reuse_seconds)
    if window <= 0:
        return False
    if session_id is None:
        verified_at = row.last_verified_at
    else:
        row_pass = db.get(UserPinPass, (row.user_id, session_id))
        verified_at = row_pass.verified_at if row_pass is not None else None
    if verified_at is None:
        return False
    return utcnow() - verified_at <= timedelta(seconds=window)


def pin_requirement(
    db: Session,
    user: User,
    *,
    require_recent: bool = True,
    reuse_seconds: int | None = None,
    session_id: str | None = None,
) -> str | None:
    """What is missing before this user may open a console or LuCI, or None when allowed.

    Order matters: MFA before PIN before recency. The panel asks for the second factor first
    because an account without MFA must not be able to set a PIN and assume it is done.

    `require_recent=False` is for the router-cookie path of the gate: the cookie itself was
    minted after a verified PIN and is the open session, so a LuCI subresource a minute later
    must not fail just because the reuse window lapsed. The cookie still requires the account to
    have MFA enrolled and a PIN configured, so an account that never opted in cannot keep an
    old cookie alive without those.

    `session_id` is the panel session asking. When omitted, the legacy per-user timestamp is
    consulted; every HTTP path (gate, launch, console start, PIN API) passes the current
    session id so the window stays per-session.

    `reuse_seconds` is the effective window, normally Settings.pin_reuse_seconds
    (TUNNELGATE_PIN_REUSE_SECONDS). Callers that omit it get the PIN_REUSE_SECONDS default.
    """
    if not user_has_mfa(db, user.id):
        return MFA_REQUIRED
    row = get_pin(db, user.id)
    if row is None:
        return PIN_NOT_SET
    if require_recent:
        if pin_is_locked(row):
            return PIN_LOCKED
        if not pin_verified_recently(db, row, reuse_seconds, session_id=session_id):
            return PIN_REQUIRED
    return None


def set_pin(
    db: Session, user: User, pin: str, *, mark_verified: bool = True, session_id: str | None = None
) -> UserPin:
    """Create or replace the user's PIN, clearing any lockout counter.

    Replacing the PIN invalidates every other session's reuse window (and any previous
    legacy timestamp): the previous PIN is gone, so states that unlocked with it are gone too.
    With `session_id` the current session gets the fresh window; without it no session does.
    """
    row = db.get(UserPin, user.id)
    now = utcnow()
    if row is None:
        row = UserPin(user_id=user.id, pin_hash=hash_password(pin))
        db.add(row)
    else:
        row.pin_hash = hash_password(pin)
        row.updated_at = now
    row.failed_attempts = 0
    row.locked_until = None
    db.execute(sa_delete(UserPinPass).where(UserPinPass.user_id == user.id))
    if mark_verified:
        row.last_verified_at = now
        if session_id is not None:
            _mark_pass(db, user.id, session_id, now)
    db.flush()
    return row


def check_pin(db: Session, user: User, pin: str, *, session_id: str | None = None) -> str | None:
    """Verify an entered PIN and update the reuse window/attempts. Returns an error code or None.

    Callers are expected to enforce the rate limit around this; this function is the pure
    state machine so both the HTTP endpoint and the tests exercise the same rules.
    """
    row = get_pin(db, user.id)
    if row is None:
        return PIN_NOT_SET
    now = utcnow()
    if pin_is_locked(row):
        return PIN_LOCKED
    if verify_password(pin, row.pin_hash):
        # A PIN hashed before the scrypt cost was raised is upgraded on a successful entry,
        # the same way a password is at login: the plaintext PIN is only in hand here.
        upgraded = rehash_password(pin, row.pin_hash)
        if upgraded is not None:
            row.pin_hash = upgraded
        row.failed_attempts = 0
        row.locked_until = None
        row.last_verified_at = now
        if session_id is not None:
            _mark_pass(db, user.id, session_id, now)
        _prune_passes(db, user.id)
        db.flush()
        return None
    row.failed_attempts = int(row.failed_attempts or 0) + 1
    if row.failed_attempts >= MAX_PIN_ATTEMPTS:
        row.locked_until = now + timedelta(seconds=PIN_LOCK_SECONDS)
        row.failed_attempts = 0
    db.flush()
    return (
        "pin_locked" if row.locked_until is not None and row.locked_until > now else "pin_incorrect"
    )


def clear_pin(db: Session, user_id: int) -> None:
    row = db.get(UserPin, user_id)
    if row is not None:
        db.delete(row)
    db.execute(sa_delete(UserPinPass).where(UserPinPass.user_id == user_id))
    db.flush()
