"""Per-user PIN for console and LuCI opens: status, setup, verify and change.

The PIN is a step-up challenge on top of the panel session. The gate (app/api/gate.py), the
launch hand-off (app/api/launch.py) and the console start endpoint (app/api/console.py) all ask
app/services/pin.py::pin_requirement on every open, and the SPA sends missing accounts to /pin.
The reuse window is per panel session (user_pin_passes), so a second session of the same
account asks for the PIN again.

Wrong PIN entries are rate limited per IP and per user, and five consecutive failures lock the
PIN for five minutes (both constants live in app/services/pin.py). Every attempt is audited: a
successful verify is auth.pin_verified, a miss is auth.pin_failed with outcome denied.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Request

from ..config import Settings, utcnow
from ..deps import CurrentSession, CurrentUser, DbSession, SettingsDep, client_ip, csrf_protect
from ..errors import ApiError
from ..models import User
from ..schemas import PinChangeIn, PinSetupIn, PinStatusOut, PinVerifyIn, iso
from ..security import RateLimiter, rehash_password, verify_password
from ..services import mfa as mfa_service
from ..services import pin as pin_service
from ..services.audit import record as audit_record

log = logging.getLogger("tunnelgate.api.pin")

router = APIRouter(prefix="/api/auth/pin", tags=["pin"])

# 10 PIN attempts per minute per IP and per user. The per-user lockout in the service stops a
# brute force even if the attacker rotates IPs; the limiter stops a distributed flood.
PIN_LIMITER = RateLimiter(limit=10, window_seconds=60)


def _locked_error(row) -> ApiError:
    retry = max(1, int((row.locked_until - utcnow()).total_seconds())) if row.locked_until else 1
    return ApiError(
        423,
        "pin_locked",
        "Too many wrong PIN attempts; try again later",
        {"retry_after_seconds": retry},
        headers={"Retry-After": str(retry)},
    )


def _status(db, user: User, settings: Settings, session_id: str | None = None) -> PinStatusOut:
    row = pin_service.get_pin(db, user.id)
    return PinStatusOut(
        configured=row is not None,
        mfa_enabled=mfa_service.user_has_mfa(db, user.id),
        recently_verified=pin_service.pin_verified_recently(
            db, row, settings.pin_reuse_seconds, session_id=session_id
        ),
        reuse_seconds=settings.pin_reuse_seconds,
        locked=pin_service.pin_is_locked(row),
        locked_until=iso(row.locked_until) if row is not None and row.locked_until else None,
    )


def _audit(
    db, user: User, request: Request, action: str, outcome: str = "ok", detail: dict | None = None
) -> None:
    audit_record(
        db,
        action,
        actor=user,
        outcome=outcome,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        detail=detail,
    )


@router.get("", response_model=PinStatusOut)
def pin_status(
    db: DbSession, user: CurrentUser, session: CurrentSession, settings: SettingsDep
) -> PinStatusOut:
    """Whether this account has a PIN, has MFA, and verified recently enough for an open."""
    return _status(db, user, settings, session.id)


@router.post("/setup", response_model=PinStatusOut)
def pin_setup(
    payload: PinSetupIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    session: CurrentSession,
    settings: SettingsDep,
    _csrf: None = Depends(csrf_protect),
) -> PinStatusOut:
    """Set the first PIN. Refused when a PIN already exists (use /change or /verify)."""
    if not verify_password(payload.password, user.password_hash):
        raise ApiError(403, "invalid_credentials", "The current password is not correct")
    upgraded = rehash_password(payload.password, user.password_hash)
    if upgraded is not None:
        user.password_hash = upgraded
    if pin_service.get_pin(db, user.id) is not None:
        raise ApiError(409, "pin_already_set", "A PIN is already set for this account")
    if not mfa_service.user_has_mfa(db, user.id):
        raise ApiError(403, "mfa_required", "Set up two-factor authentication before setting a PIN")
    if not pin_service.pin_is_well_formed(payload.pin):
        raise ApiError(422, "validation_error", "The PIN must be exactly 6 digits")
    pin_service.set_pin(db, user, payload.pin, session_id=session.id)
    _audit(db, user, request, "auth.pin_set", detail={"reason": "setup"})
    db.commit()
    return _status(db, user, settings, session.id)


@router.post("/verify", response_model=PinStatusOut)
def pin_verify(
    payload: PinVerifyIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    session: CurrentSession,
    settings: SettingsDep,
    _csrf: None = Depends(csrf_protect),
) -> PinStatusOut:
    """Check the PIN and open the short reuse window for console/LuCI opens."""
    ip = client_ip(request)
    allowed, retry = PIN_LIMITER.check(f"pin-ip:{ip}", f"pin-user:{user.id}")
    if not allowed:
        _audit(
            db,
            user,
            request,
            "auth.pin_failed",
            outcome="denied",
            detail={"reason": "rate_limited"},
        )
        db.commit()
        raise ApiError(
            429,
            "rate_limited",
            "Too many PIN attempts; slow down",
            {"retry_after_seconds": retry},
            headers={"Retry-After": str(retry)},
        )
    result = pin_service.check_pin(db, user, payload.pin, session_id=session.id)
    if result is None:
        PIN_LIMITER.reset(f"pin-ip:{ip}", f"pin-user:{user.id}")
        _audit(db, user, request, "auth.pin_verified")
        db.commit()
        return _status(db, user, settings, session.id)
    PIN_LIMITER.hit(f"pin-ip:{ip}", f"pin-user:{user.id}")
    if result == "pin_not_set":
        db.commit()
        raise ApiError(409, "pin_not_set", "No PIN is set for this account yet")
    if result == "pin_locked":
        row = pin_service.get_pin(db, user.id)
        _audit(db, user, request, "auth.pin_failed", outcome="denied", detail={"reason": "locked"})
        db.commit()
        raise (
            _locked_error(row)
            if row is not None
            else ApiError(423, "pin_locked", "Too many wrong PIN attempts; try again later")
        )
    _audit(
        db, user, request, "auth.pin_failed", outcome="denied", detail={"reason": "pin_incorrect"}
    )
    db.commit()
    raise ApiError(403, "pin_incorrect", "That PIN is not correct")


@router.post("/change", response_model=PinStatusOut)
def pin_change(
    payload: PinChangeIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    session: CurrentSession,
    settings: SettingsDep,
    _csrf: None = Depends(csrf_protect),
) -> PinStatusOut:
    """Replace an existing PIN after proving the current password or the current PIN.

    Either credential is enough: the account password (rechecked like setup) or the current
    PIN. A wrong PIN goes through the same limiter and lockout as /verify, so a stolen
    session cannot brute-force the old PIN through this endpoint; the password path does not
    count toward the PIN lockout and still clears it on success.
    """
    row = pin_service.get_pin(db, user.id)
    if row is None:
        raise ApiError(409, "pin_not_set", "No PIN is set for this account yet")
    password_ok = payload.password is not None and verify_password(
        payload.password, user.password_hash
    )
    if password_ok:
        upgraded = rehash_password(payload.password, user.password_hash)
        if upgraded is not None:
            user.password_hash = upgraded
    if not password_ok and payload.old_pin is None:
        if payload.password is None:
            raise ApiError(
                422,
                "validation_error",
                "Provide the current account password or the current PIN",
            )
        raise ApiError(403, "invalid_credentials", "The current password is not correct")
    if not password_ok and payload.old_pin is not None:
        ip = client_ip(request)
        allowed, retry = PIN_LIMITER.check(f"pin-ip:{ip}", f"pin-user:{user.id}")
        if not allowed:
            _audit(
                db,
                user,
                request,
                "auth.pin_failed",
                outcome="denied",
                detail={"reason": "rate_limited"},
            )
            db.commit()
            raise ApiError(
                429,
                "rate_limited",
                "Too many PIN attempts; slow down",
                {"retry_after_seconds": retry},
                headers={"Retry-After": str(retry)},
            )
        result = pin_service.check_pin(db, user, payload.old_pin, session_id=session.id)
        if result is not None:
            PIN_LIMITER.hit(f"pin-ip:{ip}", f"pin-user:{user.id}")
            if result == "pin_locked":
                row = pin_service.get_pin(db, user.id)
                _audit(
                    db,
                    user,
                    request,
                    "auth.pin_failed",
                    outcome="denied",
                    detail={"reason": "locked"},
                )
                db.commit()
                raise (
                    _locked_error(row)
                    if row is not None
                    else ApiError(423, "pin_locked", "Too many wrong PIN attempts; try again later")
                )
            _audit(
                db,
                user,
                request,
                "auth.pin_failed",
                outcome="denied",
                detail={"reason": "pin_incorrect"},
            )
            db.commit()
            raise ApiError(403, "pin_incorrect", "That PIN is not correct")
        PIN_LIMITER.reset(f"pin-ip:{ip}", f"pin-user:{user.id}")
    if not pin_service.pin_is_well_formed(payload.pin):
        raise ApiError(422, "validation_error", "The PIN must be exactly 6 digits")
    pin_service.set_pin(db, user, payload.pin, session_id=session.id)
    _audit(db, user, request, "auth.pin_changed", detail={"reason": "change"})
    db.commit()
    return _status(db, user, settings, session.id)
