"""Multi-factor authentication: TOTP, recovery codes and passkeys (WebAuthn).

Two sign-in shapes share this module:

* password first, then a second factor (POST /login answers mfa_required with a challenge token
  and no session cookie; one of the verify endpoints completes the sign-in), and
* passkey only, no password (POST /passkey/options with a username, then the browser's assertion
  is the whole credential). The username is needed to hand the browser the right credential list;
  an unknown account and an account without passkeys get the same answer.

The username in a passkey-only request is never trusted to pick a key by itself: the credential
id returned by the browser is looked up in the stored rows and its public key verifies the
assertion, so a forged credential id cannot impersonate another account.
"""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Request, Response
from sqlalchemy import delete, select
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

from ..config import get_settings, utcnow
from ..deps import CsrfGuard, CurrentUser, DbSession, SettingsDep, client_ip
from ..errors import ApiError
from ..models import MfaChallenge, RecoveryCode, User, UserTotp, WebAuthnCredential
from ..schemas import (
    ChallengeOut,
    MfaEnrolSetupIn,
    MfaStatusOut,
    MfaVerifyIn,
    PasskeyChallengeIn,
    PasskeyLoginOptionsIn,
    PasskeyLoginVerifyIn,
    PasskeyRegistrationVerifyIn,
    PasskeyVerifyIn,
    PasswordConfirmIn,
    RecoveryCodesOut,
    SessionOut,
    TotpEnableIn,
    TotpEnableOut,
    TotpSetupOut,
    UserOut,
    WebAuthnCredentialOut,
    iso,
)
from ..security import (
    RateLimiter,
    decrypt_secret,
    encrypt_secret,
    new_token,
    rehash_password,
    verify_password,
)
from ..services import mfa as mfa_service
from ..services.audit import record as audit_record
from .auth import _create_session, _set_cookie, _set_csrf_cookie

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/auth", tags=["auth"])

# Second-factor attempts are throttled per ip and per ip+challenge. The challenge row also
# carries an attempt cap; the limiter exists to stop an attacker with many challenges (or a
# passkey-options oracle) from walking through them quickly.
MFA_LIMITER = RateLimiter(
    limit=get_settings().login_rate_limit, window_seconds=get_settings().login_rate_window_seconds
)


def _mfa_limiter(settings) -> RateLimiter:
    if MFA_LIMITER.limit != int(settings.login_rate_limit) or MFA_LIMITER.window != int(
        settings.login_rate_window_seconds
    ):
        MFA_LIMITER.limit = int(settings.login_rate_limit)
        MFA_LIMITER.window = int(settings.login_rate_window_seconds)
        MFA_LIMITER.clear()
    return MFA_LIMITER


def _rate_limit(
    limiter: RateLimiter, *, ip: str, extra: str, request: Request, db, settings
) -> tuple[RateLimiter, str, str]:
    keys = (f"mfa-ip:{ip}", f"mfa-extra:{ip}:{extra}")
    allowed, retry_after = limiter.check(*keys)
    if not allowed:
        audit_record(
            db,
            "auth.mfa_failed",
            outcome="denied",
            ip=ip,
            user_agent=request.headers.get("user-agent"),
            detail={"reason": "rate_limited"},
        )
        db.commit()
        raise ApiError(
            429,
            "rate_limited",
            "Too many attempts; try again later",
            {"retry_after_seconds": retry_after},
            headers={"Retry-After": str(retry_after)},
        )
    return limiter, keys[0], keys[1]


def _complete_login(db, user: User, request: Request, response: Response, settings, *, method: str):
    """Mint the panel session, set both cookies and audit the successful sign-in."""
    plaintext, session = _create_session(db, user, request, settings)
    user.last_login_at = utcnow()
    audit_record(
        db,
        "auth.login",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        detail={"mfa": method},
    )
    db.commit()
    _set_cookie(response, plaintext, settings, request)
    _set_csrf_cookie(response, session.csrf_token, settings, request)
    return SessionOut(
        user=UserOut.model_validate(user),
        expires_at=iso(session.expires_at),
        remember_ttl_minutes=int(settings.remember_session_ttl_minutes),
    )


def _require_password(payload: PasswordConfirmIn, user: User) -> None:
    if not verify_password(payload.password, user.password_hash):
        raise ApiError(403, "invalid_credentials", "The current password is not correct")
    upgraded = rehash_password(payload.password, user.password_hash)
    if upgraded is not None:
        user.password_hash = upgraded


def _credential_dict(payload) -> dict:
    data = payload.model_dump(exclude_none=True)
    if "response" in data and isinstance(data["response"], dict):
        data["response"] = {k: v for k, v in data["response"].items() if v is not None}
    return data


def _credential_id_from(data: dict) -> str:
    return str(data.get("id") or data.get("rawId") or "")


def _rp(settings) -> tuple[str, str]:
    return mfa_service.relying_party(settings)


def _fail(
    db,
    row: MfaChallenge,
    *,
    user: User | None,
    request: Request,
    limiter: RateLimiter,
    keys: tuple[str, str],
    detail: dict,
    message: str,
) -> None:
    """Record one failed second-factor attempt, then raise mfa_failed (or mfa_expired at the cap)."""
    ip = client_ip(request)
    limiter.hit(*keys)
    audit_record(
        db,
        "auth.mfa_failed",
        actor=user,
        outcome="denied",
        ip=ip,
        user_agent=request.headers.get("user-agent"),
        detail=detail,
    )
    mfa_service.challenge_failed(db, row, code="mfa_failed", message=message)


# ---------------------------------------------------------------- password login, step 2
@router.post("/mfa/verify/totp", response_model=SessionOut)
async def verify_totp(
    payload: MfaVerifyIn,
    request: Request,
    response: Response,
    db: DbSession,
    settings: SettingsDep,
) -> SessionOut:
    """Finish a password sign-in with a 6-digit TOTP code."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("login",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    totp = mfa_service.user_totp(db, user.id)
    if totp is None or not totp.enabled:
        raise ApiError(
            400, "totp_not_setup", "Authenticator-app sign-in is not set up for this account"
        )
    ok, step = mfa_service.verify_totp(
        decrypt_secret(totp.secret_encrypted, settings),
        payload.code,
        totp.last_used_step,
    )
    if not ok or step is None:
        _fail(
            db,
            row,
            user=user,
            request=request,
            limiter=limiter,
            keys=(k1, k2),
            detail={"method": "totp"},
            message="That code is not valid",
        )
    totp.last_used_step = step
    mfa_service.consume_challenge(row)
    limiter.reset(k1, k2)
    return _complete_login(db, user, request, response, settings, method="totp")


@router.post("/mfa/verify/recovery", response_model=SessionOut)
async def verify_recovery(
    payload: MfaVerifyIn,
    request: Request,
    response: Response,
    db: DbSession,
    settings: SettingsDep,
) -> SessionOut:
    """Finish a password sign-in with one single-use recovery code."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("login",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    digest = mfa_service.hash_recovery_code(payload.code)
    code_row = db.execute(
        select(RecoveryCode).where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == digest,
            RecoveryCode.used_at.is_(None),
        )
    ).scalar_one_or_none()
    if code_row is None:
        _fail(
            db,
            row,
            user=user,
            request=request,
            limiter=limiter,
            keys=(k1, k2),
            detail={"method": "recovery"},
            message="That recovery code is not valid or was already used",
        )
    code_row.used_at = utcnow()
    mfa_service.consume_challenge(row)
    limiter.reset(k1, k2)
    return _complete_login(db, user, request, response, settings, method="recovery")


@router.post("/mfa/passkey/options", response_model=ChallengeOut)
async def mfa_passkey_options(
    payload: PasskeyChallengeIn,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
) -> ChallengeOut:
    """Second-factor passkey step: attach a WebAuthn challenge to the pending sign-in."""
    ip = client_ip(request)
    _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("login",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    existing = mfa_service.user_passkeys(db, user.id)
    if not existing:
        raise ApiError(400, "passkey_not_registered", "No passkey is registered for this account")
    rp_id, _origin = _rp(settings)
    challenge = new_token(32)
    options = mfa_service.authentication_options(
        rp_id=rp_id, existing=existing, challenge=base64url_to_bytes(challenge)
    )
    row.challenge = challenge
    row.method = "passkey"
    db.commit()
    return ChallengeOut(challenge_token=payload.challenge_token, options=options)


@router.post("/mfa/passkey/verify", response_model=SessionOut)
async def mfa_passkey_verify(
    payload: PasskeyVerifyIn,
    request: Request,
    response: Response,
    db: DbSession,
    settings: SettingsDep,
) -> SessionOut:
    """Finish a password sign-in with a passkey assertion (second factor)."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("login",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active or not row.challenge:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    data = _credential_dict(payload.credential)
    record = db.execute(
        select(WebAuthnCredential).where(
            WebAuthnCredential.credential_id == _credential_id_from(data),
            WebAuthnCredential.user_id == user.id,
        )
    ).scalar_one_or_none()
    rp_id, origin = _rp(settings)
    verified = None
    if record is not None:
        try:
            verified = mfa_service.verify_authentication(
                credential=data,
                challenge_b64=row.challenge,
                rp_id=rp_id,
                origin=origin,
                public_key=record.public_key,
                sign_count=record.sign_count,
            )
        except Exception:
            verified = None
    if record is None or verified is None:
        _fail(
            db,
            row,
            user=user,
            request=request,
            limiter=limiter,
            keys=(k1, k2),
            detail={"method": "passkey"},
            message="That passkey could not be verified",
        )
    record.sign_count = int(getattr(verified, "new_sign_count", 0) or 0)
    record.last_used_at = utcnow()
    mfa_service.consume_challenge(row)
    limiter.reset(k1, k2)
    return _complete_login(db, user, request, response, settings, method="passkey")


# ---------------------------------------------------------------- passkey-only sign-in
@router.post("/passkey/options", response_model=ChallengeOut)
async def passkey_login_options(
    payload: PasskeyLoginOptionsIn,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
) -> ChallengeOut:
    """Start a passwordless sign-in: username in, a WebAuthn challenge and its credentials out."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=f"pk:{payload.username.lower()}",
        request=request,
        db=db,
        settings=settings,
    )
    user = db.execute(select(User).where(User.username == payload.username)).scalar_one_or_none()
    existing = mfa_service.user_passkeys(db, user.id) if user is not None and user.is_active else []
    if user is None or not user.is_active or not existing:
        # Same answer for unknown account, disabled account and no passkeys: a username is not
        # an existence oracle just because one account enrolled a passkey.
        limiter.hit(k1, k2)
        raise ApiError(
            400, "passkey_not_registered", "No passkey sign-in is available for that account"
        )
    rp_id, _origin = _rp(settings)
    challenge = new_token(32)
    options = mfa_service.authentication_options(
        rp_id=rp_id, existing=existing, challenge=base64url_to_bytes(challenge)
    )
    token, _row = mfa_service.create_challenge(
        db,
        user_id=user.id,
        username=user.username,
        purpose="passkey_login",
        method="passkey",
        challenge=challenge,
    )
    audit_record(
        db,
        "auth.passkey_challenge",
        actor=user,
        ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return ChallengeOut(challenge_token=token, options=options)


@router.post("/passkey/verify", response_model=SessionOut)
async def passkey_login_verify(
    payload: PasskeyLoginVerifyIn,
    request: Request,
    response: Response,
    db: DbSession,
    settings: SettingsDep,
) -> SessionOut:
    """Complete a passwordless sign-in with the browser's passkey assertion."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("passkey_login",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active or not row.challenge:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    data = _credential_dict(payload.credential)
    record = db.execute(
        select(WebAuthnCredential).where(
            WebAuthnCredential.credential_id == _credential_id_from(data),
            WebAuthnCredential.user_id == user.id,
        )
    ).scalar_one_or_none()
    rp_id, origin = _rp(settings)
    verified = None
    if record is not None:
        try:
            verified = mfa_service.verify_authentication(
                credential=data,
                challenge_b64=row.challenge,
                rp_id=rp_id,
                origin=origin,
                public_key=record.public_key,
                sign_count=record.sign_count,
            )
        except Exception:
            verified = None
    if record is None or verified is None:
        _fail(
            db,
            row,
            user=user,
            request=request,
            limiter=limiter,
            keys=(k1, k2),
            detail={"method": "passkey", "passwordless": True},
            message="That passkey could not be verified",
        )
    record.sign_count = int(getattr(verified, "new_sign_count", 0) or 0)
    record.last_used_at = utcnow()
    mfa_service.consume_challenge(row)
    limiter.reset(k1, k2)
    return _complete_login(db, user, request, response, settings, method="passkey")


# ---------------------------------------------------------------- mandatory MFA enrolment
@router.post("/mfa/enrol/totp/setup", response_model=TotpSetupOut)
async def enrol_totp_setup(
    payload: MfaEnrolSetupIn,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
) -> TotpSetupOut:
    """Start the authenticator enrolment a sign-in requires when the account has no factor."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("login_enrol",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    if not verify_password(payload.password, user.password_hash):
        limiter.hit(k1, k2)
        audit_record(
            db,
            "auth.mfa_failed",
            actor=user,
            outcome="denied",
            ip=ip,
            user_agent=request.headers.get("user-agent"),
            detail={"method": "totp", "step": "enrol", "reason": "bad_password"},
        )
        db.commit()
        raise ApiError(403, "invalid_credentials", "The current password is not correct")
    upgraded = rehash_password(payload.password, user.password_hash)
    if upgraded is not None:
        user.password_hash = upgraded
    existing = mfa_service.user_totp(db, user.id)
    if existing is not None and existing.enabled:
        raise ApiError(409, "totp_already_enabled", "An authenticator app is already enabled")
    secret = mfa_service.totp_secret()
    encrypted = encrypt_secret(secret, settings)
    if existing is not None:
        existing.secret_encrypted = encrypted
        existing.enabled = False
        existing.last_used_step = None
    else:
        db.add(UserTotp(user_id=user.id, secret_encrypted=encrypted, enabled=False))
    audit_record(
        db,
        "auth.mfa_setup_started",
        actor=user,
        ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    uri = mfa_service.totp_uri(secret, user.username)
    return TotpSetupOut(secret=secret, otpauth_uri=uri, qr_svg=mfa_service.totp_qr_svg(uri))


@router.post("/mfa/enrol/totp/enable", response_model=TotpEnableOut)
async def enrol_totp_enable(
    payload: MfaVerifyIn,
    request: Request,
    response: Response,
    db: DbSession,
    settings: SettingsDep,
) -> TotpEnableOut:
    """Verify the first code, enable the factor and complete the sign-in with a session."""
    ip = client_ip(request)
    limiter, k1, k2 = _rate_limit(
        _mfa_limiter(settings),
        ip=ip,
        extra=payload.challenge_token[:16],
        request=request,
        db=db,
        settings=settings,
    )
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("login_enrol",))
    user = db.get(User, row.user_id) if row.user_id is not None else None
    if user is None or not user.is_active:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    pending = mfa_service.user_totp(db, user.id)
    if pending is None:
        raise ApiError(400, "totp_not_setup", "Start authenticator setup first")
    if pending.enabled:
        raise ApiError(409, "totp_already_enabled", "An authenticator app is already enabled")
    ok, step = mfa_service.verify_totp(
        decrypt_secret(pending.secret_encrypted, settings), payload.code, None
    )
    if not ok or step is None:
        _fail(
            db,
            row,
            user=user,
            request=request,
            limiter=limiter,
            keys=(k1, k2),
            detail={"method": "totp", "step": "enrol"},
            message="That code is not valid",
        )
    pending.enabled = True
    pending.last_used_step = step
    pending.enabled_at = utcnow()
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = mfa_service.generate_recovery_codes()
    for code in codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=mfa_service.hash_recovery_code(code)))
    audit_record(
        db,
        "auth.mfa_totp_enabled",
        actor=user,
        ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    mfa_service.consume_challenge(row)
    limiter.reset(k1, k2)
    _complete_login(db, user, request, response, settings, method="totp")
    return TotpEnableOut(enabled=True, recovery_codes=codes)


# ---------------------------------------------------------------- account management
@router.get("/mfa", response_model=MfaStatusOut)
async def mfa_status(user: CurrentUser, db: DbSession) -> MfaStatusOut:
    """What second factors the signed-in account has, for the settings screen."""
    totp = mfa_service.user_totp(db, user.id)
    return MfaStatusOut(
        enabled=mfa_service.user_has_mfa(db, user.id),
        totp_enabled=bool(totp is not None and totp.enabled),
        passkeys=[
            WebAuthnCredentialOut.model_validate(p) for p in mfa_service.user_passkeys(db, user.id)
        ],
        recovery_codes_remaining=mfa_service.recovery_codes_remaining(db, user.id),
    )


@router.post("/mfa/totp/setup", response_model=TotpSetupOut)
async def totp_setup(
    payload: PasswordConfirmIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
    settings: SettingsDep,
) -> TotpSetupOut:
    """Create (or replace) a pending TOTP secret; nothing is enforced until it is verified."""
    _require_password(payload, user)
    existing = mfa_service.user_totp(db, user.id)
    if existing is not None and existing.enabled:
        raise ApiError(409, "totp_already_enabled", "An authenticator app is already enabled")
    secret = mfa_service.totp_secret()
    encrypted = encrypt_secret(secret, settings)
    if existing is not None:
        existing.secret_encrypted = encrypted
        existing.enabled = False
        existing.last_used_step = None
    else:
        db.add(UserTotp(user_id=user.id, secret_encrypted=encrypted, enabled=False))
    audit_record(
        db,
        "auth.mfa_setup_started",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    uri = mfa_service.totp_uri(secret, user.username)
    return TotpSetupOut(secret=secret, otpauth_uri=uri, qr_svg=mfa_service.totp_qr_svg(uri))


@router.post("/mfa/totp/enable", response_model=TotpEnableOut)
async def totp_enable(
    payload: TotpEnableIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
    settings: SettingsDep,
) -> TotpEnableOut:
    """Confirm the authenticator works, enable it and issue the recovery codes once."""
    pending = mfa_service.user_totp(db, user.id)
    if pending is None:
        raise ApiError(400, "totp_not_setup", "Start authenticator setup first")
    if pending.enabled:
        raise ApiError(409, "totp_already_enabled", "An authenticator app is already enabled")
    ok, step = mfa_service.verify_totp(
        decrypt_secret(pending.secret_encrypted, settings), payload.code, None
    )
    if not ok or step is None:
        raise ApiError(401, "mfa_failed", "That code is not valid")
    pending.enabled = True
    pending.last_used_step = step
    pending.enabled_at = utcnow()
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = mfa_service.generate_recovery_codes()
    for code in codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=mfa_service.hash_recovery_code(code)))
    audit_record(
        db,
        "auth.mfa_totp_enabled",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return TotpEnableOut(enabled=True, recovery_codes=codes)


@router.post("/mfa/totp/disable", status_code=204)
async def totp_disable(
    payload: PasswordConfirmIn,
    request: Request,
    response: Response,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
) -> Response:
    """Disable the authenticator app (password re-check); recovery codes go with it."""
    _require_password(payload, user)
    pending = mfa_service.user_totp(db, user.id)
    if pending is None:
        raise ApiError(404, "not_found", "No authenticator app is configured")
    db.delete(pending)
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    audit_record(
        db,
        "auth.mfa_totp_disabled",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    response.status_code = 204
    return response


@router.post("/mfa/recovery/regenerate", response_model=RecoveryCodesOut)
async def recovery_regenerate(
    payload: PasswordConfirmIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
) -> RecoveryCodesOut:
    """Replace every recovery code with a fresh set (password re-check)."""
    _require_password(payload, user)
    if not mfa_service.user_has_mfa(db, user.id):
        raise ApiError(
            400, "mfa_not_enabled", "Enable a second factor before generating recovery codes"
        )
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = mfa_service.generate_recovery_codes()
    for code in codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=mfa_service.hash_recovery_code(code)))
    audit_record(
        db,
        "auth.mfa_recovery_regenerated",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return RecoveryCodesOut(recovery_codes=codes)


@router.post("/mfa/passkeys/register/options", response_model=ChallengeOut)
async def passkey_register_options(
    payload: PasswordConfirmIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
    settings: SettingsDep,
) -> ChallengeOut:
    """Begin enrolling a passkey: password re-check, then WebAuthn creation options."""
    _require_password(payload, user)
    rp_id, _origin = _rp(settings)
    challenge = new_token(32)
    options = mfa_service.registration_options(
        user=user, rp_id=rp_id, challenge=base64url_to_bytes(challenge)
    )
    token, _row = mfa_service.create_challenge(
        db,
        user_id=user.id,
        username=user.username,
        purpose="passkey_register",
        method="passkey",
        challenge=challenge,
    )
    audit_record(
        db,
        "auth.passkey_challenge",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return ChallengeOut(challenge_token=token, options=options)


@router.post("/mfa/passkeys/register/verify", response_model=WebAuthnCredentialOut)
async def passkey_register_verify(
    payload: PasskeyRegistrationVerifyIn,
    request: Request,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
    settings: SettingsDep,
) -> WebAuthnCredentialOut:
    """Verify the attestation and store the new passkey's public key."""
    row = mfa_service.load_challenge(db, payload.challenge_token, purposes=("passkey_register",))
    if row.user_id != user.id or not row.challenge:
        raise ApiError(401, "mfa_expired", "This registration attempt has expired; start again")
    data = _credential_dict(payload.credential)
    rp_id, origin = _rp(settings)
    try:
        verified = mfa_service.verify_registration(
            credential=data, challenge_b64=row.challenge, rp_id=rp_id, origin=origin
        )
    except Exception:
        mfa_service.challenge_failed(
            db,
            row,
            code="passkey_registration_failed",
            message="The passkey could not be registered",
        )
    cred_id = bytes_to_base64url(verified.credential_id)
    clash = db.execute(
        select(WebAuthnCredential).where(WebAuthnCredential.credential_id == cred_id)
    ).scalar_one_or_none()
    if clash is not None:
        raise ApiError(409, "passkey_exists", "This passkey is already registered")
    transports = []
    raw_response = data.get("response") or {}
    raw_transports = raw_response.get("transports") if isinstance(raw_response, dict) else None
    if isinstance(raw_transports, list):
        transports = [str(t) for t in raw_transports][:8]
    name = (payload.name or "Passkey").strip()[:64] or "Passkey"
    record = WebAuthnCredential(
        user_id=user.id,
        credential_id=cred_id,
        public_key=bytes_to_base64url(verified.credential_public_key),
        sign_count=int(getattr(verified, "sign_count", 0) or 0),
        name=name,
        transports=transports,
        aaguid=str(getattr(verified, "aaguid", "") or ""),
    )
    db.add(record)
    mfa_service.consume_challenge(row)
    audit_record(
        db,
        "auth.passkey_registered",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        detail={"name": name},
    )
    db.commit()
    db.refresh(record)
    return WebAuthnCredentialOut.model_validate(record)


@router.delete("/mfa/passkeys/{passkey_id}", status_code=204)
async def passkey_delete(
    passkey_id: int,
    payload: PasswordConfirmIn,
    request: Request,
    response: Response,
    db: DbSession,
    user: CurrentUser,
    _csrf: Annotated[None, CsrfGuard],
) -> Response:
    """Remove one registered passkey (password re-check)."""
    _require_password(payload, user)
    record = db.execute(
        select(WebAuthnCredential).where(
            WebAuthnCredential.id == passkey_id,
            WebAuthnCredential.user_id == user.id,
        )
    ).scalar_one_or_none()
    if record is None:
        raise ApiError(404, "not_found", "That passkey does not exist")
    db.delete(record)
    audit_record(
        db,
        "auth.passkey_deleted",
        actor=user,
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    response.status_code = 204
    return response
