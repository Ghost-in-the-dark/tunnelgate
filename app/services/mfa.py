"""Second-factor primitives: TOTP (RFC 6238), recovery codes and WebAuthn helpers.

Everything security-sensitive about MFA lives here so the API handlers stay thin:

* TOTP is 6 digits, 30-second steps, HMAC-SHA1 - what every authenticator app expects.
  The secret is 160 random bits, stored only AES-GCM encrypted (app.security.encrypt_secret).
  Verification accepts the current step and one step either side for clock skew, but never
  re-accepts a step that was already spent (last_used_step), so a captured code is useless.
* Recovery codes are 10 single-use codes, stored only as SHA-256 hashes; comparison is
  constant-time (hash_token + tokens_equal).
* WebAuthn is delegated to the py_webauthn library; the relying party id and expected origin
  come from the panel's public origin (TUNNELGATE_PUBLIC_URL or its documented fallback),
  never from the incoming Host header, so a forged Host cannot change what is verified.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from datetime import timedelta
from urllib.parse import quote, urlsplit

import segno
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import utcnow
from ..errors import ApiError
from ..models import MfaChallenge, RecoveryCode, User, UserTotp, WebAuthnCredential
from ..security import hash_token, new_token, tokens_equal

# A sign-in challenge is short-lived: long enough to reach for a phone or a passkey, short
# enough that an abandoned password step is not a standing credential.
CHALLENGE_TTL = timedelta(minutes=5)
MAX_CHALLENGE_ATTEMPTS = 5
RECOVERY_CODE_COUNT = 10
TOTP_STEP_SECONDS = 30
TOTP_DIGITS = 6
TOTP_ISSUER = "TunnelGate"

RECOVERY_CODE_ALPHABET = "abcdefghjk"  # token_hex is fine but letters-only is easier to read


def _base32_decode(secret: str) -> bytes:
    pad = "=" * ((8 - len(secret) % 8) % 8)
    return base64.b32decode(secret.upper() + pad)


def totp_secret() -> str:
    """160 bits of randomness, base32, no padding (what authenticator apps expect)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret: bytes, counter: int) -> str:
    digest = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % (10**TOTP_DIGITS):0{TOTP_DIGITS}d}"


def totp_code(secret: str, step: int | None = None) -> str:
    """The code for one counter step (current step when omitted). Exposed for tests."""
    if step is None:
        step = int(time.time() // TOTP_STEP_SECONDS)
    return _hotp(_base32_decode(secret), step)


def current_totp_step() -> int:
    return int(time.time() // TOTP_STEP_SECONDS)


def verify_totp(secret: str, code: str, last_used_step: int | None) -> tuple[bool, int | None]:
    """Check a TOTP code with one step of clock skew and replay protection.

    Returns (ok, step). Only a step strictly greater than last_used_step is accepted, so
    replaying a code that already signed someone in (or re-entering the same code into
    enrolment) fails even from another session.
    """
    candidate = str(code or "").strip().replace(" ", "")
    if len(candidate) != TOTP_DIGITS or not candidate.isdigit():
        return False, None
    try:
        key = _base32_decode(secret)
    except Exception:
        return False, None
    current = current_totp_step()
    for delta in (0, -1, 1):
        step = current + delta
        if last_used_step is not None and step <= last_used_step:
            continue
        if hmac.compare_digest(_hotp(key, step), candidate):
            return True, step
    return False, None


def totp_uri(secret: str, username: str) -> str:
    label = quote(f"{TOTP_ISSUER}:{username}", safe=":")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(TOTP_ISSUER)}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP_SECONDS}"
    )


def totp_qr_svg(uri: str) -> str:
    """A data: URI holding an SVG QR code; the CSP already allows img-src data:."""
    return segno.make(uri, error="m").svg_data_uri(scale=4)


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Single-use codes shown once at enrolment; only their hashes are stored."""
    out: list[str] = []
    seen: set[str] = set()
    while len(out) < count:
        code = f"{secrets.token_hex(2)}-{secrets.token_hex(2)}"
        if code not in seen:
            seen.add(code)
            out.append(code)
    return out


def normalise_recovery_code(code: str) -> str:
    """Case, spaces and dashes are ignored so a user can type the code however they read it."""
    return "".join(ch for ch in str(code or "").lower() if ch.isalnum())


def hash_recovery_code(code: str) -> str:
    return hash_token(normalise_recovery_code(code))


def user_totp(db: Session, user_id: int) -> UserTotp | None:
    return db.execute(select(UserTotp).where(UserTotp.user_id == user_id)).scalar_one_or_none()


def user_passkeys(db: Session, user_id: int) -> list[WebAuthnCredential]:
    return list(
        db.execute(
            select(WebAuthnCredential)
            .where(WebAuthnCredential.user_id == user_id)
            .order_by(WebAuthnCredential.created_at, WebAuthnCredential.id)
        )
        .scalars()
        .all()
    )


def recovery_codes_remaining(db: Session, user_id: int) -> int:
    return int(
        db.execute(
            select(func.count(RecoveryCode.id)).where(
                RecoveryCode.user_id == user_id,
                RecoveryCode.used_at.is_(None),
            )
        ).scalar_one()
    )


def mfa_methods(db: Session, user_id: int) -> list[str]:
    """Which second factors a password sign-in for this user may still use."""
    methods: list[str] = []
    totp = user_totp(db, user_id)
    if totp is not None and totp.enabled:
        methods.append("totp")
    if user_passkeys(db, user_id):
        methods.append("passkey")
    if recovery_codes_remaining(db, user_id) > 0:
        methods.append("recovery")
    return methods


def user_has_mfa(db: Session, user_id: int) -> bool:
    return bool(mfa_methods(db, user_id))


def create_challenge(
    db: Session,
    *,
    user_id: int | None,
    username: str | None,
    purpose: str,
    method: str = "totp",
    challenge: str | None = None,
) -> tuple[str, MfaChallenge]:
    """Mint a single-use, short-lived challenge token (only its hash is stored)."""
    token = new_token()
    row = MfaChallenge(
        token_hash=hash_token(token),
        user_id=user_id,
        username=username,
        purpose=purpose,
        method=method,
        challenge=challenge,
        expires_at=utcnow() + CHALLENGE_TTL,
    )
    db.add(row)
    db.flush()
    return token, row


def load_challenge(db: Session, token: str, *, purposes: tuple[str, ...]) -> MfaChallenge:
    """Look up a live challenge, or raise 401 mfa_expired (unknown, spent, stale, locked)."""
    if not token:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    row = db.execute(
        select(MfaChallenge).where(MfaChallenge.token_hash == hash_token(token))
    ).scalar_one_or_none()
    expired = (
        row is None
        or row.used_at is not None
        or row.expires_at <= utcnow()
        or row.purpose not in purposes
    )
    if expired:
        raise ApiError(401, "mfa_expired", "This sign-in attempt has expired; sign in again")
    if row.attempts >= MAX_CHALLENGE_ATTEMPTS:
        row.used_at = utcnow()
        db.commit()
        raise ApiError(401, "mfa_expired", "Too many incorrect attempts; sign in again")
    return row


def challenge_failed(
    db: Session,
    row: MfaChallenge,
    *,
    code: str = "mfa_failed",
    message: str = "That code is not valid",
) -> None:
    """Count one bad attempt; when the cap is reached the challenge is burned."""
    row.attempts += 1
    if row.attempts >= MAX_CHALLENGE_ATTEMPTS:
        row.used_at = utcnow()
        db.commit()
        raise ApiError(401, "mfa_expired", "Too many incorrect attempts; sign in again")
    db.commit()
    raise ApiError(401, code, message)


def consume_challenge(row: MfaChallenge) -> None:
    row.used_at = utcnow()


# --------------------------------------------------------------------------- WebAuthn


def relying_party(settings) -> tuple[str, str]:
    """(rp_id, expected_origin) from the public origin, never from the Host header."""
    from .proxy import public_origin

    origin = public_origin(settings)
    host = urlsplit(origin).hostname
    if not host:
        raise ApiError(500, "server_error", "Cannot determine the panel origin for WebAuthn")
    return host, origin


def _transports_for(credential: WebAuthnCredential) -> list:
    from webauthn.helpers.structs import AuthenticatorTransport

    out = []
    for raw in credential.transports or []:
        try:
            out.append(AuthenticatorTransport(str(raw).upper()))
        except ValueError:
            continue
    return out


def registration_options(*, user: User, rp_id: str, challenge: bytes) -> dict:
    """PublicKeyCredentialCreationOptions for enrolling a new passkey.

    Deliberately no excludeCredentials: synced passkeys (Google Password Manager,
    iCloud Keychain) are present on every signed-in device, and Chrome then rejects
    creation with InvalidStateError before the user can approve it - so an account that
    already had one passkey could never add another from a phone. Uniqueness by
    credential id is still enforced when the response is verified.
    """
    import json

    from webauthn import generate_registration_options
    from webauthn.helpers import options_to_json
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    options = generate_registration_options(
        rp_id=rp_id,
        rp_name=TOTP_ISSUER,
        user_id=str(user.id).encode(),
        user_name=user.username,
        user_display_name=user.display_name or user.username,
        challenge=challenge,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
    )
    return json.loads(options_to_json(options))


def authentication_options(
    *, rp_id: str, existing: list[WebAuthnCredential], challenge: bytes
) -> dict:
    """PublicKeyCredentialRequestOptions for signing in with a registered passkey."""
    import json

    from webauthn import generate_authentication_options
    from webauthn.helpers import base64url_to_bytes, options_to_json
    from webauthn.helpers.structs import (
        PublicKeyCredentialDescriptor,
        UserVerificationRequirement,
    )

    allow = [
        PublicKeyCredentialDescriptor(
            id=base64url_to_bytes(c.credential_id), transports=_transports_for(c) or None
        )
        for c in existing
    ]
    options = generate_authentication_options(
        rp_id=rp_id,
        challenge=challenge,
        allow_credentials=allow or None,
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return json.loads(options_to_json(options))


def verify_registration(*, credential, challenge_b64: str, rp_id: str, origin: str):
    """Run py_webauthn registration verification; raises on any structural or crypto error."""
    from webauthn import verify_registration_response
    from webauthn.helpers import base64url_to_bytes

    return verify_registration_response(
        credential=credential,
        expected_challenge=base64url_to_bytes(challenge_b64),
        expected_rp_id=rp_id,
        expected_origin=origin,
        require_user_presence=True,
        require_user_verification=False,
    )


def verify_authentication(
    *, credential, challenge_b64: str, rp_id: str, origin: str, public_key: str, sign_count: int
):
    """Run py_webauthn assertion verification against the stored public key."""
    from webauthn import verify_authentication_response
    from webauthn.helpers import base64url_to_bytes

    return verify_authentication_response(
        credential=credential,
        expected_challenge=base64url_to_bytes(challenge_b64),
        expected_rp_id=rp_id,
        expected_origin=origin,
        credential_public_key=base64url_to_bytes(public_key),
        credential_current_sign_count=sign_count,
        require_user_verification=False,
    )


def parse_authentication_credential(credential):
    from webauthn.helpers import parse_authentication_credential_json

    return parse_authentication_credential_json(credential)


def parse_registration_credential(credential):
    from webauthn.helpers import parse_registration_credential_json

    return parse_registration_credential_json(credential)


def constant_time_code_equal(a: str, b: str) -> bool:
    return tokens_equal(a, b)
