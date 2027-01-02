"""MFA tests: TOTP enrolment and sign-in, recovery codes, passkey registration and
passwordless passkey sign-in, driven through a software authenticator.

The software authenticator builds real WebAuthn attestation/assertion payloads (P-256 key,
CBOR authData, clientDataJSON) so py_webauthn's parser and cryptographic checks run for real
instead of being stubbed out.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from app.services import mfa as mfa_service

ADMIN_PASSWORD = "admin-t3st-pass"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


class SoftAuthenticator:
    """Minimal FIDO2 authenticator: one P-256 credential, "none" attestation, sign counter."""

    def __init__(self, rp_id: str) -> None:
        self.rp_id = rp_id
        self.key = ec.generate_private_key(ec.SECP256R1())
        public = self.key.public_key().public_numbers()
        self.credential_id = os.urandom(32)
        self.sign_count = 0
        cok = cbor2.dumps(
            {
                1: 2,
                3: -7,
                -1: 1,
                -2: public.x.to_bytes(32, "big"),
                -3: public.y.to_bytes(32, "big"),
            }
        )
        self.credential_public_key = cok
        self.flags = 0x45  # user present + user verified + attested credential data

    def attestation(self, options: dict) -> dict:
        challenge = options["challenge"]
        rp_id_hash = hashlib.sha256(self.rp_id.encode()).digest()
        auth_data = (
            rp_id_hash
            + bytes([self.flags])
            + struct.pack(">I", self.sign_count)
            + b"\x00" * 16  # AAGUID
            + struct.pack(">H", len(self.credential_id))
            + self.credential_id
            + self.credential_public_key
        )
        attestation_object = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        client_data = json.dumps(
            {
                "type": "webauthn.create",
                "challenge": challenge,
                "origin": options.get("_origin", "http://testserver"),
                "crossOrigin": False,
            }
        ).encode()
        return {
            "id": _b64url(self.credential_id),
            "rawId": _b64url(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64url(client_data),
                "attestationObject": _b64url(attestation_object),
                "transports": ["usb"],
            },
        }

    def assertion(self, options: dict) -> dict:
        challenge = options["challenge"]
        rp_id_hash = hashlib.sha256(self.rp_id.encode()).digest()
        self.sign_count += 1
        auth_data = rp_id_hash + bytes([0x05]) + struct.pack(">I", self.sign_count)
        client_data = json.dumps(
            {
                "type": "webauthn.get",
                "challenge": challenge,
                "origin": options.get("_origin", "http://testserver"),
                "crossOrigin": False,
            }
        ).encode()
        signature = self.key.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "id": _b64url(self.credential_id),
            "rawId": _b64url(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": _b64url(client_data),
                "authenticatorData": _b64url(auth_data),
                "signature": _b64url(signature),
            },
        }


def _login(client, username="admin", password=ADMIN_PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def _refresh_csrf(client) -> None:
    """A fresh login rewrites the CSRF cookie; mirror it into the header like the SPA does."""
    from app.config import get_settings

    settings = get_settings()
    token = client.cookies.get(settings.csrf_cookie_name)
    if token:
        client.headers[settings.csrf_header] = token


def _login_and_refresh(client, username="admin", password=ADMIN_PASSWORD):
    r = _login(client, username=username, password=password)
    _refresh_csrf(client)
    return r


def _logout(client) -> None:
    r = client.post("/api/auth/logout")
    assert r.status_code == 204, r.text


def _rp_id(settings) -> str:
    """The WebAuthn relying-party ID the app derives from the configured public origin."""
    from urllib.parse import urlsplit

    from app.services.proxy import public_origin

    return urlsplit(public_origin(settings)).hostname or "testserver"


def _next_code(secret: str) -> str:
    """The code for the step after the one enrolment spent (replay protection refuses the same)."""
    return mfa_service.totp_code(secret, mfa_service.current_totp_step() + 1)


def _enable_totp(client) -> tuple[str, list[str]]:
    """Complete the mandatory enrolment at sign-in and return the secret and recovery codes."""
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("mfa_enrolment_required") is True, body
    token = body["challenge_token"]
    r = client.post(
        "/api/auth/mfa/enrol/totp/setup",
        json={"challenge_token": token, "password": ADMIN_PASSWORD},
    )
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    code = mfa_service.totp_code(secret)
    r = client.post(
        "/api/auth/mfa/enrol/totp/enable",
        json={"challenge_token": token, "code": code},
    )
    assert r.status_code == 200, r.text
    _refresh_csrf(client)
    return secret, r.json()["recovery_codes"]


def test_totp_enrolment_and_sign_in(admin_client):
    _logout(admin_client)
    secret, codes = _enable_totp(admin_client)
    assert len(codes) == 10
    status = admin_client.get("/api/auth/mfa").json()
    assert status["enabled"] is True
    assert status["totp_enabled"] is True
    assert status["recovery_codes_remaining"] == 10

    admin_client.post("/api/auth/logout")
    r = _login_and_refresh(admin_client)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mfa_required"] is True
    assert "totp" in body["methods"]
    assert "recovery" in body["methods"]
    # No session cookie yet: the password step alone is not a login.
    assert "tg_session" not in admin_client.cookies

    code = _next_code(secret)
    r = admin_client.post(
        "/api/auth/mfa/verify/totp", json={"challenge_token": body["challenge_token"], "code": code}
    )
    assert r.status_code == 200, r.text
    assert r.json()["user"]["username"] == "admin"
    me = admin_client.get("/api/auth/me")
    assert me.status_code == 200


def test_enrolment_requires_the_password_and_a_valid_code(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    token = r.json()["challenge_token"]

    r = client.post(
        "/api/auth/mfa/enrol/totp/setup",
        json={"challenge_token": token, "password": "not-the-password"},
    )
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "invalid_credentials"

    r = client.post(
        "/api/auth/mfa/enrol/totp/setup",
        json={"challenge_token": token, "password": ADMIN_PASSWORD},
    )
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]

    code = mfa_service.totp_code(secret)
    wrong = "000000" if code != "000000" else "111111"
    r = client.post(
        "/api/auth/mfa/enrol/totp/enable", json={"challenge_token": token, "code": wrong}
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "mfa_failed"
    # A failed first code must not enable the factor or open a session.
    assert "tg_session" not in client.cookies
    assert client.get("/api/auth/me").status_code == 401

    r = client.post(
        "/api/auth/mfa/enrol/totp/enable", json={"challenge_token": token, "code": code}
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is True
    assert len(body["recovery_codes"]) == 10
    assert "tg_session" in client.cookies
    assert client.get("/api/auth/me").status_code == 200


def test_an_enrolment_challenge_is_not_a_login_challenge(client):
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    token = r.json()["challenge_token"]
    r = client.post("/api/auth/mfa/verify/totp", json={"challenge_token": token, "code": "123456"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "mfa_expired"
    assert "tg_session" not in client.cookies


def test_an_enrolment_token_is_not_a_panel_session(client):
    """The enrolment challenge is a credential for the enrol endpoints only.

    Presenting it as the session cookie (or on a route that is not an enrol endpoint) must
    not authenticate anything: it is a one-purpose challenge row, never a PanelSession.
    """
    r = client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("mfa_enrolment_required") is True
    token = body["challenge_token"]
    assert "tg_session" not in client.cookies

    # Use the token as the panel session cookie on every session-guarded route.
    client.cookies.set("tg_session", token)
    for method, path, payload in (
        ("GET", "/api/auth/me", None),
        ("GET", "/api/auth/pin", None),
        ("GET", "/api/auth/mfa", None),
        ("GET", "/api/v1/routers", None),
        ("POST", "/api/v1/routers", {"name": "not-allowed"}),
    ):
        r = client.request(method, path, json=payload)
        assert r.status_code == 401, (
            f"{method} {path} accepted the enrolment token: {r.status_code} {r.text}"
        )
    client.cookies.clear()

    # The only place the token is accepted is the enrolment endpoint itself.
    r = client.post(
        "/api/auth/mfa/enrol/totp/setup",
        json={"challenge_token": token, "password": ADMIN_PASSWORD},
    )
    assert r.status_code == 200, r.text


def test_a_login_challenge_is_not_a_panel_session(admin_client):
    """A second-factor challenge (purpose login) is equally not a session cookie."""
    _enable_totp(admin_client)
    admin_client.post("/api/auth/logout")
    r = admin_client.post("/api/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("mfa_required") is True
    token = body["challenge_token"]
    admin_client.cookies.set("tg_session", token)
    for path in ("/api/auth/me", "/api/auth/pin", "/api/auth/mfa", "/api/v1/routers"):
        r = admin_client.get(path)
        assert r.status_code == 401, f"GET {path} accepted the login challenge: {r.status_code}"
    admin_client.cookies.clear()
    r = admin_client.post(
        "/api/auth/mfa/verify/totp", json={"challenge_token": token, "code": "000000"}
    )
    assert r.status_code in (401, 403)
    assert r.json()["error"]["code"] == "mfa_failed"


def test_totp_rejects_wrong_and_replayed_code(admin_client):
    secret, _ = _enable_totp(admin_client)
    admin_client.post("/api/auth/logout")
    r = _login_and_refresh(admin_client)
    body = r.json()
    code = _next_code(secret)
    wrong = "000000" if code != "000000" else "111111"
    r = admin_client.post(
        "/api/auth/mfa/verify/totp",
        json={"challenge_token": body["challenge_token"], "code": wrong},
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "mfa_failed"
    r = admin_client.post(
        "/api/auth/mfa/verify/totp", json={"challenge_token": body["challenge_token"], "code": code}
    )
    assert r.status_code == 200
    admin_client.post("/api/auth/logout")
    # Same code cannot be replayed on a fresh challenge: the step is already spent.
    r = _login_and_refresh(admin_client)
    body = r.json()
    r = admin_client.post(
        "/api/auth/mfa/verify/totp", json={"challenge_token": body["challenge_token"], "code": code}
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "mfa_failed"


def test_recovery_code_is_single_use(admin_client):
    _secret, codes = _enable_totp(admin_client)
    admin_client.post("/api/auth/logout")
    body = _login_and_refresh(admin_client).json()
    r = admin_client.post(
        "/api/auth/mfa/verify/recovery",
        json={"challenge_token": body["challenge_token"], "code": codes[0]},
    )
    assert r.status_code == 200, r.text
    status = admin_client.get("/api/auth/mfa").json()
    assert status["recovery_codes_remaining"] == 9
    admin_client.post("/api/auth/logout")
    body = _login_and_refresh(admin_client).json()
    r = admin_client.post(
        "/api/auth/mfa/verify/recovery",
        json={"challenge_token": body["challenge_token"], "code": codes[0]},
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "mfa_failed"


def test_passkey_registration_and_passwordless_login(admin_client, settings):
    from app.services.proxy import public_origin

    rp_id = _rp_id(settings)
    auth = SoftAuthenticator(rp_id)
    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/options", json={"password": ADMIN_PASSWORD}
    )
    assert r.status_code == 200, r.text
    payload = r.json()
    options = payload["options"]
    options["_origin"] = public_origin(settings)
    credential = auth.attestation(options)
    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/verify",
        json={
            "challenge_token": payload["challenge_token"],
            "credential": credential,
            "name": "YubiKey",
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "YubiKey"
    status = admin_client.get("/api/auth/mfa").json()
    assert status["enabled"] is True
    assert len(status["passkeys"]) == 1

    admin_client.post("/api/auth/logout")
    r = admin_client.post("/api/auth/passkey/options", json={"username": "admin"})
    assert r.status_code == 200, r.text
    payload = r.json()
    options = payload["options"]
    assert options["allowCredentials"]
    options["_origin"] = public_origin(settings)
    assertion = auth.assertion(options)
    r = admin_client.post(
        "/api/auth/passkey/verify",
        json={"challenge_token": payload["challenge_token"], "credential": assertion},
    )
    assert r.status_code == 200, r.text
    assert r.json()["user"]["username"] == "admin"
    assert admin_client.get("/api/auth/me").status_code == 200


def test_passkey_second_factor_after_password(admin_client, settings):
    from app.services.proxy import public_origin

    auth = SoftAuthenticator(_rp_id(settings))
    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/options", json={"password": ADMIN_PASSWORD}
    )
    payload = r.json()
    payload["options"]["_origin"] = public_origin(settings)
    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/verify",
        json={
            "challenge_token": payload["challenge_token"],
            "credential": auth.attestation(payload["options"]),
            "name": "Laptop",
        },
    )
    assert r.status_code == 200, r.text
    admin_client.post("/api/auth/logout")

    body = _login_and_refresh(admin_client).json()
    assert body["mfa_required"] is True
    assert "passkey" in body["methods"]
    r = admin_client.post(
        "/api/auth/mfa/passkey/options", json={"challenge_token": body["challenge_token"]}
    )
    assert r.status_code == 200, r.text
    options = r.json()["options"]
    options["_origin"] = public_origin(settings)
    r = admin_client.post(
        "/api/auth/mfa/passkey/verify",
        json={
            "challenge_token": body["challenge_token"],
            "credential": auth.assertion(options),
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["user"]["username"] == "admin"


def test_passkey_login_unknown_user_same_answer_as_no_passkey(client):
    r = client.post("/api/auth/passkey/options", json={"username": "nobody-at-all"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "passkey_not_registered"


def test_passkey_registration_options_never_exclude_synced_credentials(admin_client, settings):
    """A synced passkey (Google Password Manager) is present on every signed-in device.

    Sending it in excludeCredentials makes Chrome reject the next registration with
    InvalidStateError before the user can approve, which is how the Android phone could
    never add a second passkey."""
    from app.services.proxy import public_origin

    auth = SoftAuthenticator(_rp_id(settings))
    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/options", json={"password": ADMIN_PASSWORD}
    )
    assert r.status_code == 200, r.text
    payload = r.json()
    credential = auth.attestation({**payload["options"], "_origin": public_origin(settings)})
    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/verify",
        json={
            "challenge_token": payload["challenge_token"],
            "credential": credential,
            "name": "Phone",
        },
    )
    assert r.status_code == 200, r.text

    r = admin_client.post(
        "/api/auth/mfa/passkeys/register/options", json={"password": ADMIN_PASSWORD}
    )
    assert r.status_code == 200, r.text
    options = r.json()["options"]
    assert options.get("excludeCredentials", []) == []


def test_management_requires_password_and_session(admin_client):
    r = admin_client.post("/api/auth/mfa/totp/setup", json={"password": "wrong-password"})
    assert r.status_code == 403
    r = admin_client.get("/api/auth/mfa")
    assert r.status_code == 200
    r = admin_client.post("/api/auth/mfa/recovery/regenerate", json={"password": ADMIN_PASSWORD})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "mfa_not_enabled"


def test_challenge_is_burned_after_five_failures(admin_client):
    _secret, _codes = _enable_totp(admin_client)
    admin_client.post("/api/auth/logout")
    body = _login_and_refresh(admin_client).json()
    token = body["challenge_token"]
    for _ in range(5):
        r = admin_client.post(
            "/api/auth/mfa/verify/totp", json={"challenge_token": token, "code": "000000"}
        )
        assert r.status_code == 401
    # After the cap the token is spent even if a correct code arrives.
    r = admin_client.post(
        "/api/auth/mfa/verify/totp",
        json={"challenge_token": token, "code": _next_code(_secret)},
    )
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "mfa_expired"
