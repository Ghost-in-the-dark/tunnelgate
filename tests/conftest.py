"""Shared pytest fixtures: isolated temp DB + settings, TestClient, logged-in clients."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest

# Keep tests hermetic: never inherit a developer's .env.
os.environ.setdefault("TUNNELGATE_ENV_FILE", "/nonexistent/.env")

from fastapi.testclient import TestClient

from app.config import Settings, get_settings, set_settings_override, utcnow
from app.db import init_db, reset_for_tests, session_scope
from app.main import create_app
from app.schemas import UserOut
from app.security import hash_password

ADMIN_PASSWORD = "admin-t3st-pass"

# Known TOTP seed (RFC 6238 test vector, base32) the test provisioning helper installs. It only
# has to be a valid base32 seed; the MFA/PIN gate checks row presence, not a live code, and the
# tests that sign in through the MFA endpoint enrol their own authenticator.
PROVISIONED_TOTP_SECRET = "JBSWY3DPEHPK3PXP"


def provision_pin_mfa(
    user_id: int, *, pin: str = "123456", recent: bool = True, session_ids: list[str] | None = None
) -> None:
    """Give an existing account an enabled TOTP row and a PIN row without using the API.

    The PIN/MFA gate requires an enrolled second factor and a recently verified PIN to open a
    console or LuCI. A test that logs a password-only account in and then calls one of those
    routes would be refused, so it provisions the account right after login. This deliberately
    does NOT go through the login MFA challenge: tests that exercise MFA sign-in need an
    account with no second factor until they enrol one, so calling this must be opt-in.
    """
    from datetime import timedelta

    from app.config import utcnow
    from app.models import UserPin, UserPinPass, UserTotp
    from app.security import encrypt_secret

    with session_scope() as s:
        if s.get(UserTotp, user_id) is None:
            s.add(
                UserTotp(
                    user_id=user_id,
                    secret_encrypted=encrypt_secret(PROVISIONED_TOTP_SECRET, get_settings()),
                    enabled=True,
                    enabled_at=utcnow(),
                )
            )
        row = s.get(UserPin, user_id)
        if row is None:
            row = UserPin(user_id=user_id, pin_hash=hash_password(pin))
            s.add(row)
        if recent:
            row.last_verified_at = utcnow()
        else:
            row.last_verified_at = utcnow() - timedelta(seconds=3600)
        row.failed_attempts = 0
        row.locked_until = None
        # The reuse window is per panel session now: without explicit session_ids, give every
        # live session of the account a pass row (when 'recent') so an existing test that
        # logs in first and provisions afterwards behaves like the session that proved the
        # PIN. A test that exercises the per-session rule passes the ids it means.
        from app.models import PanelSession

        if session_ids is None and recent:
            session_ids = [
                sid
                for (sid,) in s.query(PanelSession.id).filter(
                    PanelSession.user_id == user_id,
                    PanelSession.revoked_at.is_(None),
                    PanelSession.expires_at > utcnow(),
                )
            ]
        for session_id in session_ids or []:
            existing = s.get(UserPinPass, (user_id, session_id))
            if existing is None:
                s.add(
                    UserPinPass(
                        user_id=user_id,
                        session_id=session_id,
                        verified_at=utcnow() if recent else utcnow() - timedelta(seconds=3600),
                    )
                )
        s.flush()


def provision_pin_mfa_for_username(username: str, **kwargs) -> None:
    """Resolve a username to its id and provision MFA+PIN rows for it."""
    from app.models import User

    with session_scope() as s:
        user = s.query(User).filter_by(username=username).one_or_none()
        user_id = user.id if user is not None else None
    if user_id is not None:
        provision_pin_mfa(user_id, **kwargs)


def make_settings(tmp_path: Path, **overrides) -> Settings:
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    params = {
        "env": "test",
        "db_url": "sqlite:///" + str(tmp_path / "test.db"),
        "data_dir": data,
        "authorized_keys_path": data / "authorized_keys",
        "proxy_routes_path": data / "tunnelgate.routes.conf",
        "panel_url": "http://testserver",
        "panel_host": "panel.test",
        "cookie_secure": False,
        "admin_password": ADMIN_PASSWORD,
        "login_rate_limit": 1000,
        "cookie_name": "tg_session",
        "port_min": 20000,
        "port_max": 20050,
        "console_port_min": 25000,
        "console_port_max": 25050,
        "console_enabled": True,
        "secret_key": "test-secret-key",
        "proxy_driver": "none",
        "ssh_host": "127.0.0.1",
        "ssh_port": 22,
        "ssh_user": "tunnelgate",
        "bootstrap_ttl_minutes": 15,
        "tunnel_poll_seconds": 3600,
        "require_health_for_online": False,
    }
    params.update(overrides)
    return Settings(**params)


@pytest.fixture(autouse=True)
def _cheap_scrypt(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Hash passwords with cheaper scrypt parameters during the test run.

    The production policy is n=2**16 (about four times slower than n=2**14); the suite hashes
    passwords on almost every sign-in and PIN flow, which made the run several minutes longer.
    tests/test_security.py checks the real policy and keeps the production cost.
    """
    if Path(request.node.path).name == "test_security.py":
        return
    from app import security

    monkeypatch.setattr(security, "SCRYPT_N", 2**14)
    monkeypatch.setattr(security, "SCRYPT_R", 8)
    monkeypatch.setattr(security, "SCRYPT_P", 1)


@pytest.fixture()
def settings(tmp_path: Path) -> Iterator[Settings]:
    s = make_settings(tmp_path)
    set_settings_override(s)
    reset_for_tests()
    init_db(s.db_url)
    _reset_runtime_state()
    yield s
    reset_for_tests()
    set_settings_override(None)


@pytest.fixture()
def app(settings: Settings):
    return create_app(settings, use_monitor=False)


@pytest.fixture()
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def db(settings: Settings):
    with session_scope() as session:
        yield session


def mint_session(client: TestClient, username: str = "admin"):
    """Attach a valid panel session to the client without going through sign-in.

    Sign-in always demands a second factor, so an admin fixture that needs to stay MFA-less
    (the MFA and PIN tests enrol and verify the factor themselves) creates the session row
    directly and mirrors both cookies into the client, exactly what a completed login would
    have left in the jar.
    """
    from app.models import PanelSession, User
    from app.security import hash_token, new_token

    token = new_token()
    csrf_token = new_token(24)
    with session_scope() as s:
        user = s.query(User).filter_by(username=username).one_or_none()
        assert user is not None, f"no such user: {username}"
        sess = PanelSession(
            user_id=user.id,
            token_hash=hash_token(token),
            csrf_token=csrf_token,
            expires_at=utcnow().replace(year=utcnow().year + 1),
        )
        s.add(sess)
        s.flush()
        session_id = sess.id
        s.expunge(user)
    settings = get_settings()
    # Same domain/path the login response would carry, so a later login that rewrites the
    # cookies does not leave a second, domainless copy under the same name.
    _set_client_cookie(client, settings.cookie_name, token)
    _set_client_cookie(client, settings.csrf_cookie_name, csrf_token)
    client.headers[settings.csrf_header] = csrf_token
    client.csrf_token = csrf_token  # type: ignore[attr-defined]
    client.session_id = session_id  # type: ignore[attr-defined]
    return user


def current_session_id(client: TestClient) -> str | None:
    """The panel session id behind the client's tg_session cookie, if it holds one."""
    from app.models import PanelSession
    from app.security import hash_token

    token = _cookie_value(client, get_settings().cookie_name)
    if not token:
        return None
    with session_scope() as s:
        return s.query(PanelSession.id).filter_by(token_hash=hash_token(token)).scalar_one_or_none()


def login_and_enrol(client: TestClient, username: str, password: str, *, enrol: bool = True):
    """Sign in the way the panel requires now: password, then a second factor.

    For an account with no factor, POST /login answers mfa_enrolment_required instead of a
    session; this completes the TOTP enrolment through the enrolment routes and leaves the
    client signed in. Returns the final response of the last call.
    """
    from app.services.mfa import totp_code

    r = client.post("/api/auth/login", json={"username": username, "password": password})
    if r.status_code != 200 or not r.json().get("mfa_enrolment_required"):
        _sync_csrf(client)
        return r
    if not enrol:
        return r
    token = r.json()["challenge_token"]
    setup = client.post(
        "/api/auth/mfa/enrol/totp/setup",
        json={"challenge_token": token, "password": password},
    )
    assert setup.status_code == 200, setup.text
    secret = setup.json()["secret"]
    enable = client.post(
        "/api/auth/mfa/enrol/totp/enable",
        json={"challenge_token": token, "code": totp_code(secret)},
    )
    _sync_csrf(client)
    return enable


def _set_client_cookie(client: TestClient, name: str, value: str) -> None:
    client.cookies.set(name, value, domain="testserver.local", path="/")


def _cookie_value(client: TestClient, name: str) -> str | None:
    """Last value the jar holds under that name, even if several domains carry one."""
    value = None
    for cookie in client.cookies.jar:
        if cookie.name == name:
            value = cookie.value
    return value


def _sync_csrf(client: TestClient) -> None:
    """Copy the csrf cookie login wrote into the header, like the SPA does per request."""
    token = _cookie_value(client, get_settings().csrf_cookie_name)
    if token:
        client.headers[settings_csrf_header()] = token


@pytest.fixture()
def admin_client(client: TestClient) -> TestClient:
    user = mint_session(client, "admin")
    client.user = UserOut.model_validate(user).model_dump()  # type: ignore[attr-defined]
    return client


def _reset_runtime_state() -> None:
    """Clear module-level state (rate limiters, ticket stores) between tests."""
    import importlib

    for mod_name, attrs in (
        ("app.api.auth", ("LOGIN_LIMITER", "_LIMITER")),
        ("app.api.bootstrap", ("EXCHANGE_LIMITER",)),
        ("app.api.mfa", ("MFA_LIMITER",)),
        ("app.api.pin", ("PIN_LIMITER",)),
        ("app.services.console", ("TICKETS", "SESSIONS")),
        ("app.services.launch", ("TICKETS",)),
    ):
        try:
            mod = importlib.import_module(mod_name)
        except Exception:  # pragma: no cover - module may not exist yet
            continue
        for attr in attrs:
            obj = getattr(mod, attr, None)
            if obj is not None and hasattr(obj, "clear"):
                obj.clear()
            elif obj is not None and hasattr(obj, "reset"):
                obj.reset()
    # The update check caches its last answer in process memory; a test that fakes the feed
    # must not leak that snapshot into the next one.
    try:
        from app.services import update_check

        update_check.reset_for_tests()
    except Exception:  # pragma: no cover - module may not exist yet
        pass


def settings_csrf_header() -> str:
    from app.config import get_settings

    return get_settings().csrf_header


@pytest.fixture()
def api(admin_client: TestClient):
    """Thin helper around the admin client for creating routers in tests."""

    class Helper:
        def __init__(self, c: TestClient) -> None:
            self.c = c

        def create_router(self, name: str = "Router One", **kw):
            payload = {"name": name, **kw}
            r = self.c.post("/api/v1/routers", json=payload)
            assert r.status_code == 201, r.text
            return r.json()

        def exchange(self, token: str, report: dict | None = None):
            return self.c.post(
                "/api/v1/routers/bootstrap/exchange",
                headers={"X-Bootstrap-Token": token},
                json=report or {"hostname": "test-router", "openwrt_version": "23.05.5"},
            )

    return Helper(admin_client)


@pytest.fixture()
def make_user(settings: Settings):
    def _make(username: str, role: str = "viewer", password: str = "user-t3st-pass"):
        from app.models import User

        with session_scope() as s:
            u = User(username=username, role=role, password_hash=hash_password(password))
            s.add(u)
            s.flush()
            return u.id

    return _make


@pytest.fixture()
def tmp_authorized_keys(settings: Settings) -> Path:
    return Path(settings.authorized_keys_path)
