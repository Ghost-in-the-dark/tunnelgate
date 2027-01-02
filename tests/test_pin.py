"""Per-user PIN: the /api/auth/pin step-up routes and the enforcement points.

Two halves. The API tests drive setup / verify / change / status and the lockout and limiter
that make a 6-digit PIN safe to use. The enforcement tests check that /__tg/auth, /__tg/launch
and console/start refuse an opener that has no MFA, no PIN, no recent PIN, or a locked PIN -
and that the router-cookie path of the gate still works when the reuse window has lapsed.
"""

from __future__ import annotations

import json
from datetime import timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from app.config import get_settings, utcnow
from app.db import session_scope
from app.models import AuditLog, RouterGrant, User, UserPin, UserPinPass, UserTotp
from app.security import encrypt_secret, hash_password
from app.services import mfa as mfa_service
from tests.conftest import (
    ADMIN_PASSWORD,
    PROVISIONED_TOTP_SECRET,
    mint_session,
    provision_pin_mfa,
)

USER_PASSWORD = "user-t3st-pass"


def _csrf_header() -> str:
    return get_settings().csrf_header


def _login(client, username: str, password: str = USER_PASSWORD) -> str:
    # The PIN suite needs accounts that stay MFA-less, so mint the panel session directly
    # instead of signing in (sign-in would now demand a second factor).
    mint_session(client, username)
    token = client.headers[_csrf_header()]
    assert token, "login returned no CSRF token"
    return token


def _user(username: str, role: str = "operator", password: str = USER_PASSWORD) -> int:
    with session_scope() as s:
        u = User(username=username, role=role, password_hash=hash_password(password))
        s.add(u)
        s.flush()
        return u.id


def _grant(user_id: int, router_id: str) -> None:
    with session_scope() as s:
        s.add(RouterGrant(user_id=user_id, router_id=router_id))


def _enable_totp_only(user_id: int) -> None:
    """MFA enrolled, no PIN yet (the "MFA first, then PIN" state)."""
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


def _enable_totp_via_api(client) -> None:
    """Enrol TOTP through the real endpoints, for the admin the admin_client is signed in as."""
    r = client.post("/api/auth/mfa/totp/setup", json={"password": ADMIN_PASSWORD})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post("/api/auth/mfa/totp/enable", json={"code": mfa_service.totp_code(secret)})
    assert r.status_code == 200, r.text


def _set_pin_via_api(client, pin: str = "654321", password: str = ADMIN_PASSWORD):
    return client.post("/api/auth/pin/setup", json={"password": password, "pin": pin})


def _audit(action: str):
    with session_scope() as s:
        return s.query(AuditLog).filter(AuditLog.action == action).all()


def _pin_row(user_id: int) -> UserPin | None:
    with session_scope() as s:
        row = s.get(UserPin, user_id)
        if row is not None:
            s.expunge(row)
        return row


# =========================================================================== API
def test_status_reports_a_fresh_account_without_mfa_or_pin(admin_client):
    r = admin_client.get("/api/auth/pin")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body == {
        "configured": False,
        "mfa_enabled": False,
        "recently_verified": False,
        "reuse_seconds": 60,
        "locked": False,
        "locked_until": None,
    }


def test_setup_refuses_an_account_without_mfa(admin_client):
    r = _set_pin_via_api(admin_client)
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "mfa_required"
    with session_scope() as s:
        assert s.get(UserPin, admin_client.user["id"]) is None


def test_setup_rejects_the_wrong_account_password(admin_client):
    _enable_totp_via_api(admin_client)
    r = _set_pin_via_api(admin_client, password="not-the-password")
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "invalid_credentials"
    assert admin_client.get("/api/auth/pin").json()["configured"] is False


def test_setup_sets_a_pin_opens_the_reuse_window_and_audits(admin_client):
    _enable_totp_via_api(admin_client)
    r = _set_pin_via_api(admin_client, pin="654321")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["configured"] is True
    assert body["mfa_enabled"] is True
    assert body["recently_verified"] is True
    assert body["reuse_seconds"] == 60
    assert body["locked"] is False
    status = admin_client.get("/api/auth/pin").json()
    assert status["configured"] is True
    row = _pin_row(admin_client.user["id"])
    assert row is not None
    assert row.pin_hash.startswith("scrypt$")
    assert "654321" not in row.pin_hash
    rows = _audit("auth.pin_set")
    assert len(rows) == 1
    assert rows[0].actor_username == "admin"
    assert json.loads(rows[0].detail)["reason"] == "setup"


def test_setup_refuses_a_second_setup(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    r = _set_pin_via_api(admin_client, pin="111111")
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "pin_already_set"


def test_setup_needs_csrf(admin_client):
    _enable_totp_via_api(admin_client)
    saved = admin_client.headers.pop(_csrf_header())
    try:
        r = _set_pin_via_api(admin_client)
    finally:
        admin_client.headers[_csrf_header()] = saved
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "csrf_failed"


@pytest.mark.parametrize("pin", ["", "12345", "1234567", "abcdef", "12 456"])
def test_setup_requires_exactly_six_digits(admin_client, pin):
    _enable_totp_via_api(admin_client)
    r = _set_pin_via_api(admin_client, pin=pin)
    assert r.status_code == 422, (pin, r.text)
    assert r.json()["error"]["code"] == "validation_error"


def test_verify_reports_no_pin_set_when_mfa_is_enrolled_without_one(admin_client):
    _enable_totp_only(admin_client.user["id"])
    r = admin_client.post("/api/auth/pin/verify", json={"pin": "123456"})
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "pin_not_set"


def test_verify_refuses_the_wrong_pin_then_accepts_the_right_one(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    _age_passes(admin_client.user["id"], 3600)
    assert admin_client.get("/api/auth/pin").json()["recently_verified"] is False

    wrong = admin_client.post("/api/auth/pin/verify", json={"pin": "000000"})
    assert wrong.status_code == 403, wrong.text
    assert wrong.json()["error"]["code"] == "pin_incorrect"
    failed = _audit("auth.pin_failed")
    assert len(failed) == 1
    assert failed[0].outcome == "denied"
    assert json.loads(failed[0].detail)["reason"] == "pin_incorrect"
    assert admin_client.get("/api/auth/pin").json()["recently_verified"] is False

    right = admin_client.post("/api/auth/pin/verify", json={"pin": "654321"})
    assert right.status_code == 200, right.text
    assert right.json()["recently_verified"] is True
    assert len(_audit("auth.pin_verified")) == 1
    row = _pin_row(admin_client.user["id"])
    assert row.failed_attempts == 0
    assert row.locked_until is None


def test_verify_needs_csrf(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client).status_code == 200
    saved = admin_client.headers.pop(_csrf_header())
    try:
        r = admin_client.post("/api/auth/pin/verify", json={"pin": "654321"})
    finally:
        admin_client.headers[_csrf_header()] = saved
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_failed"


def test_verify_requires_a_session(client):
    client.cookies.clear()
    r = client.post("/api/auth/pin/verify", json={"pin": "123456"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_five_wrong_pins_lock_the_pin_for_five_minutes(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    for _ in range(4):
        r = admin_client.post("/api/auth/pin/verify", json={"pin": "000000"})
        assert r.status_code == 403, r.text
        assert r.json()["error"]["code"] == "pin_incorrect"
    fifth = admin_client.post("/api/auth/pin/verify", json={"pin": "000000"})
    assert fifth.status_code == 423, fifth.text
    assert fifth.json()["error"]["code"] == "pin_locked"
    assert int(fifth.headers["retry-after"]) > 0
    assert fifth.json()["error"]["details"]["retry_after_seconds"] > 0
    status = admin_client.get("/api/auth/pin").json()
    assert status["locked"] is True
    assert status["locked_until"] is not None
    right = admin_client.post("/api/auth/pin/verify", json={"pin": "654321"})
    assert right.status_code == 423, right.text
    assert right.json()["error"]["code"] == "pin_locked"
    reasons = [json.loads(row.detail)["reason"] for row in _audit("auth.pin_failed")]
    assert reasons.count("locked") == 2


def test_the_verify_endpoint_is_rate_limited(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    last = None
    for _ in range(11):
        last = admin_client.post("/api/auth/pin/verify", json={"pin": "000000"})
        if last.status_code == 429:
            break
    assert last is not None
    assert last.status_code == 429, last.text
    assert last.json()["error"]["code"] == "rate_limited"
    assert int(last.headers["retry-after"]) > 0
    failed = _audit("auth.pin_failed")
    assert any(json.loads(row.detail).get("reason") == "rate_limited" for row in failed)


def test_change_rechecks_the_password_and_replaces_the_pin(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    wrong = admin_client.post(
        "/api/auth/pin/change", json={"password": "wrong-password", "pin": "222222"}
    )
    assert wrong.status_code == 403
    assert wrong.json()["error"]["code"] == "invalid_credentials"
    ok = admin_client.post(
        "/api/auth/pin/change", json={"password": ADMIN_PASSWORD, "pin": "222222"}
    )
    assert ok.status_code == 200, ok.text
    assert ok.json()["configured"] is True
    old = admin_client.post("/api/auth/pin/verify", json={"pin": "654321"})
    assert old.status_code == 403
    new = admin_client.post("/api/auth/pin/verify", json={"pin": "222222"})
    assert new.status_code == 200
    rows = _audit("auth.pin_changed")
    assert len(rows) == 1
    assert json.loads(rows[0].detail)["reason"] == "change"


def test_change_refuses_an_account_without_a_pin(admin_client):
    _enable_totp_via_api(admin_client)
    r = admin_client.post(
        "/api/auth/pin/change", json={"password": ADMIN_PASSWORD, "pin": "222222"}
    )
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "pin_not_set"


def test_change_accepts_the_current_pin_instead_of_the_password(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    wrong = admin_client.post("/api/auth/pin/change", json={"old_pin": "000000", "pin": "222222"})
    assert wrong.status_code == 403
    assert wrong.json()["error"]["code"] == "pin_incorrect"
    ok = admin_client.post("/api/auth/pin/change", json={"old_pin": "654321", "pin": "222222"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["configured"] is True
    assert admin_client.post("/api/auth/pin/verify", json={"pin": "654321"}).status_code == 403
    assert admin_client.post("/api/auth/pin/verify", json={"pin": "222222"}).status_code == 200
    rows = _audit("auth.pin_changed")
    assert len(rows) == 1
    assert json.loads(rows[0].detail)["reason"] == "change"
    # A wrong old PIN is audited as a failed PIN attempt and counts toward the lockout.
    failed = _audit("auth.pin_failed")
    assert any(json.loads(row.detail).get("reason") == "pin_incorrect" for row in failed)


def test_change_without_password_or_old_pin_is_refused(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    r = admin_client.post("/api/auth/pin/change", json={"pin": "222222"})
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "validation_error"
    # The PIN cannot be changed by the request alone: it still has the old one.
    assert admin_client.post("/api/auth/pin/verify", json={"pin": "654321"}).status_code == 200


def test_change_with_a_wrong_old_pin_locks_after_five_attempts(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    for _ in range(5):
        r = admin_client.post("/api/auth/pin/change", json={"old_pin": "000000", "pin": "222222"})
    assert r.status_code == 423, r.text
    assert r.json()["error"]["code"] == "pin_locked"
    assert admin_client.get("/api/auth/pin").json()["locked"] is True


def test_change_clears_an_existing_lockout(admin_client):
    _enable_totp_via_api(admin_client)
    assert _set_pin_via_api(admin_client, pin="654321").status_code == 200
    for _ in range(5):
        admin_client.post("/api/auth/pin/verify", json={"pin": "000000"})
    assert admin_client.get("/api/auth/pin").json()["locked"] is True
    r = admin_client.post(
        "/api/auth/pin/change", json={"password": ADMIN_PASSWORD, "pin": "222222"}
    )
    assert r.status_code == 200, r.text
    assert admin_client.get("/api/auth/pin").json()["locked"] is False
    assert admin_client.post("/api/auth/pin/verify", json={"pin": "222222"}).status_code == 200


def _age_passes(user_id: int, seconds_ago: int) -> None:
    """Age (or set, with seconds_ago <= 0) every session pass of the account by N seconds."""
    from app.config import utcnow as now

    with session_scope() as s:
        rows = s.query(UserPinPass).filter(UserPinPass.user_id == user_id).all()
        for row in rows:
            row.verified_at = now() - timedelta(seconds=seconds_ago)


# =========================================================================== gate
def _gate(client, router_id: str, **params):
    return client.get("/__tg/auth", params={"router_id": router_id, "uri": "/", **params})


def _gate_for_user(client, api, username: str, *, mfa: bool, pin: bool, recent: bool):
    created = api.create_router("Gated " + username)
    user_id = _user(username, role="viewer")
    _grant(user_id, created["id"])
    _login(client, username)
    if mfa and pin:
        provision_pin_mfa(user_id, recent=recent)
    elif mfa:
        _enable_totp_only(user_id)
    return created, user_id, _gate(client, created["id"])


def _assert_plain_401(response) -> None:
    assert response.status_code == 401, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {
        "error": {"code": "not_authenticated", "message": "Authentication required"}
    }


def test_gate_refuses_a_panel_session_without_mfa_with_the_plain_401(client, api):
    _created, _uid, r = _gate_for_user(
        client, api, "gate-no-mfa", mfa=False, pin=False, recent=False
    )
    _assert_plain_401(r)
    assert _audit("luci.open") == []


def test_gate_refuses_a_panel_session_without_a_pin(client, api):
    _created, _uid, r = _gate_for_user(
        client, api, "gate-no-pin", mfa=True, pin=False, recent=False
    )
    _assert_plain_401(r)
    assert _audit("luci.open") == []


def test_gate_refuses_a_panel_session_outside_the_reuse_window(client, api):
    _created, _uid, r = _gate_for_user(client, api, "gate-stale", mfa=True, pin=True, recent=False)
    _assert_plain_401(r)
    assert _audit("luci.open") == []


def test_gate_denies_a_locked_pin(client, api):
    created = api.create_router("Gated Locked")
    user_id = _user("gate-locked", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "gate-locked")
    provision_pin_mfa(user_id, recent=True)
    with session_scope() as s:
        s.get(UserPin, user_id).locked_until = utcnow() + timedelta(seconds=300)
    _assert_plain_401(_gate(client, created["id"]))


def test_gate_allows_a_recent_pin_and_audits_it_as_a_panel_session(client, api):
    _created, _uid, r = _gate_for_user(client, api, "gate-recent", mfa=True, pin=True, recent=True)
    assert r.status_code == 200, r.text
    rows = _audit("luci.open")
    assert len(rows) == 1
    assert json.loads(rows[0].detail)["credential"] == "panel-session"


def test_gate_router_cookie_works_after_the_reuse_window(client, api, settings):
    """The router cookie was minted after a verified PIN; later LuCI subresources must not 401."""
    from app.services.launch import issue_router_cookie, router_cookie_names

    created = api.create_router("Gated Cookie")
    user_id = _user("gate-cookie", role="viewer")
    _grant(user_id, created["id"])
    provision_pin_mfa(user_id, recent=False)
    value, _ = issue_router_cookie(settings, created["id"], user_id)
    client.cookies.clear()
    _name, header = router_cookie_names(settings)
    r = client.get(
        "/__tg/auth",
        params={"router_id": created["id"], "uri": "/cgi-bin/luci"},
        headers={header: value},
    )
    assert r.status_code == 200, r.text
    assert r.headers["x-tg-user"] == "gate-cookie"
    assert json.loads(_audit("luci.open")[0].detail)["credential"] == "router-cookie"


def test_gate_refuses_a_router_cookie_for_an_account_without_mfa(client, api, settings):
    from app.services.launch import issue_router_cookie, router_cookie_names

    created = api.create_router("Gated Cookie NoMfa")
    user_id = _user("gate-cookie-nomfa", role="viewer")
    _grant(user_id, created["id"])
    value, _ = issue_router_cookie(settings, created["id"], user_id)
    client.cookies.clear()
    _name, header = router_cookie_names(settings)
    r = client.get(
        "/__tg/auth",
        params={"router_id": created["id"], "uri": "/"},
        headers={header: value},
    )
    _assert_plain_401(r)


def test_gate_refuses_a_router_cookie_for_an_account_without_a_pin(client, api, settings):
    from app.services.launch import issue_router_cookie, router_cookie_names

    created = api.create_router("Gated Cookie NoPin")
    user_id = _user("gate-cookie-nopin", role="viewer")
    _grant(user_id, created["id"])
    _enable_totp_only(user_id)
    value, _ = issue_router_cookie(settings, created["id"], user_id)
    client.cookies.clear()
    _name, header = router_cookie_names(settings)
    r = client.get(
        "/__tg/auth",
        params={"router_id": created["id"], "uri": "/"},
        headers={header: value},
    )
    _assert_plain_401(r)


# =========================================================================== launch
def _launch_for_user(client, api, username: str, *, mfa: bool, pin: bool, recent: bool, html=True):
    created = api.create_router("Launch " + username)
    user_id = _user(username, role="operator")
    _login(client, username)
    if mfa and pin:
        provision_pin_mfa(user_id, recent=recent)
    elif mfa:
        _enable_totp_only(user_id)
    headers = (
        {"accept": "text/html,application/xhtml+xml"} if html else {"accept": "application/json"}
    )
    r = client.get(
        "/__tg/launch",
        params={"router": created["slug"], "next": "/cgi-bin/luci"},
        headers=headers,
        follow_redirects=False,
    )
    return created, user_id, r


def test_launch_html_redirects_without_mfa_to_pin_with_reason(client, api, settings):
    created, _uid, r = _launch_for_user(
        client, api, "launch-no-mfa", mfa=False, pin=False, recent=False
    )
    assert r.status_code == 303, r.text
    assert r.headers["cache-control"] == "no-store"
    parts = urlsplit(r.headers["location"])
    assert parts.path == "/pin"
    query = parse_qs(parts.query)
    assert query["router"] == [created["slug"]]
    assert query["next"] == ["/cgi-bin/luci"]
    assert query["reason"] == ["mfa_required"]
    assert _audit("luci.launch") == []


def test_launch_html_redirects_without_a_pin_to_pin_with_reason(client, api):
    created, _uid, r = _launch_for_user(
        client, api, "launch-no-pin", mfa=True, pin=False, recent=False
    )
    assert r.status_code == 303
    query = parse_qs(urlsplit(r.headers["location"]).query)
    assert query["reason"] == ["pin_not_set"]
    assert query["router"] == [created["slug"]]


def test_launch_html_redirects_outside_the_reuse_window_to_pin(client, api):
    _created, _uid, r = _launch_for_user(
        client, api, "launch-stale", mfa=True, pin=True, recent=False
    )
    assert r.status_code == 303
    query = parse_qs(urlsplit(r.headers["location"]).query)
    assert query["reason"] == ["pin_required"]
    assert _audit("luci.launch") == []


def test_launch_api_returns_structured_pin_codes(client, api):
    cases = [
        ("launch-api-nomfa", False, False, False, "mfa_required"),
        ("launch-api-nopin", True, False, False, "pin_not_set"),
        ("launch-api-stale", True, True, False, "pin_required"),
    ]
    for username, mfa, pin, recent, expected in cases:
        created = api.create_router("Launch API " + username)
        user_id = _user(username, role="operator")
        _login(client, username)
        if mfa and pin:
            provision_pin_mfa(user_id, recent=recent)
        elif mfa:
            _enable_totp_only(user_id)
        r = client.get(
            "/__tg/launch",
            params={"router": created["slug"]},
            headers={"accept": "application/json"},
            follow_redirects=False,
        )
        assert r.status_code == 403, (username, r.text)
        assert r.json()["error"]["code"] == expected, (username, r.text)


def test_launch_refuses_a_locked_pin(client, api):
    created = api.create_router("Launch Locked")
    user_id = _user("launch-locked", role="operator")
    _login(client, "launch-locked")
    provision_pin_mfa(user_id, recent=True)
    with session_scope() as s:
        s.get(UserPin, user_id).locked_until = utcnow() + timedelta(seconds=300)
    r = client.get(
        "/__tg/launch",
        params={"router": created["slug"]},
        headers={"accept": "application/json"},
        follow_redirects=False,
    )
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "pin_locked"


def test_launch_with_a_recent_pin_mints_a_ticket(client, api, settings):
    from app.services.launch import TICKETS

    created, _uid, r = _launch_for_user(client, api, "launch-ok", mfa=True, pin=True, recent=True)
    assert r.status_code == 303, r.text
    location = r.headers["location"]
    assert "/__tg/enter?t=" in location
    ticket = location.split("t=", 1)[1]
    record = TICKETS.consume(ticket)
    assert record is not None
    assert record.router_id == created["id"]
    assert len(_audit("luci.launch")) == 1


def test_launch_grant_check_still_runs_before_the_pin_check(client, api):
    """A viewer without a grant keeps getting forbidden, not a PIN redirect."""
    created = api.create_router("Launch Ungranted")
    _user("launch-ungranted-pin", role="viewer")
    _login(client, "launch-ungranted-pin")
    r = client.get(
        "/__tg/launch",
        params={"router": created["slug"]},
        headers={"accept": "application/json"},
        follow_redirects=False,
    )
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "forbidden"


# =========================================================================== console
def _console_start(client, router_id: str):
    return client.post(f"/api/v1/routers/{router_id}/console/start")


def _console_user(
    client, api, username: str, role: str = "operator", *, mfa: bool, pin: bool, recent: bool
):
    created = api.create_router("Console " + username)
    user_id = _user(username, role=role)
    _login(client, username)
    if mfa and pin:
        provision_pin_mfa(user_id, recent=recent)
    elif mfa:
        _enable_totp_only(user_id)
    return created, user_id, _console_start(client, created["id"])


def test_console_start_refuses_an_operator_without_mfa(client, api):
    _created, _uid, r = _console_user(client, api, "con-nomfa", mfa=False, pin=False, recent=False)
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "mfa_required"
    rows = _audit("console.start")
    assert len(rows) == 1
    assert rows[0].outcome == "denied"
    assert json.loads(rows[0].detail)["error"] == "mfa_required"


def test_console_start_refuses_an_operator_without_a_pin(client, api):
    _created, _uid, r = _console_user(client, api, "con-nopin", mfa=True, pin=False, recent=False)
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "pin_not_set"
    assert json.loads(_audit("console.start")[0].detail)["error"] == "pin_not_set"


def test_console_start_refuses_an_operator_outside_the_reuse_window(client, api):
    _created, _uid, r = _console_user(client, api, "con-stale", mfa=True, pin=True, recent=False)
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "pin_required"
    rows = _audit("console.start")
    assert rows[0].outcome == "denied"
    assert json.loads(rows[0].detail)["error"] == "pin_required"


def test_console_start_refuses_a_locked_pin(client, api):
    created = api.create_router("Console Locked")
    user_id = _user("con-locked", role="operator")
    _login(client, "con-locked")
    provision_pin_mfa(user_id, recent=True)
    with session_scope() as s:
        s.get(UserPin, user_id).locked_until = utcnow() + timedelta(seconds=300)
    r = _console_start(client, created["id"])
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "pin_locked"


def test_console_start_passes_the_pin_check_and_reaches_the_console_state(client, api):
    """With MFA and a recent PIN the next error is the router state, not a PIN refusal."""
    _created, _uid, r = _console_user(client, api, "con-ok", mfa=True, pin=True, recent=True)
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "console_not_installed"
    errors = [json.loads(row.detail).get("error") for row in _audit("console.start")]
    assert "pin_required" not in errors


def test_console_start_still_denies_a_viewer_before_the_pin_check(client, api):
    created = api.create_router("Console Viewer")
    viewer_id = _user("con-viewer", role="viewer")
    _grant(viewer_id, created["id"])
    _login(client, "con-viewer")
    r = _console_start(client, created["id"])
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "console_forbidden"


# ======================================================== configured reuse window
def _age_pin(user_id: int, seconds_ago: int) -> None:
    from app.config import utcnow

    with session_scope() as s:
        s.get(UserPin, user_id).last_verified_at = utcnow() - timedelta(seconds=seconds_ago)
        for row in s.query(UserPinPass).filter(UserPinPass.user_id == user_id).all():
            row.verified_at = utcnow() - timedelta(seconds=seconds_ago)


def test_pin_reuse_seconds_defaults_to_60_and_is_exposed(settings, admin_client):
    assert settings.pin_reuse_seconds == 60
    assert admin_client.get("/api/v1/config").json()["pin_reuse_seconds"] == 60


@pytest.mark.parametrize("value", [-1, 3601])
def test_pin_reuse_seconds_out_of_range_refuses_to_boot(tmp_path, value):
    from pydantic import ValidationError

    from tests.conftest import make_settings

    with pytest.raises(ValidationError, match="TUNNELGATE_PIN_REUSE_SECONDS"):
        make_settings(tmp_path, pin_reuse_seconds=value)


@pytest.mark.parametrize("value", [0, 3600])
def test_pin_reuse_seconds_boundary_values_are_allowed(tmp_path, value):
    from tests.conftest import make_settings

    assert make_settings(tmp_path, pin_reuse_seconds=value).pin_reuse_seconds == value


def test_a_zero_window_asks_for_the_pin_on_every_open(client, api, settings):
    """TUNNELGATE_PIN_REUSE_SECONDS=0 turns the step-up into a per-open prompt."""
    settings.pin_reuse_seconds = 0
    created = api.create_router("Zero Window")
    user_id = _user("zero-window", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "zero-window")
    provision_pin_mfa(user_id, recent=True)
    status = client.get("/api/auth/pin").json()
    assert status["reuse_seconds"] == 0
    assert status["recently_verified"] is False
    _assert_plain_401(_gate(client, created["id"]))
    # The same account still passes the router-cookie path (the cookie itself is the open).
    from app.services.launch import issue_router_cookie, router_cookie_names

    value, _ = issue_router_cookie(settings, created["id"], user_id)
    client.cookies.clear()
    _name, header = router_cookie_names(settings)
    r = client.get(
        "/__tg/auth",
        params={"router_id": created["id"]},
        headers={header: value},
    )
    assert r.status_code == 200, r.text


def test_a_longer_configured_window_accepts_an_older_pin(client, api, settings):
    settings.pin_reuse_seconds = 600
    created = api.create_router("Long Window")
    user_id = _user("long-window", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "long-window")
    provision_pin_mfa(user_id, recent=True)
    _age_pin(user_id, 300)
    assert client.get("/api/auth/pin").json()["recently_verified"] is True
    r = _gate(client, created["id"])
    assert r.status_code == 200, r.text


def test_a_longer_configured_window_accepts_an_older_pin_at_console_start(client, api, settings):
    settings.pin_reuse_seconds = 600
    created = api.create_router("Long Console")
    user_id = _user("long-console", role="operator")
    _login(client, "long-console")
    provision_pin_mfa(user_id, recent=True)
    _age_pin(user_id, 300)
    r = _console_start(client, created["id"])
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "console_not_installed"


def test_the_default_window_still_refuses_the_same_age(client, api, settings):
    """300 s is accepted only because of the setting; the 60 s default must still refuse."""
    assert settings.pin_reuse_seconds == 60
    created = api.create_router("Default Window")
    user_id = _user("default-window", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "default-window")
    provision_pin_mfa(user_id, recent=True)
    _age_pin(user_id, 300)
    assert client.get("/api/auth/pin").json()["recently_verified"] is False
    _assert_plain_401(_gate(client, created["id"]))


# ======================================================== per-session reuse window
def test_a_second_session_of_the_same_account_does_not_inherit_the_open_pin(client, api, settings):
    """A stolen or second panel cookie must not ride the owner's verified PIN."""
    from fastapi.testclient import TestClient

    from tests.conftest import mint_session

    created = api.create_router("Two Sessions")
    user_id = _user("two-sessions", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "two-sessions")
    provision_pin_mfa(user_id, recent=True)
    assert _gate(client, created["id"]).status_code == 200

    with TestClient(client.app) as other:
        mint_session(other, "two-sessions")
        _assert_plain_401(_gate(other, created["id"]))
        assert other.get("/api/auth/pin").json()["recently_verified"] is False
        # Verifying on the second session opens only that session's window.
        assert other.post("/api/auth/pin/verify", json={"pin": "123456"}).status_code == 200
        assert _gate(other, created["id"]).status_code == 200
    # The first session's window must not have been extended by the second one; aging the
    # first session's own pass still closes it.
    _age_passes(user_id, 3600)
    _assert_plain_401(_gate(client, created["id"]))


def test_verify_on_one_session_leaves_the_other_session_closed(client, api, settings):
    from fastapi.testclient import TestClient

    from tests.conftest import mint_session

    created = api.create_router("One Of Two")
    user_id = _user("one-of-two", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "one-of-two")
    provision_pin_mfa(user_id, recent=False)
    assert client.post("/api/auth/pin/verify", json={"pin": "123456"}).status_code == 200
    assert _gate(client, created["id"]).status_code == 200
    with TestClient(client.app) as other:
        mint_session(other, "one-of-two")
        _assert_plain_401(_gate(other, created["id"]))


def test_changing_the_pin_closes_other_sessions_windows(client, api, settings):
    from fastapi.testclient import TestClient

    from tests.conftest import mint_session

    created = api.create_router("Change Closes")
    user_id = _user("change-closes", role="viewer")
    _grant(user_id, created["id"])
    _login(client, "change-closes")
    provision_pin_mfa(user_id, recent=True)
    with TestClient(client.app) as other:
        mint_session(other, "change-closes")
        assert other.get("/api/auth/pin").json()["recently_verified"] is False
    r = client.post("/api/auth/pin/change", json={"password": USER_PASSWORD, "pin": "222222"})
    assert r.status_code == 200, r.text
    # The session that changed the PIN gets the fresh window; other sessions do not.
    assert _gate(client, created["id"]).status_code == 200
    with TestClient(client.app) as other:
        mint_session(other, "change-closes")
        _assert_plain_401(_gate(other, created["id"]))
