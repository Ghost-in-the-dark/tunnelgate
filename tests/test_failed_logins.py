"""Failed sign-in summary: counts, grouped reasons, top source IPs and recent attempts."""

from __future__ import annotations

import json
from datetime import timedelta

from app.config import utcnow
from app.db import session_scope
from app.models import AuditLog, User
from app.security import hash_password
from tests.conftest import login_and_enrol


def _insert(action: str, *, ts=None, username="admin", ip="203.0.113.9", detail=None) -> None:
    with session_scope() as s:
        s.add(
            AuditLog(
                ts=ts or utcnow(),
                action=action,
                outcome="denied",
                actor_username=username,
                ip=ip,
                detail=json.dumps(detail) if detail is not None else None,
            )
        )
        s.commit()


def _login(client, username: str, password: str) -> None:
    r = login_and_enrol(client, username, password)
    assert r.status_code == 200, r.text
    # login_and_enrol already synced the CSRF header from the cookie; keep it explicit.
    from app.config import get_settings

    client.headers[get_settings().csrf_header] = client.cookies[get_settings().csrf_cookie_name]


def _viewer(username="failed-viewer") -> None:
    with session_scope() as s:
        s.add(User(username=username, role="viewer", password_hash=hash_password("user-t3st-pass")))
        s.commit()


# --------------------------------------------------------------------------- access
def test_failed_logins_requires_authentication(client):
    r = client.get("/api/v1/audit/failed-logins")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_failed_logins_is_readable_by_a_viewer(client):
    _viewer()
    _login(client, "failed-viewer", "user-t3st-pass")
    r = client.get("/api/v1/audit/failed-logins")
    assert r.status_code == 200, r.text


def test_failed_logins_has_no_write_endpoints(admin_client):
    assert admin_client.post("/api/v1/audit/failed-logins", json={}).status_code == 405
    assert admin_client.patch("/api/v1/audit/failed-logins").status_code == 405
    assert admin_client.delete("/api/v1/audit/failed-logins").status_code == 405


# --------------------------------------------------------------------------- shape
def test_an_empty_window_reports_zeros(admin_client):
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert set(body) == {
        "window_hours",
        "since",
        "total",
        "login_failed",
        "mfa_failed",
        "pin_failed",
        "unique_ips",
        "unique_usernames",
        "reasons",
        "top_ips",
        "recent",
    }
    assert body["window_hours"] == 24
    assert body["since"].endswith("Z")
    assert body["total"] == 0
    assert body["login_failed"] == body["mfa_failed"] == body["pin_failed"] == 0
    assert body["unique_ips"] == body["unique_usernames"] == 0
    assert body["reasons"] == {}
    assert body["top_ips"] == []
    assert body["recent"] == []


def test_counts_split_by_the_three_failed_actions(admin_client):
    _insert("auth.login_failed", detail={"reason": "bad_credentials"})
    _insert("auth.login_failed", detail={"reason": "rate_limited"})
    _insert("auth.mfa_failed", detail={"method": "totp"})
    _insert("auth.pin_failed", detail={"reason": "pin_incorrect"})
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert body["total"] == 4
    assert body["login_failed"] == 2
    assert body["mfa_failed"] == 1
    assert body["pin_failed"] == 1


def test_reasons_are_extracted_from_detail(admin_client):
    _insert("auth.login_failed", detail={"reason": "bad_credentials"})
    _insert("auth.login_failed", detail={"reason": "bad_credentials"})
    _insert("auth.mfa_failed", detail={"reason": "rate_limited"})
    _insert("auth.mfa_failed", detail={"method": "totp"})
    _insert("auth.mfa_failed", detail={"method": "passkey", "passwordless": True})
    _insert("auth.pin_failed", detail={"reason": "pin_incorrect"})
    _insert("auth.pin_failed", detail={"reason": "locked"})
    _insert("auth.login_failed", detail=None)
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert body["reasons"] == {
        "bad_credentials": 2,
        "rate_limited": 1,
        "totp": 1,
        "passkey": 1,
        "pin_incorrect": 1,
        "locked": 1,
        "unknown": 1,
    }


# --------------------------------------------------------------------------- window
def test_rows_older_than_the_window_are_excluded(admin_client):
    _insert(
        "auth.login_failed", ts=utcnow() - timedelta(hours=25), detail={"reason": "bad_credentials"}
    )
    _insert(
        "auth.login_failed", ts=utcnow() - timedelta(hours=23), detail={"reason": "bad_credentials"}
    )
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert body["total"] == 1
    week = admin_client.get("/api/v1/audit/failed-logins", params={"window_hours": 168}).json()
    assert week["total"] == 2
    assert week["window_hours"] == 168


def test_window_hours_is_bounded(admin_client):
    assert (
        admin_client.get("/api/v1/audit/failed-logins", params={"window_hours": 0}).status_code
        == 422
    )
    assert (
        admin_client.get("/api/v1/audit/failed-logins", params={"window_hours": 169}).status_code
        == 422
    )
    assert (
        admin_client.get("/api/v1/audit/failed-logins", params={"window_hours": 1}).status_code
        == 200
    )
    assert (
        admin_client.get("/api/v1/audit/failed-logins", params={"window_hours": 168}).status_code
        == 200
    )


# --------------------------------------------------------------------------- grouping
def test_top_ips_are_sorted_by_attempts_and_count_usernames(admin_client):
    _insert(
        "auth.login_failed",
        ip="198.51.100.7",
        username="alice",
        detail={"reason": "bad_credentials"},
    )
    _insert(
        "auth.login_failed",
        ip="198.51.100.7",
        username="alice",
        detail={"reason": "bad_credentials"},
    )
    _insert(
        "auth.pin_failed", ip="198.51.100.7", username="bob", detail={"reason": "pin_incorrect"}
    )
    _insert(
        "auth.login_failed", ip="192.0.2.10", username="bob", detail={"reason": "bad_credentials"}
    )
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert body["unique_ips"] == 2
    assert body["unique_usernames"] == 2
    assert [row["ip"] for row in body["top_ips"]] == ["198.51.100.7", "192.0.2.10"]
    first = body["top_ips"][0]
    assert first["attempts"] == 3
    assert first["usernames"] == 2
    assert first["last_seen"].endswith("Z")


def test_attempts_without_an_ip_are_grouped_under_unknown(admin_client):
    _insert("auth.login_failed", ip=None, username="alice", detail={"reason": "bad_credentials"})
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert body["top_ips"] == [
        {"ip": None, "attempts": 1, "usernames": 1, "last_seen": body["top_ips"][0]["last_seen"]}
    ]
    assert body["unique_ips"] == 0


def test_recent_lists_the_ten_newest_newest_first(admin_client):
    for i in range(12):
        _insert(
            "auth.login_failed",
            ip=f"198.51.100.{i}",
            username=f"u{i}",
            detail={"reason": "bad_credentials"},
        )
    body = admin_client.get("/api/v1/audit/failed-logins").json()
    assert len(body["recent"]) == 10
    ids = [row["id"] for row in body["recent"]]
    assert ids == sorted(ids, reverse=True)
    assert body["recent"][0]["ip"] == "198.51.100.11"
    assert body["recent"][0]["reason"] == "bad_credentials"
    assert body["recent"][0]["ts"].endswith("Z")


# --------------------------------------------------------------------------- end to end
def test_a_real_failed_login_is_counted_without_the_password(api):
    api.c.post("/api/auth/login", json={"username": "admin", "password": "hunter2-wrong"})
    body = api.c.get("/api/v1/audit/failed-logins").json()
    assert body["login_failed"] == 1
    assert body["total"] == 1
    assert body["reasons"] == {"bad_credentials": 1}
    assert body["recent"][0]["action"] == "auth.login_failed"
    assert body["recent"][0]["actor_username"] == "admin"
    assert "hunter2-wrong" not in json.dumps(body)


def test_only_refused_actions_are_counted(api):
    api.c.post("/api/auth/login", json={"username": "admin", "password": "admin-t3st-pass"})
    body = api.c.get("/api/v1/audit/failed-logins").json()
    assert body["total"] == 0


def test_a_disabled_account_is_counted_as_a_failure(api, db):
    from app.models import User as U

    with session_scope() as s:
        s.add(
            U(
                username="disabled-one",
                role="viewer",
                is_active=False,
                password_hash=hash_password("user-t3st-pass"),
            )
        )
        s.commit()
    r = api.c.post(
        "/api/auth/login", json={"username": "disabled-one", "password": "user-t3st-pass"}
    )
    assert r.status_code == 401
    body = api.c.get("/api/v1/audit/failed-logins").json()
    assert body["login_failed"] == 1
    assert body["reasons"] == {"disabled": 1}
