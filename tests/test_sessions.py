"""Panel session inventory and remember-token rotation."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.models import PanelSession
from tests.conftest import mint_session


def test_sessions_lists_every_live_session_and_marks_the_caller(admin_client, db):
    with TestClient(admin_client.app) as other:
        mint_session(other, "admin")
        other_id = other.session_id
    r = admin_client.get("/api/auth/sessions")
    assert r.status_code == 200, r.text
    rows = r.json()
    ids = [row["id"] for row in rows]
    assert admin_client.session_id in ids
    assert other_id in ids
    current = [row for row in rows if row["id"] == admin_client.session_id]
    assert len(current) == 1 and current[0]["current"] is True
    for row in rows:
        assert set(row) == {
            "id",
            "current",
            "ip",
            "user_agent",
            "created_at",
            "last_used_at",
            "expires_at",
        }


def test_sessions_hides_revoked_and_expired_rows(admin_client, db):
    from datetime import timedelta

    from app.config import utcnow

    with TestClient(admin_client.app) as other:
        mint_session(other, "admin")
        other_id = other.session_id
    row = db.get(PanelSession, other_id)
    row.revoked_at = utcnow()
    db.commit()
    ids = [item["id"] for item in admin_client.get("/api/auth/sessions").json()]
    assert other_id not in ids
    row = db.get(PanelSession, admin_client.session_id)
    row.expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    assert admin_client.get("/api/auth/sessions").status_code == 401


def test_revoking_one_session_signs_that_device_out(admin_client):
    with TestClient(admin_client.app) as other:
        mint_session(other, "admin")
        other_id = other.session_id
        assert other.get("/api/auth/me").status_code == 200
        r = admin_client.delete(f"/api/auth/sessions/{other_id}")
        assert r.status_code == 204, r.text
        assert other.get("/api/auth/me").status_code == 401
    assert admin_client.get("/api/auth/me").status_code == 200
    ids = [item["id"] for item in admin_client.get("/api/auth/sessions").json()]
    assert other_id not in ids


def test_revoking_the_current_session_is_refused(admin_client):
    r = admin_client.delete(f"/api/auth/sessions/{admin_client.session_id}")
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "current_session"
    assert admin_client.get("/api/auth/me").status_code == 200


def test_another_users_session_cannot_be_revoked(admin_client, make_user):
    make_user("victim", role="viewer", password="user-t3st-pass")
    with TestClient(admin_client.app) as other:
        mint_session(other, "victim")
        foreign_id = other.session_id
        r = admin_client.delete(f"/api/auth/sessions/{foreign_id}")
        assert r.status_code == 404
        assert other.get("/api/auth/me").status_code == 200
    r = admin_client.delete("/api/auth/sessions/does-not-exist")
    assert r.status_code == 404


def test_revoke_others_keeps_the_calling_session(admin_client):
    with TestClient(admin_client.app) as other:
        mint_session(other, "admin")
        assert other.get("/api/auth/me").status_code == 200
        r = admin_client.post("/api/auth/sessions/revoke-others")
        assert r.status_code == 204, r.text
        assert other.get("/api/auth/me").status_code == 401
    assert admin_client.get("/api/auth/me").status_code == 200
    rows = admin_client.get("/api/auth/sessions").json()
    assert [row["id"] for row in rows] == [admin_client.session_id]


def test_session_routes_require_csrf_for_mutations(admin_client, settings):
    saved = admin_client.headers.pop(settings.csrf_header)
    try:
        r = admin_client.post("/api/auth/sessions/revoke-others")
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "csrf_failed"
    finally:
        admin_client.headers[settings.csrf_header] = saved


def test_remember_rotates_the_bearer_and_the_csrf_token(admin_client, settings):
    old_token = admin_client.cookies[settings.cookie_name]
    old_csrf = admin_client.cookies[settings.csrf_cookie_name]
    r = admin_client.post("/api/auth/remember", json={"remember": True})
    assert r.status_code == 200, r.text
    new_token = admin_client.cookies[settings.cookie_name]
    new_csrf = admin_client.cookies[settings.csrf_cookie_name]
    assert new_token != old_token
    assert new_csrf != old_csrf
    assert admin_client.get("/api/auth/me").status_code == 200
    with TestClient(admin_client.app) as stale:
        stale.cookies.set(settings.cookie_name, old_token)
        assert stale.get("/api/auth/me").status_code == 401
    admin_client.headers[settings.csrf_header] = old_csrf
    try:
        r = admin_client.post("/api/auth/remember", json={"remember": False})
        assert r.status_code == 403
        assert r.json()["error"]["code"] == "csrf_failed"
    finally:
        admin_client.headers[settings.csrf_header] = new_csrf


def test_last_used_at_moves_on_a_successful_request(admin_client, db):
    from datetime import timedelta

    from app.config import utcnow

    row = db.get(PanelSession, admin_client.session_id)
    row.last_used_at = utcnow() - timedelta(minutes=5)
    db.commit()
    assert admin_client.get("/api/auth/me").status_code == 200
    db.expire_all()
    row = db.get(PanelSession, admin_client.session_id)
    assert (utcnow() - row.last_used_at).total_seconds() < 5
