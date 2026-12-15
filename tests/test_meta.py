"""Meta endpoints, and the hardening that applies to the whole app (F3 CORS, F7 docs)."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from app import __version__
from app.api.meta import HEALTH_VERSION_HEADER
from app.main import create_app


# --------------------------------------------------------------------------- health
def test_health_needs_no_auth_and_reports_a_version(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok"
    assert body["time"].endswith("Z")
    # WP-6: the version is a response header, not part of the unauthenticated body.
    assert set(body) == {"status", "time"}
    assert "version" not in body
    assert r.headers[HEALTH_VERSION_HEADER.lower()] == __version__
    assert HEALTH_VERSION_HEADER == "X-TunnelGate-Version"


def test_health_head_reports_the_same_version_header(client):
    """`curl -sI` sends HEAD; a GET-only route would answer 405 before this handler existed."""
    r = client.head("/api/v1/health")
    assert r.status_code == 200
    assert r.headers[HEALTH_VERSION_HEADER.lower()] == __version__
    assert r.content == b""


def test_config_requires_a_session(client):
    assert client.get("/api/v1/config").status_code == 401


def test_stats_requires_a_session(client):
    assert client.get("/api/v1/stats").status_code == 401


# --------------------------------------------------------------------------- docs gating (F7)
def _client_for(settings, monkeypatch, **overrides):
    for key, value in overrides.items():
        monkeypatch.setattr(settings, key, value)
    app = create_app(settings, use_monitor=False)
    return TestClient(app)


def test_docs_are_served_outside_production(settings, monkeypatch):
    monkeypatch.setattr(settings, "env", "test")
    monkeypatch.setattr(settings, "docs_enabled", None)
    with _client_for(settings, monkeypatch) as c:
        assert c.get("/api/docs").status_code == 200
        assert c.get("/api/openapi.json").status_code == 200


@pytest.mark.parametrize("env_name", ["production", "prod", "PRODUCTION"])
def test_docs_are_closed_in_production(settings, monkeypatch, env_name):
    """An unauthenticated schema advertises every route and field: recon for free."""
    monkeypatch.setattr(settings, "env", env_name)
    monkeypatch.setattr(settings, "docs_enabled", None)
    with _client_for(settings, monkeypatch) as c:
        # FastAPI stops routing these paths at all, so the request falls through to the error
        # handler: a 404 envelope, not a schema. (The SPA catch-all never sees /api/.)
        schema = c.get("/api/openapi.json")
        assert schema.status_code == 404, schema.text
        assert "openapi" not in schema.json()
        assert schema.json()["error"]["code"] == "not_found"
        assert c.get("/api/docs").status_code == 404


def test_docs_enabled_forces_the_schema_off(settings, monkeypatch):
    monkeypatch.setattr(settings, "env", "test")
    monkeypatch.setattr(settings, "docs_enabled", False)
    with _client_for(settings, monkeypatch) as c:
        assert c.get("/api/openapi.json").status_code == 404
        assert c.get("/api/docs").status_code == 404


def test_docs_enabled_forces_the_schema_on_in_production(settings, monkeypatch):
    """The explicit override wins both ways, so operators can diagnose a live deployment."""
    monkeypatch.setattr(settings, "env", "production")
    monkeypatch.setattr(settings, "docs_enabled", True)
    with _client_for(settings, monkeypatch) as c:
        assert c.get("/api/docs").status_code == 200
        assert c.get("/api/openapi.json").status_code == 200


# --------------------------------------------------------------------------- CORS (F3)
def test_wildcard_origin_with_credentials_is_refused_at_startup(settings, monkeypatch):
    """allow_credentials=True + "*" lets any site read authenticated responses."""
    monkeypatch.setattr(settings, "cors_origins", ["*"])
    with pytest.raises(ValueError, match="explicit origins"):
        create_app(settings, use_monitor=False)


def test_no_cors_middleware_without_configured_origins(settings, monkeypatch):
    monkeypatch.setattr(settings, "cors_origins", [])
    with _client_for(settings, monkeypatch) as c:
        r = c.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in r.headers


def test_explicit_origin_gets_credentialed_cors(settings, monkeypatch):
    monkeypatch.setattr(settings, "cors_origins", ["https://panel.example"])
    with _client_for(settings, monkeypatch) as c:
        r = c.get("/api/v1/health", headers={"Origin": "https://panel.example"})
        assert r.headers["access-control-allow-origin"] == "https://panel.example"
        assert r.headers["access-control-allow-credentials"] == "true"


def test_unlisted_origin_is_not_reflected(settings, monkeypatch):
    monkeypatch.setattr(settings, "cors_origins", ["https://panel.example"])
    with _client_for(settings, monkeypatch) as c:
        r = c.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in r.headers


def test_preflight_does_not_allow_a_wildcard_method(settings, monkeypatch):
    monkeypatch.setattr(settings, "cors_origins", ["https://panel.example"])
    with _client_for(settings, monkeypatch) as c:
        r = c.options(
            "/api/v1/routers",
            headers={
                "Origin": "https://panel.example",
                "Access-Control-Request-Method": "TRACE",
            },
        )
        allowed = r.headers.get("access-control-allow-methods", "")
        assert "TRACE" not in allowed
        assert "*" not in allowed


def test_preflight_allows_the_csrf_header(settings, monkeypatch):
    """The browser must be able to preflight X-CSRF-Token or every mutation is blocked."""
    monkeypatch.setattr(settings, "cors_origins", ["https://panel.example"])
    with _client_for(settings, monkeypatch) as c:
        r = c.options(
            "/api/v1/routers",
            headers={
                "Origin": "https://panel.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-CSRF-Token",
            },
        )
        assert "x-csrf-token" in r.headers.get("access-control-allow-headers", "").lower()


@pytest.mark.parametrize("raw_origin", ["*", " * ", "\t*\n"])
def test_padded_wildcard_origin_is_also_refused(settings, monkeypatch, raw_origin):
    """The guard must run on the stripped list, or " * " reaches CORSMiddleware as "*"."""
    monkeypatch.setattr(settings, "cors_origins", [raw_origin])
    with pytest.raises(ValueError, match="explicit origins"):
        create_app(settings, use_monitor=False)


def test_wildcard_among_explicit_origins_is_refused(settings, monkeypatch):
    monkeypatch.setattr(settings, "cors_origins", ["https://panel.example", " *"])
    with pytest.raises(ValueError, match="explicit origins"):
        create_app(settings, use_monitor=False)


def test_blank_origins_do_not_add_cors(settings, monkeypatch):
    """A list of empty strings must not be treated as "cors configured"."""
    monkeypatch.setattr(settings, "cors_origins", ["", "   "])
    with _client_for(settings, monkeypatch) as c:
        r = c.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in r.headers


# ------------------------------------------------------------------- logging (TUNNELGATE_LOG_LEVEL)
def test_log_level_setting_reaches_the_panel_logger(settings, monkeypatch):
    """TUNNELGATE_LOG_LEVEL is documented in the env example and the install guide.

    Nothing read it: the panel's logger inherited root's WARNING default, so every
    log.info() in app/ was dropped. create_app must apply the setting.
    """
    monkeypatch.setattr(settings, "log_level", "debug")
    create_app(settings, use_monitor=False)
    assert logging.getLogger("tunnelgate").getEffectiveLevel() == logging.DEBUG


def test_a_log_info_line_is_emitted_at_the_configured_level(settings, monkeypatch, capsys):
    """The behavioural half: setting a level proves nothing if no handler is attached."""
    monkeypatch.setattr(settings, "log_level", "info")
    create_app(settings, use_monitor=False)
    logging.getLogger("tunnelgate").info("probe line %d", 7)
    captured = capsys.readouterr()
    assert "probe line 7" in captured.err


def test_an_info_line_is_suppressed_when_the_level_is_warning(settings, monkeypatch, capsys):
    """A configured level has to cut both ways, or it is decoration."""
    monkeypatch.setattr(settings, "log_level", "warning")
    create_app(settings, use_monitor=False)
    logging.getLogger("tunnelgate").info("dropped line")
    logging.getLogger("tunnelgate").warning("kept line")
    captured = capsys.readouterr()
    assert "dropped line" not in captured.err
    assert "kept line" in captured.err


def test_an_unknown_log_level_falls_back_to_info_and_says_so(settings, monkeypatch, capsys):
    """A typo must not stop the boot, and must not silently change verbosity."""
    monkeypatch.setattr(settings, "log_level", "verbose")
    create_app(settings, use_monitor=False)
    assert logging.getLogger("tunnelgate").getEffectiveLevel() == logging.INFO
    assert "unknown TUNNELGATE_LOG_LEVEL" in capsys.readouterr().err


def test_configure_logging_is_idempotent(settings, monkeypatch, capsys):
    """Two app instances in one process must not double lines (journald rate-limits, alerts trip)."""
    monkeypatch.setattr(settings, "log_level", "info")
    create_app(settings, use_monitor=False)
    create_app(settings, use_monitor=False)
    logging.getLogger("tunnelgate").info("exactly once")
    assert capsys.readouterr().err.count("exactly once") == 1


# --------------------------------------------------------------------------- stats scoping
def test_stats_are_scoped_to_the_routers_a_viewer_may_reach(client, api):
    """A viewer granted one of three routers must not learn that the other two exist.

    The dashboard tiles render for every role, so the counters answer the same question the
    router list does. Counting the whole table would tell a viewer the fleet's size and health
    for devices they cannot open.
    """
    from app.db import session_scope
    from app.models import RouterGrant, User
    from app.security import hash_password

    first = api.create_router("Stats Granted")
    api.create_router("Stats Hidden One")
    api.create_router("Stats Hidden Two")
    with session_scope() as s:
        viewer = User(
            username="stats-viewer", role="viewer", password_hash=hash_password("user-t3st-pass")
        )
        s.add(viewer)
        s.flush()
        s.add(RouterGrant(user_id=viewer.id, router_id=first["id"]))
        s.commit()

    admin = client.get("/api/v1/stats")
    assert admin.status_code == 200
    assert admin.json()["routers_total"] == 3

    login = client.post(
        "/api/auth/login", json={"username": "stats-viewer", "password": "user-t3st-pass"}
    )
    assert login.status_code == 200, login.text
    scoped = client.get("/api/v1/stats")
    assert scoped.status_code == 200
    body = scoped.json()
    assert body["routers_total"] == 1
    assert body["routers_pending"] == 1
    # A viewer's fleet view is exactly what they were granted, nothing wider.
    assert body["routers_online"] == 0
    assert body["routers_offline"] == 0


def test_stats_are_unchanged_for_an_admin(client, api):
    """The scope must not narrow anything for a role that already sees every router."""
    api.create_router("Admin Stats One")
    api.create_router("Admin Stats Two")
    body = client.get("/api/v1/stats").json()
    assert body["routers_total"] == 2
