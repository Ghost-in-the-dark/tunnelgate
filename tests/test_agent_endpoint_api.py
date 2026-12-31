"""The three settings endpoints: who may call them, what they validate, what they persist.

The agent endpoint decides where freshly installed routers send their bootstrap token, so the
permissions here are the interesting part: admin-only, CSRF-guarded, audited, and the test route
must never persist what it probes.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.db import session_scope
from app.services import agent_endpoint
from tests.conftest import login_and_enrol

URL = "/api/v1/settings/agent-endpoint"


def csrf(client: TestClient) -> str:
    return client.headers[get_settings().csrf_header]


def login(client: TestClient, username: str, password: str) -> None:
    r = login_and_enrol(client, username, password)
    assert r.status_code == 200, r.text
    # For an account with no MFA the returned response is the enrolment enable response, and
    # login_and_enrol already wrote both cookies and synced the CSRF header.
    client.headers[get_settings().csrf_header] = client.cookies[get_settings().csrf_cookie_name]


def stored_value():
    from app.models import PanelSetting

    with session_scope() as db:
        row = db.get(PanelSetting, agent_endpoint.AGENT_ENDPOINT_KEY)
        return row.value if row else None


# ------------------------------------------------------------------ reading
def test_get_reports_the_environment_value_and_its_source(admin_client) -> None:
    r = admin_client.get(URL)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent_url"] == "http://testserver"
    assert body["agent_endpoint"] == {
        "scheme": "http",
        "host": "testserver",
        "port": None,
        "source": "environment",
        "verify_tls": True,
    }


def test_get_requires_a_session(client: TestClient) -> None:
    assert client.get(URL).status_code == 401


def test_get_is_admin_only(client: TestClient, make_user) -> None:
    make_user("viewer1", role="viewer")
    login(client, "viewer1", "user-t3st-pass")
    assert client.get(URL).status_code == 403


def test_config_endpoint_exposes_the_agent_url(admin_client) -> None:
    body = admin_client.get("/api/v1/config").json()
    assert body["agent_url"] == "http://testserver"
    assert body["agent_endpoint"]["source"] == "environment"
    assert body["agent_endpoint_testable"] is True


# ------------------------------------------------------------------ writing
def test_put_stores_an_override_and_reports_database(admin_client) -> None:
    r = admin_client.put(URL, json={"scheme": "https", "host": "panel.example.com", "port": 8443})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent_url"] == "https://panel.example.com:8443"
    assert body["agent_endpoint"]["source"] == "database"
    assert stored_value() is not None
    # And the value the SPA reads back on the next page load is the same one.
    assert admin_client.get(URL).json()["agent_endpoint"]["source"] == "database"


def test_put_requires_csrf(admin_client) -> None:
    admin_client.headers.pop(get_settings().csrf_header)
    r = admin_client.put(URL, json={"scheme": "https", "host": "panel.example.com", "port": None})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_failed"


@pytest.mark.parametrize(
    ("payload", "field"),
    [
        ({"scheme": "https", "host": "bad host", "port": None}, "host"),
        ({"scheme": "ftp", "host": "panel.example.com", "port": None}, "scheme"),
        ({"scheme": "https", "host": "panel.example.com", "port": 70000}, "port"),
    ],
)
def test_put_returns_field_level_errors_the_spa_can_map(admin_client, payload, field) -> None:
    r = admin_client.put(URL, json=payload)
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["error"]["code"] == "validation_error"
    locs = [f["loc"] for f in body["error"]["details"]["fields"]]
    # fieldErrors() in web/src/lib/api.ts keys by the first entry after "body".
    assert ["body", field] in locs
    assert stored_value() is None


def test_put_is_admin_only(client: TestClient, make_user) -> None:
    make_user("op1", role="operator")
    login(client, "op1", "user-t3st-pass")
    r = client.put(URL, json={"scheme": "https", "host": "panel.example.com", "port": None})
    assert r.status_code == 403


def test_delete_restores_the_environment_value(admin_client) -> None:
    admin_client.put(URL, json={"scheme": "https", "host": "moved.example.com", "port": None})
    r = admin_client.delete(URL)
    assert r.status_code == 200, r.text
    assert r.json()["agent_endpoint"]["source"] == "environment"
    assert stored_value() is None
    # Idempotent: a second reset is not an error.
    assert admin_client.delete(URL).status_code == 200


def test_delete_requires_csrf(admin_client) -> None:
    admin_client.headers.pop(get_settings().csrf_header)
    assert admin_client.delete(URL).status_code == 403


def test_writes_are_audited(admin_client) -> None:
    admin_client.put(URL, json={"scheme": "https", "host": "panel.example.com", "port": None})
    admin_client.delete(URL)
    body = admin_client.get("/api/v1/audit?limit=50").json()
    actions = [row["action"] for row in body["items"]]
    assert "settings.agent_endpoint.save" in actions
    assert "settings.agent_endpoint.reset" in actions


# ------------------------------------------------------------------ probing
def test_test_route_probes_and_persists_nothing(admin_client, monkeypatch) -> None:
    calls: list[str] = []

    def fake_probe(url, timeout=5.0, *, verify_tls=True):
        calls.append(url)
        return {
            "ok": True,
            "checked_url": url + "/api/v1/health",
            "status_code": 200,
            "latency_ms": 12,
            "error": None,
        }

    monkeypatch.setattr(agent_endpoint, "probe", fake_probe)
    r = admin_client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={"scheme": "https", "host": "candidate.example.com", "port": None},
    )
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert r.json()["checked_url"] == "https://candidate.example.com/api/v1/health"
    assert calls == ["https://candidate.example.com"]
    assert stored_value() is None
    # The effective endpoint did not move either.
    assert admin_client.get(URL).json()["agent_endpoint"]["source"] == "environment"


def test_test_route_reports_a_failure_without_a_500(admin_client, monkeypatch) -> None:
    def fake_probe(url, timeout=5.0, *, verify_tls=True):
        return {
            "ok": False,
            "checked_url": url + "/api/v1/health",
            "status_code": None,
            "latency_ms": None,
            "error": "connection refused",
        }

    monkeypatch.setattr(agent_endpoint, "probe", fake_probe)
    r = admin_client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={"scheme": "https", "host": "nope.example.com", "port": None},
    )
    assert r.status_code == 200
    assert r.json()["ok"] is False
    assert r.json()["error"] == "connection refused"


def test_test_route_validates_before_probing(admin_client, monkeypatch) -> None:
    called = []
    monkeypatch.setattr(agent_endpoint, "probe", lambda *a, **k: called.append(a))
    r = admin_client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={"scheme": "https", "host": "bad host", "port": None},
    )
    assert r.status_code == 422
    assert called == []


def test_test_route_is_admin_only(client: TestClient, make_user) -> None:
    make_user("viewer2", role="viewer")
    login(client, "viewer2", "user-t3st-pass")
    r = client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={"scheme": "https", "host": "panel.example.com", "port": None},
    )
    assert r.status_code == 403


# ------------------------------------------------------------------ TLS trust over the API
def test_get_reports_verification_on_by_default(admin_client) -> None:
    """The environment value has no TLS knob, so it reports the safe default."""
    body = admin_client.get(URL).json()
    assert body["agent_endpoint"]["verify_tls"] is True
    assert body["agent_endpoint"]["source"] == "environment"


def test_config_endpoint_exposes_the_tls_policy(admin_client) -> None:
    """The SPA reads /api/v1/config to render its banner, so the flag has to be there too."""
    body = admin_client.get("/api/v1/config").json()
    assert body["agent_endpoint"]["verify_tls"] is True


def test_put_stores_a_self_signed_acceptance_and_echoes_it(admin_client) -> None:
    r = admin_client.put(
        URL,
        json={
            "scheme": "https",
            "host": "self.example.com",
            "port": None,
            "verify_tls": False,
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent_endpoint"]["verify_tls"] is False
    assert body["agent_endpoint"]["source"] == "database"
    # The URL is untouched by the policy: still a plain, pasteable address.
    assert body["agent_url"] == "https://self.example.com"
    # And it is what the SPA reads back on the next page load.
    assert admin_client.get(URL).json()["agent_endpoint"]["verify_tls"] is False


def test_put_defaults_to_verifying_when_the_field_is_omitted(admin_client) -> None:
    """A client that never learned about this field must not disable certificate checks."""
    r = admin_client.put(URL, json={"scheme": "https", "host": "plain.example.com", "port": None})
    assert r.status_code == 200, r.text
    assert r.json()["agent_endpoint"]["verify_tls"] is True


def test_http_overrides_a_submitted_false_rather_than_rejecting_it(admin_client) -> None:
    """Normalisation, not validation: the save succeeds and reports verification on.

    An http endpoint has no certificate to verify, so accepting the flag and reporting true is
    the honest answer; a 422 would reject a request that asked for nothing impossible.
    """
    r = admin_client.put(
        URL,
        json={
            "scheme": "http",
            "host": "plain.example.com",
            "port": None,
            "verify_tls": False,
        },
    )
    assert r.status_code == 200, r.text
    assert r.json()["agent_endpoint"]["verify_tls"] is True


def test_an_http_stint_does_not_pin_verification_on_forever(admin_client) -> None:
    """The reported true for http is a report, not a one-way latch on the setting.

    An operator who temporarily switches to http (say, while nginx is being reconfigured) and
    then returns to https must be able to get back to the self-signed acceptance they chose.
    The row is normalised while it is http, so the SPA shows true there; re-submitting the
    choice restores it. This pins that the round trip is possible - if http silently wrote a
    permanent true, the operator would have no way back except clearing the row.
    """
    admin_client.put(
        URL,
        json={"scheme": "https", "host": "self.example.com", "port": None, "verify_tls": False},
    )
    admin_client.put(
        URL,
        json={"scheme": "http", "host": "self.example.com", "port": None, "verify_tls": False},
    )
    assert admin_client.get(URL).json()["agent_endpoint"]["verify_tls"] is True
    body = admin_client.put(
        URL,
        json={"scheme": "https", "host": "self.example.com", "port": None, "verify_tls": False},
    ).json()
    assert body["agent_endpoint"]["verify_tls"] is False


def test_delete_restores_verification(admin_client) -> None:
    admin_client.put(
        URL,
        json={"scheme": "https", "host": "self.example.com", "port": None, "verify_tls": False},
    )
    assert admin_client.get(URL).json()["agent_endpoint"]["verify_tls"] is False
    body = admin_client.delete(URL).json()
    assert body["agent_endpoint"]["source"] == "environment"
    assert body["agent_endpoint"]["verify_tls"] is True


def test_the_tls_decision_is_audited(admin_client) -> None:
    """Turning verification off is a security-relevant change and must leave a trace.

    While it is off, the router cannot tell this panel from an impostor, and the bootstrap and
    API tokens ride on that connection, so the audit row has to say what was decided.
    """
    import json

    from sqlalchemy import select

    from app.models import AuditLog

    admin_client.put(
        URL,
        json={"scheme": "https", "host": "self.example.com", "port": None, "verify_tls": False},
    )
    with session_scope() as db:
        row = (
            db.execute(
                select(AuditLog)
                .where(AuditLog.action == "settings.agent_endpoint.save")
                .order_by(AuditLog.id.desc())
            )
            .scalars()
            .first()
        )
        assert row is not None
        detail = json.loads(row.detail)
        assert detail["verify_tls"] is False


def test_the_test_route_probes_with_the_submitted_policy(admin_client, monkeypatch) -> None:
    """The probe must test what the operator is about to save."""
    seen: dict = {}

    def fake_probe(url, timeout=5.0, *, verify_tls=True):
        seen["url"] = url
        seen["verify_tls"] = verify_tls
        return {
            "ok": True,
            "checked_url": url + "/api/v1/health",
            "status_code": 200,
            "latency_ms": 8,
            "error": None,
        }

    monkeypatch.setattr(agent_endpoint, "probe", fake_probe)
    r = admin_client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={
            "scheme": "https",
            "host": "self.example.com",
            "port": None,
            "verify_tls": False,
        },
    )
    assert r.status_code == 200, r.text
    assert seen["verify_tls"] is False
    # Nothing was persisted by a probe.
    assert stored_value() is None


def test_the_test_route_forces_verification_on_for_http(admin_client, monkeypatch) -> None:
    """An http candidate cannot be probed with verification off, because there is nothing to skip."""
    seen: dict = {}

    def fake_probe(url, timeout=5.0, *, verify_tls=True):
        seen["verify_tls"] = verify_tls
        return {
            "ok": True,
            "checked_url": url + "/api/v1/health",
            "status_code": 200,
            "latency_ms": 4,
            "error": None,
        }

    monkeypatch.setattr(agent_endpoint, "probe", fake_probe)
    r = admin_client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={"scheme": "http", "host": "plain.example.com", "port": None, "verify_tls": False},
    )
    assert r.status_code == 200, r.text
    assert seen["verify_tls"] is True


# ------------------------------------------------------------------ SSRF guard on the probe
def test_the_probe_refuses_a_loopback_destination_before_httpx(monkeypatch) -> None:
    """The test button must not become a pivot onto the panel's own loopback services."""
    calls: list[str] = []

    def fake_get(*a, **k):
        calls.append(a[0])
        raise AssertionError("httpx must not be reached for a refused destination")

    monkeypatch.setattr("httpx.get", fake_get)
    result = agent_endpoint.probe("http://127.0.0.1:8080")
    assert result["ok"] is False
    assert result["status_code"] is None
    assert "non-public" in result["error"]
    assert calls == []


@pytest.mark.parametrize(
    "host",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "[::1]",
        "[fc00::1]",
        "[fe80::1]",
    ],
)
def test_every_non_public_literal_is_refused(host) -> None:
    result = agent_endpoint.probe(f"http://{host}:8080")
    assert result["ok"] is False
    assert "probe refused" in result["error"]


def test_a_hostname_resolving_to_mixed_public_and_private_is_refused(monkeypatch) -> None:
    """A DNS answer that includes one private address must fail the whole destination.

    Checking only the first address would let a hostile or misconfigured name whose A record
    order changes pass the guard while connecting to a private one.
    """
    import socket

    answers = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
    ]
    monkeypatch.setattr(agent_endpoint.socket, "getaddrinfo", lambda *a, **k: answers)
    result = agent_endpoint.probe("https://mixed.example.com")
    assert result["ok"] is False
    assert "non-public" in result["error"]
    assert "10.0.0.5" in result["error"]


def test_a_hostname_that_does_not_resolve_is_refused_before_httpx(monkeypatch) -> None:
    import socket

    def boom(*a, **k):
        raise socket.gaierror("nope")

    monkeypatch.setattr(agent_endpoint.socket, "getaddrinfo", boom)
    result = agent_endpoint.probe("https://unresolvable.example.com")
    assert result["ok"] is False
    assert "cannot resolve" in result["error"]


def test_the_allow_private_flag_lets_a_lan_panel_be_probed(settings, monkeypatch) -> None:
    """A LAN-only deployment sets the explicit opt-in; the guard is otherwise unusable there."""
    monkeypatch.setattr(settings, "agent_probe_allow_private", True)

    class Response:
        status_code = 200

        def json(self):
            return {"status": "ok"}

    seen: list[str] = []
    monkeypatch.setattr("httpx.get", lambda url, **k: seen.append(url) or Response())
    assert agent_endpoint.probe("http://127.0.0.1:8080")["ok"] is True
    assert seen


def test_the_allow_private_flag_defaults_off() -> None:
    from app.config import Settings

    assert Settings().agent_probe_allow_private is False


def test_the_test_route_refuses_a_private_candidate_and_persists_nothing(admin_client) -> None:
    r = admin_client.post(
        "/api/v1/settings/agent-endpoint/test",
        json={"scheme": "http", "host": "127.0.0.1", "port": 8080},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False
    assert body["status_code"] is None
    assert "probe refused" in body["error"]
    assert stored_value() is None
    # The refusal is a security-relevant probe outcome and stays in the audit trail.
    actions = [row["action"] for row in admin_client.get("/api/v1/audit?limit=20").json()["items"]]
    assert "settings.agent_endpoint.test" in actions
