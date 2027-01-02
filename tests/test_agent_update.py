"""Agent update contract: the ship bundle, the router-facing download, and when it is offered.

The router only learns about a new agent from the heartbeat `desired.agent_update` object and
pulls the archive from a router-token-authenticated endpoint. These tests pin the shape of
the archive (deterministic, checksummed, no unexpected members), the auth channels of the
download endpoint, and the "only older agents are offered an update" rule.
"""

from __future__ import annotations

import base64
import hashlib
import io
import tarfile

from app.models import Router
from app.services import agent_bundle, agent_signing


def _basic(token: str) -> dict[str, str]:
    encoded = base64.b64encode(f"{token}:".encode()).decode()
    return {"Authorization": f"Basic {encoded}"}


def _install(api, client, name: str = "Updating") -> dict:
    created = api.create_router(name)
    r = api.exchange(created["bootstrap_token"])
    assert r.status_code == 200, r.text
    return {"id": created["id"], **r.json()}


def _members(data: bytes) -> dict[str, bytes]:
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            out[member.name] = archive.extractfile(member).read()
    return out


def test_bundle_is_deterministic_and_checksummed():
    first = agent_bundle.build_agent_bundle()
    second = agent_bundle.build_agent_bundle()
    assert first.data == second.data
    assert first.sha256 == hashlib.sha256(first.data).hexdigest()
    assert first.version == agent_bundle.agent_version()
    members = _members(first.data)
    assert set(members) == {
        "VERSION",
        "SHA256SUMS",
        "json.sh",
        "ssh-loop",
        "tunnelgate-heartbeat",
        "tunnelgate-uninstall",
        "tunnelgate.init",
    }
    assert members["VERSION"].decode().strip() == first.version
    sums = {}
    for line in members["SHA256SUMS"].decode().splitlines():
        digest, name = line.split("  ", 1)
        sums[name] = digest
    for name in (
        "VERSION",
        "json.sh",
        "ssh-loop",
        "tunnelgate-heartbeat",
        "tunnelgate-uninstall",
        "tunnelgate.init",
    ):
        assert sums[name] == hashlib.sha256(members[name]).hexdigest()


def test_heartbeat_offers_an_update_to_an_older_agent(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        headers=_basic(installed["api_token"]),
        json={"client_version": "0.9", "api_token": installed["api_token"]},
    )
    assert r.status_code == 200, r.text
    update = r.json()["desired"]["agent_update"]
    assert update["version"] == agent_bundle.agent_version()
    assert update["url"].endswith(f"/api/v1/routers/{installed['id']}/agent-update")
    bundle = agent_bundle.build_agent_bundle()
    assert update["sha256"] == bundle.sha256
    assert agent_signing.verify(
        bundle.data, update["signature"], agent_signing.existing_public_key()
    )


def test_heartbeat_does_not_offer_an_update_to_a_current_agent(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        headers=_basic(installed["api_token"]),
        json={"client_version": agent_bundle.agent_version(), "api_token": installed["api_token"]},
    )
    assert r.status_code == 200, r.text
    assert "agent_update" not in (r.json().get("desired") or {})


def test_heartbeat_without_a_reported_version_does_not_offer_an_update(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        headers=_basic(installed["api_token"]),
        json={"hostname": "silent", "api_token": installed["api_token"]},
    )
    assert r.status_code == 200, r.text
    assert "agent_update" not in (r.json().get("desired") or {})


def test_agent_update_endpoint_serves_the_bundle_with_the_router_token(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/agent-update",
        headers=_basic(installed["api_token"]),
        json={"api_token": installed["api_token"]},
    )
    assert r.status_code == 200, r.text
    bundle = agent_bundle.build_agent_bundle()
    assert r.headers["content-type"] == "application/gzip"
    assert r.content == bundle.data
    assert r.headers["x-tunnelgate-agent-version"] == bundle.version
    assert r.headers["x-tunnelgate-agent-sha256"] == bundle.sha256
    assert agent_signing.verify(
        r.content,
        r.headers["x-tunnelgate-agent-signature"],
        agent_signing.existing_public_key(),
    )


def test_agent_update_endpoint_accepts_the_header_token(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/agent-update",
        headers={"X-Api-Token": installed["api_token"]},
        json={},
    )
    assert r.status_code == 200, r.text


def test_agent_update_endpoint_requires_authentication(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/agent-update",
        json={"api_token": "wrong"},
    )
    assert r.status_code == 401, r.text
    assert r.json()["error"]["code"] == "invalid_api_token"


def test_agent_update_endpoint_rejects_another_routers_token(api, client):
    one = _install(api, client, "One")
    two = _install(api, client, "Two")
    r = client.post(
        f"/api/v1/routers/{one['id']}/agent-update",
        headers=_basic(two["api_token"]),
        json={},
    )
    assert r.status_code == 401, r.text


def test_router_out_reports_the_shipped_agent_and_update_flag(api, client, db):
    installed = _install(api, client)
    row = db.get(Router, installed["id"])
    row.client_version = "0.9"
    db.commit()
    r = client.get(f"/api/v1/routers/{installed['id']}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["agent_version"] == agent_bundle.agent_version()
    assert body["agent_update_available"] is True

    row = db.get(Router, installed["id"])
    row.client_version = agent_bundle.agent_version()
    db.commit()
    r = client.get(f"/api/v1/routers/{installed['id']}")
    assert r.json()["agent_update_available"] is False


def test_needs_update_compares_versions_numerically():
    assert agent_bundle.needs_update("1.9", "1.10") is True
    assert agent_bundle.needs_update("1.10", "1.9") is False
    assert agent_bundle.needs_update("1.1", "1.1") is False
    assert agent_bundle.needs_update(None, "1.1") is False
    assert agent_bundle.needs_update("", "1.1") is False
    assert agent_bundle.needs_update("1.0") is True
