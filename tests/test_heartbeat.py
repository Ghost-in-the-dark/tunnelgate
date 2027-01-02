"""Heartbeat contract: three token channels, a lenient body, and what a heartbeat may not do.

The endpoint is router-facing, so it is exercised the way a stock OpenWrt device would call it:
no curl, no custom headers, credentials in the URL userinfo or in an HTTP Basic header.
"""

from __future__ import annotations

import base64
import json

from app.models import Router, RouterLuciSession, RouterRuntime


def _basic(token: str) -> dict[str, str]:
    encoded = base64.b64encode(f"{token}:".encode()).decode()
    return {"Authorization": f"Basic {encoded}"}


def _install(api, client, name: str = "Beating") -> dict:
    """Create a router and take it through the exchange, returning the exchange payload."""
    created = api.create_router(name)
    r = api.exchange(created["bootstrap_token"])
    assert r.status_code == 200, r.text
    return {"id": created["id"], **r.json()}


def _beat(client, router_id: str, headers=None, body=None, **kw):
    return client.post(
        f"/api/v1/routers/{router_id}/heartbeat",
        headers=headers or {},
        json=body if body is not None else {"hostname": "beating"},
        **kw,
    )


# --------------------------------------------------------------------------- token channels
def test_heartbeat_accepts_the_header_token(api, client):
    installed = _install(api, client)
    r = _beat(client, installed["id"], headers={"X-Api-Token": installed["api_token"]})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True


def test_heartbeat_accepts_the_token_as_the_basic_username(api, client):
    """The channel a stock OpenWrt device actually has."""
    installed = _install(api, client)
    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text


def test_heartbeat_accepts_the_token_in_the_body(api, client):
    installed = _install(api, client)
    r = _beat(
        client,
        installed["id"],
        body={"api_token": installed["api_token"], "hostname": "from-body"},
    )
    assert r.status_code == 200, r.text


def test_heartbeat_ignores_the_password_half_of_basic_auth(api, client):
    installed = _install(api, client)
    encoded = base64.b64encode(f"{installed['api_token']}:ignored".encode()).decode()
    r = _beat(client, installed["id"], headers={"Authorization": f"Basic {encoded}"})
    assert r.status_code == 200, r.text


def test_heartbeat_header_wins_over_body_token(api, client):
    """A body token must not be able to override a header that already authenticated."""
    installed = _install(api, client)
    r = _beat(
        client,
        installed["id"],
        headers={"X-Api-Token": installed["api_token"]},
        body={"api_token": "tg_not-a-real-token"},
    )
    assert r.status_code == 200, r.text


def test_heartbeat_rejects_a_wrong_token(api, client):
    installed = _install(api, client)
    r = _beat(client, installed["id"], headers={"X-Api-Token": "tg_wrong"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "invalid_api_token"


def test_heartbeat_401_carries_the_basic_challenge(api, client):
    """Without the challenge uclient-fetch never retries with the credentials it has."""
    installed = _install(api, client)
    r = _beat(client, installed["id"], headers={"X-Api-Token": "tg_wrong"})
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == 'Basic realm="tunnelgate"'


def test_heartbeat_unknown_router_also_challenges(client):
    r = _beat(client, "no-such-router", headers={"X-Api-Token": "tg_anything"})
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == 'Basic realm="tunnelgate"'


def test_heartbeat_rejects_a_malformed_authorization_header(api, client):
    installed = _install(api, client)
    for header in ("Basic !!!not-base64", "Basic bm9jb2xvbg==", "Bearer abc", "Basic", ""):
        r = _beat(client, installed["id"], headers={"Authorization": header})
        assert r.status_code == 401, (header, r.status_code)


# --------------------------------------------------------------------------- lenient bodies
def test_heartbeat_accepts_a_form_content_type(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        content=json.dumps({"hostname": "openwrt-lab"}).encode(),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            **_basic(installed["api_token"]),
        },
    )
    assert r.status_code == 200, r.text


def test_heartbeat_accepts_a_chunked_form_post(api, client):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        content=json.dumps({"hostname": "openwrt-lab"}).encode(),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Transfer-Encoding": "chunked",
            **_basic(installed["api_token"]),
        },
    )
    assert r.status_code == 200, r.text


def test_heartbeat_treats_an_unparsable_body_as_no_report(api, client, db):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        content=b"not json at all",
        headers=_basic(installed["api_token"]),
    )
    assert r.status_code == 200, r.text
    # The beat still counts: last_heartbeat_at moved even though nothing was reported.
    db.expire_all()
    assert db.get(Router, installed["id"]).last_heartbeat_at is not None


def test_heartbeat_degrades_an_invalid_field(api, client, db):
    installed = _install(api, client)
    r = client.post(
        f"/api/v1/routers/{installed['id']}/heartbeat",
        content=json.dumps({"hostname": "kept", "uptime_seconds": -5}).encode(),
        headers=_basic(installed["api_token"]),
    )
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.get(Router, installed["id"]).hostname == "kept"


def test_heartbeat_copies_reported_metadata(api, client, db):
    installed = _install(api, client)
    r = _beat(
        client,
        installed["id"],
        headers=_basic(installed["api_token"]),
        body={
            "hostname": "openwrt-lab",
            "model": "GL-MT3000",
            "openwrt_version": "23.05.5",
            "mac": "aa:bb:cc:dd:ee:ff",
            "lan_ip": "192.168.50.150",
            "uptime_seconds": 4321,
            "client_version": "1.0.0",
        },
    )
    assert r.status_code == 200, r.text
    db.expire_all()
    row = db.get(Router, installed["id"])
    assert row.hostname == "openwrt-lab"
    assert row.model == "GL-MT3000"
    assert row.lan_ip == "192.168.50.150"
    assert row.uptime_seconds == 4321


# --------------------------------------------------------------------------- what it may not do
def test_heartbeat_cannot_mark_a_router_online(api, client, db):
    """The contract's hardest rule: "online" means an observed listener, not a claim."""
    installed = _install(api, client)
    db.expire_all()
    assert db.get(Router, installed["id"]).status == "awaiting"

    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text

    db.expire_all()
    assert db.get(Router, installed["id"]).status == "awaiting"
    assert r.json()["status"] == "awaiting"


def test_heartbeat_promotes_awaiting_when_a_listener_is_observed(api, client, db):
    installed = _install(api, client)
    db.expire_all()
    row = db.get(Router, installed["id"])
    row.runtime = RouterRuntime(router_id=row.id, tunnel_present=True)
    db.commit()

    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.get(Router, installed["id"]).status == "online"


def _issue_console_key(db, router_id: str) -> None:
    """Mint the panel's console key the way opening a console does, without the HTTP dance."""
    from app.services import keys as keys_service

    db.expire_all()
    keys_service.issue_console_key(db, db.get(Router, router_id))
    db.commit()


def test_heartbeat_delivers_the_console_registration_once(api, client, db):
    """The registration is advertised until the router says it wrote the key."""
    installed = _install(api, client)
    _issue_console_key(db, installed["id"])

    first = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert first.status_code == 200, first.text
    registration = first.json()["console"]
    assert registration is not None
    assert registration["serial"] >= 1
    assert registration["public_key"].startswith("ssh-ed25519 ")


def test_heartbeat_records_the_console_installed_claim(api, client, db):
    installed = _install(api, client)
    _issue_console_key(db, installed["id"])
    _beat(client, installed["id"], headers=_basic(installed["api_token"]))

    second = _beat(
        client,
        installed["id"],
        headers=_basic(installed["api_token"]),
        body={"hostname": "beating", "console_installed": True},
    )
    assert second.status_code == 200, second.text
    assert second.json()["console"] is None
    db.expire_all()
    assert db.get(Router, installed["id"]).console_installed_at is not None


def test_heartbeat_without_the_claim_keeps_advertising_the_registration(api, client, db):
    installed = _install(api, client)
    _issue_console_key(db, installed["id"])

    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    assert r.json()["console"] is not None
    db.expire_all()
    assert db.get(Router, installed["id"]).console_installed_at is None


def test_heartbeat_backfills_a_console_key_missing_from_a_router(api, client, db):
    """Routers added before exchange provisioned the key converge on their next heartbeat."""
    installed = _install(api, client)
    db.expire_all()
    row = db.get(Router, installed["id"])
    row.console_public_key = None
    row.console_key_sealed = None
    row.console_key_fingerprint = None
    row.console_key_serial = 0
    row.console_installed_at = None
    db.commit()

    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    registration = r.json()["console"]
    assert registration is not None
    assert registration["serial"] == 1
    assert registration["public_key"].startswith("ssh-ed25519 ")
    db.expire_all()
    row = db.get(Router, installed["id"])
    assert row.console_key_serial == 1
    assert row.console_key_sealed
    assert row.console_installed_at is None


def test_heartbeat_does_not_issue_a_console_key_when_console_is_disabled(api, client, db, settings):
    installed = _install(api, client)
    db.expire_all()
    row = db.get(Router, installed["id"])
    row.console_public_key = None
    row.console_key_sealed = None
    row.console_key_fingerprint = None
    row.console_key_serial = 0
    db.commit()
    settings.console_enabled = False

    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    assert r.json()["console"] is None
    db.expire_all()
    assert db.get(Router, installed["id"]).console_public_key is None


def test_heartbeat_returns_the_desired_heartbeat_url(api, client):
    installed = _install(api, client)
    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    desired = r.json()["desired"]
    assert desired["heartbeat_url"].endswith(f"/api/v1/routers/{installed['id']}/heartbeat")


def test_heartbeat_carries_the_ssh_endpoint_the_exchange_gave(api, client):
    """The heartbeat repeats the ssh endpoint so a router whose panel moved can follow it.

    The exchange is the only place an installer looks at ssh; a router installed before the
    panel moved never re-runs it, so the heartbeat's desired payload has to carry the same
    endpoint (including the host key fingerprint the router verifies before moving).
    """
    installed = _install(api, client)
    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    desired = r.json()["desired"]
    assert desired["ssh"] == installed["ssh"]
    assert desired["ssh"]["host_key_fingerprint"].startswith("SHA256:")


def test_heartbeat_follows_a_changed_ssh_endpoint(api, client, settings):
    """Change the endpoint in settings and the next heartbeat tells the router about it."""
    installed = _install(api, client)
    settings.public_url = "https://gate.example.com"
    settings.ssh_host = "10.1.1.5"
    settings.ssh_port = 9445
    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 200, r.text
    ssh = r.json()["desired"]["ssh"]
    assert ssh["host"] == "10.1.1.5"
    assert ssh["port"] == 9445


def test_revoked_router_loses_heartbeat_access(api, admin_client, client, db):
    installed = _install(api, client)
    assert admin_client.delete(f"/api/v1/routers/{installed['id']}").status_code == 204

    r = _beat(client, installed["id"], headers=_basic(installed["api_token"]))
    assert r.status_code == 401


def test_heartbeat_ignores_a_non_string_body_token(api, client):
    """Only a string can be a token; a JSON object in that field is malformed, not a credential."""
    installed = _install(api, client)
    r = _beat(client, installed["id"], body={"api_token": {"$ne": None}})
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == 'Basic realm="tunnelgate"'


def test_heartbeat_accepts_the_colon_less_basic_payload(api, client):
    """base64(TOKEN) with no colon, the shape a stock OpenWrt device puts on the wire."""
    installed = _install(api, client)
    encoded = base64.b64encode(installed["api_token"].encode()).decode()
    r = _beat(client, installed["id"], headers={"Authorization": f"Basic {encoded}"})
    assert r.status_code == 200, r.text


# ------------------------------------------------------------------- passwordless LuCI
def test_heartbeat_stores_an_agent_minted_luci_session(api, client, db):
    installed = _install(api, client)
    sid = "a" * 32
    r = _beat(
        client,
        installed["id"],
        headers=_basic(installed["api_token"]),
        body={"hostname": "openwrt", "luci_session": sid},
    )
    assert r.status_code == 200, r.text
    db.expire_all()
    row = db.get(RouterLuciSession, installed["id"])
    assert row is not None
    assert row.sid == sid
    assert row.username == "root"


def test_heartbeat_updates_and_clears_the_luci_session(api, client, db):
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    first = "a" * 32
    second = "b" * 32
    _beat(client, installed["id"], headers=headers, body={"luci_session": first})
    _beat(client, installed["id"], headers=headers, body={"luci_session": second})
    db.expire_all()
    assert db.get(RouterLuciSession, installed["id"]).sid == second

    # An empty value withdraws the stale session the agent noticed had died.
    r = _beat(client, installed["id"], headers=headers, body={"luci_session": ""})
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.get(RouterLuciSession, installed["id"]) is None


def test_heartbeat_leaves_the_luci_session_alone_when_the_field_is_absent(api, client, db):
    """An older agent, or a router without rpcd, must not wipe a working session."""
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    _beat(client, installed["id"], headers=headers, body={"luci_session": "c" * 32})
    _beat(client, installed["id"], headers=headers, body={"hostname": "openwrt"})
    db.expire_all()
    assert db.get(RouterLuciSession, installed["id"]).sid == "c" * 32


def test_heartbeat_ignores_a_malformed_luci_session(api, client, db):
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    for bad in ("not-hex", "A" * 31, "g" * 32, "<script>", "a" * 33):
        r = _beat(client, installed["id"], headers=headers, body={"luci_session": bad})
        assert r.status_code == 200, (bad, r.text)
    db.expire_all()
    assert db.get(RouterLuciSession, installed["id"]) is None


def test_revoking_a_key_clears_the_luci_session(api, admin_client, client, db):
    installed = _install(api, client)
    _beat(
        client,
        installed["id"],
        headers=_basic(installed["api_token"]),
        body={"luci_session": "d" * 32},
    )
    db.expire_all()
    assert db.get(RouterLuciSession, installed["id"]) is not None
    # The admin rotate endpoint revokes the old key; the old session must go with it.
    rotated = admin_client.post(f"/api/v1/routers/{installed['id']}/rotate-key?confirm=true")
    assert rotated.status_code == 200, rotated.text
    db.expire_all()
    assert db.get(RouterLuciSession, installed["id"]) is None


# --------------------------------------------------------------------------- console host key
_FP = "SHA256:" + base64.b64encode(b"a-router-host-key").decode().rstrip("=")
_OTHER_FP = "SHA256:" + base64.b64encode(b"another-router-host-key").decode().rstrip("=")


def test_heartbeat_pins_the_first_well_formed_console_host_key(api, client, db):
    """The agent reports the router's SSH host key; the panel pins the first value it receives."""
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    r = _beat(
        client,
        installed["id"],
        headers=headers,
        body={"hostname": "openwrt", "console_host_key_fingerprint": _FP},
    )
    assert r.status_code == 200, r.text
    db.expire_all()
    row = db.get(Router, installed["id"])
    assert row.console_host_key_fingerprint == _FP
    assert row.console_host_key_seen_at is not None


def test_heartbeat_keeps_the_console_host_key_pin_on_mismatch(api, client, db, caplog):
    """A different reported key is logged, never allowed to overwrite the pin."""
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    _beat(
        client,
        installed["id"],
        headers=headers,
        body={"hostname": "openwrt", "console_host_key_fingerprint": _FP},
    )
    with caplog.at_level("WARNING", logger="tunnelgate"):
        r = _beat(
            client,
            installed["id"],
            headers=headers,
            body={"hostname": "openwrt", "console_host_key_fingerprint": _OTHER_FP},
        )
    assert r.status_code == 200, r.text
    db.expire_all()
    assert db.get(Router, installed["id"]).console_host_key_fingerprint == _FP
    assert "console host key mismatch" in caplog.text


def test_heartbeat_ignores_a_malformed_console_host_key(api, client, db, caplog):
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    for bad in ("", "not-a-fingerprint", "SHA256:", "MD5:abc", "SHA256:" + "a" * 200):
        with caplog.at_level("WARNING", logger="tunnelgate"):
            r = _beat(
                client,
                installed["id"],
                headers=headers,
                body={"hostname": "openwrt", "console_host_key_fingerprint": bad},
            )
        assert r.status_code == 200, (bad, r.text)
    db.expire_all()
    assert db.get(Router, installed["id"]).console_host_key_fingerprint is None


def test_heartbeat_pins_and_keeps_the_seen_at_of_a_matching_key(api, client, db):
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    _beat(
        client,
        installed["id"],
        headers=headers,
        body={"hostname": "openwrt", "console_host_key_fingerprint": _FP},
    )
    db.expire_all()
    first = db.get(Router, installed["id"]).console_host_key_seen_at
    r = _beat(
        client,
        installed["id"],
        headers=headers,
        body={"hostname": "openwrt", "console_host_key_fingerprint": _FP},
    )
    assert r.status_code == 200
    db.expire_all()
    row = db.get(Router, installed["id"])
    assert row.console_host_key_fingerprint == _FP
    assert row.console_host_key_seen_at == first


def test_heartbeat_reports_a_cleared_pin_again(api, admin_client, client, db):
    """After an admin clears the pin, the next heartbeat re-pins the key the router reports."""
    installed = _install(api, client)
    headers = _basic(installed["api_token"])
    _beat(
        client,
        installed["id"],
        headers=headers,
        body={"hostname": "openwrt", "console_host_key_fingerprint": _FP},
    )
    cleared = admin_client.delete(f"/api/v1/routers/{installed['id']}/console/host-key")
    assert cleared.status_code == 204, cleared.text
    db.expire_all()
    assert db.get(Router, installed["id"]).console_host_key_fingerprint is None
    _beat(
        client,
        installed["id"],
        headers=headers,
        body={"hostname": "openwrt", "console_host_key_fingerprint": _OTHER_FP},
    )
    db.expire_all()
    assert db.get(Router, installed["id"]).console_host_key_fingerprint == _OTHER_FP
