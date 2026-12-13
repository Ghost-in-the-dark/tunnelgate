"""The two listen addresses: panel (uvicorn) versus tunnel (sshd), and the doctor premise.

Before these settings one address did both jobs. That worked while everything was loopback
and broke the moment an operator wanted the panel on a private network and the tunnels
somewhere else - or the reverse. The split is easy to get half-right, because only ONE of
the two halves is under the app control:

  * the panel address is acted on by the LAUNCHER (systemd, docker, an operator command
    line), so the app can only validate it and report it;
  * the tunnel address is acted on by sshd, and sshd with GatewayPorts no DROPS the address
    it was given and binds loopback instead.

Both failure modes are silent: the panel comes up healthy, the keys look right, and the
only symptom is that routers never connect or the proxy 502s. So this file pins the
semantics the rest of the code depends on, and the last tests measure the sshd behaviour
that makes the doctor check necessary.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from unittest import mock

import pytest

from app import cli
from app.cli import FAIL, OK, WARN, Report, _check_listen_addresses
from app.config import bracket_address, validate_listen_address
from app.models import Router
from app.security import authorized_key_line
from app.services import keys as keys_service
from app.services import ports, proxy, tunnels
from tests.conftest import make_settings


def _text(report: Report) -> str:
    return " ".join(c.name + " " + c.detail + " " + c.fix for c in report.checks)


def _statuses(report: Report) -> dict[str, str]:
    return {c.name: c.status for c in report.checks}


def _request_from(peer: str, headers: dict[str, str] | None = None):
    """A request whose socket peer is `peer`, so the trust rule can be exercised directly."""
    from starlette.requests import Request

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
        "client": (peer, 4444),
        "server": ("panel.test", 80),
    }
    return Request(scope)


# --------------------------------------------------------------------------- the setting
def test_both_addresses_fall_back_to_the_legacy_knob(tmp_path) -> None:
    """An existing /etc/tunnelgate.env that only sets BIND_ADDRESS keeps working."""
    s = make_settings(tmp_path, bind_address="10.1.2.3")
    assert s.panel_bind_address == ""
    assert s.tunnel_bind_address == ""
    assert s.panel_listen_address == "10.1.2.3"
    assert s.tunnel_listen_address == "10.1.2.3"


def test_the_default_is_loopback(tmp_path) -> None:
    s = make_settings(tmp_path)
    assert s.panel_listen_address == "127.0.0.1"
    assert s.tunnel_listen_address == "127.0.0.1"


def test_the_split_wins_over_the_legacy_knob(tmp_path) -> None:
    """The deprecated field must not drag the new ones along once they are set."""
    s = make_settings(
        tmp_path,
        bind_address="10.0.0.1",
        panel_bind_address="10.0.0.2",
        tunnel_bind_address="10.0.0.3",
    )
    assert s.panel_listen_address == "10.0.0.2"
    assert s.tunnel_listen_address == "10.0.0.3"


def test_the_halves_are_independent(tmp_path) -> None:
    """One set, the other still following the legacy field."""
    s = make_settings(tmp_path, bind_address="10.0.0.1", tunnel_bind_address="10.0.0.3")
    assert s.panel_listen_address == "10.0.0.1"
    assert s.tunnel_listen_address == "10.0.0.3"


def test_an_empty_split_falls_through_instead_of_meaning_the_wildcard(tmp_path) -> None:
    """Empty must mean UNSET. uvicorn turns an empty --host into 0.0.0.0 plus [::]."""
    s = make_settings(tmp_path, bind_address="10.0.0.1", panel_bind_address="")
    assert s.panel_listen_address == "10.0.0.1"


@pytest.mark.parametrize("value", ["0.0.0.0", "::", "10.0.0.5", "192.168.1.1", "fe80::1", "[::1]"])
def test_any_address_the_operator_chooses_is_accepted(value: str) -> None:
    assert validate_listen_address(value) == value.strip("[]")


@pytest.mark.parametrize(
    "value",
    [
        "http://10.0.0.5",  # a URL, not an address
        "10.0.0.5/24",  # a CIDR, not an address
        "10.0.0.5:8080",  # a host:port pair
        "127.0.0.1:8080",
        "bad address",
        "*",
    ],
)
def test_an_unusable_address_is_refused(value: str) -> None:
    with pytest.raises(ValueError):
        validate_listen_address(value)


def test_a_port_in_the_address_names_the_setting_that_owns_the_port() -> None:
    """The most likely mistake: pasting host:port. The message has to say where the port goes."""
    with pytest.raises(ValueError) as caught:
        validate_listen_address("10.0.0.5:8080")
    message = str(caught.value)
    assert "port" in message
    assert "TUNNELGATE_PORT" in message


def test_brackets_are_added_only_for_ipv6() -> None:
    assert bracket_address("127.0.0.1") == "127.0.0.1"
    assert bracket_address("10.0.0.5") == "10.0.0.5"
    assert bracket_address("::1") == "[::1]"
    assert bracket_address("[::1]") == "[::1]"  # idempotent
    assert bracket_address("fe80::1") == "[fe80::1]"


def test_a_bad_setting_is_refused_at_start_up(tmp_path) -> None:
    """A typo must be a refusal, not a wildcard bind that nobody notices."""
    with pytest.raises(Exception) as caught:
        make_settings(tmp_path, panel_bind_address="10.0.0.5:8080")
    assert "listen address" in str(caught.value)


# --------------------------------------------------------------------------- dialing
@pytest.mark.parametrize("wildcard", ["0.0.0.0", "::", "[::]"])
def test_a_wildcard_listener_is_dialled_over_loopback(tmp_path, wildcard: str) -> None:
    """0.0.0.0 is a bind address, not a destination; connecting to it only works by accident."""
    s = make_settings(tmp_path, tunnel_bind_address=wildcard)
    # Brackets are accepted on input and normalised away, because they are a RENDERING
    # concern: they appear when the address is spliced into host:port, not in the setting.
    assert s.tunnel_listen_address == wildcard.strip("[]")
    assert s.tunnel_dial_address == "127.0.0.1"


def test_a_specific_listener_is_dialled_at_its_own_address(tmp_path) -> None:
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    assert s.tunnel_dial_address == "10.0.0.5"


# ------------------------------------------------------------- the address a router dials
# ssh_host is what THIS host probes. The install command is dialled from a customer network,
# where 127.0.0.1 is the router itself. Live symptom: the installer pinned the router's own
# dropbear key and refused with "HOST KEY MISMATCH", which reads as a machine in the middle.
def test_a_loopback_ssh_host_falls_through_to_the_public_origin(tmp_path) -> None:
    s = make_settings(tmp_path, ssh_host="127.0.0.1", public_url="https://gate.example.com")
    assert s.ssh_host == "127.0.0.1", "the probe address must not be rewritten"
    assert s.ssh_dial_host == "gate.example.com"


@pytest.mark.parametrize("loopback", ["127.0.0.1", "::1", "[::1]", "localhost", "0.0.0.0", "::"])
def test_every_spelling_of_this_host_falls_through(tmp_path, loopback: str) -> None:
    s = make_settings(tmp_path, ssh_host=loopback, public_url="https://gate.example.com")
    assert s.ssh_dial_host == "gate.example.com"


def test_an_explicit_ssh_host_is_never_overridden(tmp_path) -> None:
    """A separate SSH front end is a legitimate shape; the public name is only a fallback."""
    s = make_settings(tmp_path, ssh_host="10.1.1.5", public_url="https://gate.example.com")
    assert s.ssh_dial_host == "10.1.1.5"


def test_a_port_in_the_public_url_does_not_leak_into_the_host(tmp_path) -> None:
    s = make_settings(tmp_path, ssh_host="[::1]", public_url="https://p.example.org:8443")
    assert s.ssh_dial_host == "p.example.org"


def test_without_a_public_origin_the_loopback_is_returned_unchanged(tmp_path) -> None:
    """Nothing here can invent an address; doctor reports the gap instead."""
    s = make_settings(tmp_path, ssh_host="127.0.0.1")
    assert s.ssh_dial_host == "127.0.0.1"


def test_a_loopback_public_url_is_not_a_fallback(tmp_path) -> None:
    """A loopback public origin is the same problem wearing a different hat."""
    s = make_settings(tmp_path, ssh_host="127.0.0.1", public_url="http://127.0.0.1:8080")
    assert s.ssh_dial_host == "127.0.0.1"


@pytest.mark.parametrize(
    ("overrides", "reachable", "status"),
    [
        # The live deployment: loopback ssh_host plus a published public origin.
        ({"public_url": "https://gate.example.com"}, True, OK),
        # Same, but the name does not answer from here. A panel behind NAT cannot reach its
        # own public address, so this is a warning with the caveat, never a failure.
        ({"public_url": "https://gate.example.com"}, False, WARN),
        # An operator naming the address routers can reach.
        ({"ssh_host": "10.1.1.5"}, True, OK),
        # Neither: the install command points the router at itself.
        ({}, True, WARN),
    ],
)
def test_the_doctor_judges_the_address_a_router_will_dial(
    tmp_path, overrides, reachable: bool, status: str
) -> None:
    from app.cli import _report_dial_address

    report = Report()
    with mock.patch.object(cli, "_tcp_reachable", return_value=reachable):
        _report_dial_address(make_settings(tmp_path, **overrides), report)
    check = next(c for c in report.checks if c.name == "router ssh address")
    assert check.status == status, check.detail
    if status == WARN:
        # A warning is only useful if it names either the symptom or the uncertainty.
        assert "HOST KEY MISMATCH" in check.fix or "hairpinning" in check.fix, check.fix


def test_the_health_check_dials_where_the_listener_is(settings) -> None:
    """Hardcoding loopback here reported every live router unhealthy once the address moved."""
    settings.tunnel_bind_address = "10.0.0.5"
    with mock.patch.object(tunnels.http.client, "HTTPConnection") as connection:
        connection.return_value.getresponse.return_value.status = 200
        tunnels.health_check(21000, path="/", timeout=1.0)
    assert connection.call_args.args[0] == "10.0.0.5"
    assert connection.call_args.args[1] == 21000


def test_the_port_pool_probes_the_address_sshd_will_bind(settings) -> None:
    """A port free on loopback can be taken on the LAN interface, and vice versa."""
    settings.tunnel_bind_address = "10.0.0.5"
    with mock.patch.object(ports.socket, "socket") as sock:
        ports.port_free_in_os(21000)
    assert sock.return_value.bind.call_args.args[0][0] == "10.0.0.5"


# --------------------------------------------------------------------------- key rendering
def test_the_rendered_line_uses_the_tunnel_address(tmp_path) -> None:
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    line = authorized_key_line(
        "ssh-ed25519 AAAA test", bind_address=s.tunnel_listen_address, ports=[21000, 26000]
    )
    assert 'permitlisten="10.0.0.5:21000"' in line
    assert 'permitlisten="10.0.0.5:26000"' in line


def test_an_ipv6_tunnel_address_is_bracketed_in_the_line(tmp_path) -> None:
    """Unbracketed, sshd cannot parse the line and drops it whole (Permission denied)."""
    s = make_settings(tmp_path, tunnel_bind_address="::1")
    line = authorized_key_line(
        "ssh-ed25519 AAAA test", bind_address=s.tunnel_listen_address, ports=[21000]
    )
    assert 'permitlisten="[::1]:21000"' in line
    assert 'permitlisten="::1:21000"' not in line


def test_a_row_created_before_the_setting_still_follows_it(tmp_path, db) -> None:
    """The upgrade regression: the old column default must not pin a router to loopback.

    Router.bind_address defaults to "127.0.0.1", so every row that predates
    TUNNELGATE_TUNNEL_BIND_ADDRESS holds that literal. When the renderer preferred the row, an
    operator who set the setting got a key line granting loopback while sshd ran
    GatewayPorts clientspecified - the agent asked for the LAN address, sshd refused it
    ("remote port forwarding failed for listen port"), and the router simply never came up.
    Measured as a live failure before this test existed; the setting has to win here.
    """
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    item = Router(
        name="Legacy",
        slug="legacy",
        status="awaiting",
        http_port=20001,
        remote_port=20002,
        bind_address="127.0.0.1",  # the pre-existing column default
        ssh_user=s.ssh_user,
    )
    db.add(item)
    db.commit()
    keys_service.issue_key(db, item)
    db.commit()
    body = keys_service.render_authorized_keys(db, s)
    assert 'permitlisten="10.0.0.5:20002"' in body
    assert 'permitlisten="127.0.0.1:20002"' not in body


def test_the_router_row_cannot_override_the_tunnel_address(tmp_path, db) -> None:
    """The column is a record, not an input: nothing in the API lets an operator set it.

    RouterUpdate accepts name, group_name, notes and http_port only, so a row value that
    differs from the setting is always stale data (a hand edit or a database from a version
    where bind_address was the single knob). Honouring it would make one router silently
    unreachable with no way to notice through the UI.
    """
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    item = Router(
        name="Stale",
        slug="stale",
        status="awaiting",
        http_port=20001,
        remote_port=20002,
        bind_address="10.9.9.9",
        ssh_user=s.ssh_user,
    )
    db.add(item)
    db.commit()
    keys_service.issue_key(db, item)
    db.commit()
    body = keys_service.render_authorized_keys(db, s)
    assert 'permitlisten="10.0.0.5:20002"' in body
    assert "10.9.9.9" not in body


def test_the_route_spec_is_bracketed_for_the_proxy(tmp_path, db) -> None:
    """nginx proxy_pass and the Caddy dial splice this straight into host:port."""
    s = make_settings(tmp_path, tunnel_bind_address="::1")
    item = Router(
        name="V6",
        slug="v6-one",
        status="online",
        http_port=20001,
        remote_port=20002,
        bind_address="",
        ssh_user=s.ssh_user,
    )
    db.add(item)
    db.commit()
    with mock.patch("app.services.proxy.get_settings", return_value=s):
        routes = proxy.load_routes(db)
    assert routes[0].bind_address == "[::1]"


# --------------------------------------------------------------------------- the doctor
def test_the_doctor_is_quiet_when_both_listeners_are_loopback(tmp_path) -> None:
    report = Report()
    _check_listen_addresses(make_settings(tmp_path), report)
    statuses = _statuses(report)
    assert statuses["panel listener"] == OK
    assert statuses["tunnel listener"] == OK
    assert report.failures == []


def test_the_legacy_knob_is_named_as_deprecated(tmp_path) -> None:
    report = Report()
    _check_listen_addresses(make_settings(tmp_path, bind_address="10.0.0.5"), report)
    check = next(c for c in report.checks if c.name == "tunnel bind address")
    assert check.status == WARN
    assert "TUNNELGATE_PANEL_BIND_ADDRESS" in check.fix
    assert "TUNNELGATE_TUNNEL_BIND_ADDRESS" in check.fix


def test_an_overridden_legacy_knob_is_reported_not_warned(tmp_path) -> None:
    report = Report()
    _check_listen_addresses(
        make_settings(tmp_path, bind_address="10.0.0.5", tunnel_bind_address="127.0.0.1"),
        report,
    )
    assert _statuses(report)["tunnel bind address"] == OK


def test_a_non_loopback_tunnel_address_fails_while_sshd_says_no(tmp_path) -> None:
    """The trap: the setting is honoured by the app and discarded by sshd."""
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    report = Report()
    with mock.patch("app.cli._sshd_gateway_ports", return_value="no"):
        _check_listen_addresses(s, report)
    check = next(c for c in report.checks if c.name == "tunnel listener")
    assert check.status == FAIL
    # The fix has to be the actual remedy, not "that is wrong".
    assert "GatewayPorts clientspecified" in check.fix
    assert "firewall" in check.fix


def test_a_non_loopback_tunnel_address_passes_under_clientspecified(tmp_path) -> None:
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    report = Report()
    with mock.patch("app.cli._sshd_gateway_ports", return_value="clientspecified"):
        _check_listen_addresses(s, report)
    statuses = _statuses(report)
    assert statuses["tunnel listener"] == OK
    # The port range is no longer loopback-only, so the old "no firewall rule" claim is gone.
    assert statuses["tunnel firewall"] == WARN
    assert str(s.port_min) in _text(report)


def test_an_unknown_sshd_state_is_a_warning_not_a_pass(tmp_path) -> None:
    """Unprivileged `sshd -T` fails; claiming OK there would hide the trap."""
    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    report = Report()
    with mock.patch("app.cli._sshd_gateway_ports", return_value=None):
        _check_listen_addresses(s, report)
    check = next(c for c in report.checks if c.name == "tunnel listener")
    assert check.status == WARN
    assert "unknown" in check.detail.lower()


def test_the_panel_address_does_not_need_sshd_at_all(tmp_path) -> None:
    """Only the tunnel half goes through sshd; the panel half is the launcher job."""
    s = make_settings(tmp_path, panel_bind_address="10.0.0.5")
    report = Report()
    with mock.patch("app.cli._sshd_gateway_ports", side_effect=AssertionError("should not run")):
        _check_listen_addresses(s, report)
    assert _statuses(report)["panel listener"] == OK
    assert report.failures == []


# ------------------------------------------------------------------ proxy trust follows the bind
def test_the_default_trust_list_is_the_shipped_one(tmp_path) -> None:
    """Nothing changes for a loopback panel, which is every installation that works today."""
    s = make_settings(tmp_path)
    assert s.panel_listen_address == "127.0.0.1"
    assert s.proxy_trust_entries == ["127.0.0.1", "::1"]


def test_a_non_loopback_panel_trusts_its_own_address(tmp_path) -> None:
    """A same-host proxy dialling that address has THAT address as its socket peer.

    Measured on this box: with the panel on 192.168.88.109 the kernel sources the proxy
    connection from the LAN address, so a loopback-only trust list makes the panel ignore
    every X-Forwarded-For - one login bucket for the whole world, and the panel's own address
    in every audit row. The widening happens without the operator also editing
    TUNNELGATE_TRUSTED_PROXIES, because a setting that half-works is worse than none.
    """
    s = make_settings(tmp_path, panel_bind_address="192.168.88.109")
    assert s.proxy_trust_entries == ["127.0.0.1", "::1", "192.168.88.109"]


@pytest.mark.parametrize("address", ["[::1]", "::1", "0.0.0.0", "::", "[::]", ""])
def test_a_loopback_or_wildcard_panel_adds_nothing(tmp_path, address: str) -> None:
    """Brackets, loopback and the wildcard are not addresses a proxy can appear FROM.

    [::1] is what an operator copies out of a browser or an nginx config; the wildcard is not
    a source address at all. Adding either would put an entry in the derived list that can
    never match, which reads as a bug even though it is harmless.
    """
    s = make_settings(tmp_path, panel_bind_address=address)
    assert s.proxy_trust_entries == ["127.0.0.1", "::1"]


def test_an_ipv6_panel_address_is_added_without_brackets(tmp_path) -> None:
    """forwarded.py compares normalised addresses, so a bracketed entry would never match."""
    s = make_settings(tmp_path, panel_bind_address="2001:db8::5")
    assert s.proxy_trust_entries == ["127.0.0.1", "::1", "2001:db8::5"]


def test_an_explicit_entry_is_not_duplicated(tmp_path) -> None:
    """An operator who already listed the address must not end up with it twice."""
    s = make_settings(
        tmp_path, panel_bind_address="10.0.0.5", trusted_proxies=["127.0.0.1", "10.0.0.5"]
    )
    assert s.proxy_trust_entries == ["127.0.0.1", "10.0.0.5"]


def test_the_legacy_knob_widens_the_list_too(tmp_path) -> None:
    """The deprecated single address still moves the panel, so it must move the trust too."""
    s = make_settings(tmp_path, bind_address="10.1.2.3")
    assert s.proxy_trust_entries == ["127.0.0.1", "::1", "10.1.2.3"]


def test_the_forwarded_header_is_believed_from_the_panels_own_address(tmp_path) -> None:
    """The behaviour the property exists for, exercised through forwarded.client_ip."""
    from app import forwarded

    s = make_settings(tmp_path, panel_bind_address="192.168.88.109")
    request = _request_from("192.168.88.109", {"X-Forwarded-For": "203.0.113.9"})
    assert forwarded.client_ip(request, s) == "203.0.113.9"
    # And the same peer is still not believed when the panel is on loopback: that is the
    # regression an unconditional widening would cause.
    loopback = make_settings(tmp_path)
    assert forwarded.client_ip(request, loopback) == "192.168.88.109"


def test_a_foreign_peer_is_still_refused(tmp_path) -> None:
    """Widening to our own address must not widen to the LAN as a side effect."""
    from app import forwarded

    s = make_settings(tmp_path, panel_bind_address="192.168.88.109")
    request = _request_from("192.168.88.120", {"X-Forwarded-For": "203.0.113.9"})
    assert forwarded.client_ip(request, s) == "192.168.88.120"


@pytest.mark.parametrize("peer", ["127.0.0.1", "::1"])
def test_the_doctor_passes_the_proxy_trust_check_on_loopback(tmp_path, peer: str) -> None:
    """The shipped default has to stay silent, or every normal install grows a warning."""
    report = Report()
    _check_listen_addresses(make_settings(tmp_path, panel_bind_address=peer), report)
    assert _statuses(report)["proxy trust"] == OK
    assert report.failures == []


def test_the_doctor_warns_about_the_proxy_trust_list_when_the_panel_moves(tmp_path) -> None:
    """Only a WARN: the app half is already correct, and the launcher half may be too.

    The shipped ExecStart and the docker entrypoint derive --forwarded-allow-ips from the
    same address, so this fires on a hand-written command line - exactly the deployment where
    nobody would otherwise notice that uvicorn now believes one client for the whole world.
    """
    report = Report()
    _check_listen_addresses(make_settings(tmp_path, panel_bind_address="10.0.0.5"), report)
    check = next(c for c in report.checks if c.name == "proxy trust")
    assert check.status == WARN
    assert "10.0.0.5" in check.detail
    assert "--forwarded-allow-ips" in (check.fix or "")
    assert "TUNNELGATE_TRUSTED_PROXIES" in (check.fix or "")


@pytest.mark.parametrize("address", ["", "127.0.0.1", "::1", "[::1]"])
def test_the_doctor_says_the_proxy_is_loopback_only_when_it_is(tmp_path, address: str) -> None:
    """A panel on the wildcard is NOT loopback, and must not read like one."""
    report = Report()
    _check_listen_addresses(make_settings(tmp_path, panel_bind_address=address), report)
    check = next(c for c in report.checks if c.name == "proxy trust")
    assert check.status == OK
    assert "loopback" in check.detail


def test_a_wildcard_panel_address_still_warns(tmp_path) -> None:
    """0.0.0.0 is not a peer, so nothing is added for it - but the panel is not loopback."""
    report = Report()
    _check_listen_addresses(make_settings(tmp_path, panel_bind_address="0.0.0.0"), report)
    check = next(c for c in report.checks if c.name == "proxy trust")
    assert check.status == WARN
    assert "0.0.0.0" in check.detail


# --------------------------------------------------------------------------- sshd, measured
def _sshd_binary() -> str | None:
    return shutil.which("sshd") or ("/usr/sbin/sshd" if Path("/usr/sbin/sshd").exists() else None)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(port: int, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.25)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.05)
    return False


def _listening_on(port: int) -> list[str]:
    """Every address listening on that port, as ss reports it (empty if none)."""
    result = subprocess.run(["ss", "-Hltn"], capture_output=True, text=True, check=False)
    found = []
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].rsplit(":", 1)[-1] == str(port):
            found.append(fields[3])
    return sorted(found)


@contextlib.contextmanager
def _sshd_with(workdir: Path, gateway_ports: str, permit: str, listener: int):
    """sshd carrying one permitlisten entry, with a chosen GatewayPorts mode.

    Runs in the foreground so no orphaned listener survives the test, and binds its control
    port to loopback: the forwarding address is the only thing under test.
    """
    binary = _sshd_binary()
    if binary is None:  # pragma: no cover
        pytest.skip("no sshd on this host")
    hostkey = workdir / "hostkey"
    userkey = workdir / "userkey"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(hostkey)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(userkey)],
        check=True,
        capture_output=True,
    )
    authkeys = workdir / "authorized_keys"
    authkeys.write_text(
        f'no-pty,permitopen="127.0.0.1:1",permitlisten="{permit}:{listener}" '
        + (workdir / "userkey.pub").read_text().strip()
        + "\n"
    )
    authkeys.chmod(0o600)
    ssh_port = _free_port()
    config = workdir / "sshd_config"
    config.write_text(
        "\n".join(
            [
                f"Port {ssh_port}",
                "ListenAddress 127.0.0.1",
                f"HostKey {hostkey}",
                f"PidFile {workdir / 'sshd.pid'}",
                f"AuthorizedKeysFile {authkeys}",
                "StrictModes no",
                "PermitRootLogin yes",
                "PasswordAuthentication no",
                "KbdInteractiveAuthentication no",
                "UsePAM no",
                "AllowTcpForwarding remote",
                "PermitOpen none",
                f"GatewayPorts {gateway_ports}",
                "PermitTTY no",
                "X11Forwarding no",
                "PerSourcePenalties no",
                "LogLevel DEBUG1",
            ]
        )
        + "\n"
    )
    Path("/run/sshd").mkdir(exist_ok=True)
    proc = subprocess.Popen(
        [binary, "-D", "-f", str(config), "-E", str(workdir / "sshd.log")],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        if not _wait_for_port(ssh_port):  # pragma: no cover
            pytest.skip("the test sshd did not start")
        yield ssh_port, userkey
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def _request_forward(ssh_port: int, userkey: Path, bind_to: str, listener: int, workdir: Path):
    """Ask for a reverse listener at bind_to:listener.

    Returns (failure, addresses). The addresses are captured HERE because the forward dies
    with the ssh process: reading ss after this returns would always find nothing and the
    test would pass for the wrong reason.
    """
    import pwd

    cmd = [
        "ssh",
        "-i",
        str(userkey),
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        f"UserKnownHostsFile={workdir / 'known_hosts'}",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ExitOnForwardFailure=yes",
        "-p",
        str(ssh_port),
        "-N",
        "-T",
        "-R",
        f"{bind_to}:{listener}:127.0.0.1:9",
        f"{pwd.getpwuid(os.geteuid()).pw_name}@127.0.0.1",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            addresses = _listening_on(listener)
            if addresses:
                # Give sshd a moment to finish binding any second address for the same port.
                time.sleep(0.3)
                return "", _listening_on(listener)
            if proc.poll() is not None:
                said = proc.stdout.read() if proc.stdout else ""
                return (said or "refused"), []
            time.sleep(0.1)
        return "no listener", []
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def test_gateway_ports_no_discards_the_address_it_was_given(tmp_path) -> None:
    """The measurement behind the doctor check, and why the setting needs a warning.

    127.0.0.2 is used on purpose: it is inside the loopback range, so the test needs no
    external interface and cannot fail because the CI host lacks a LAN address. sshd still
    replaces it with 127.0.0.1, which is exactly the silent substitution an operator with a
    real LAN address would hit.
    """
    listener = _free_port()
    with _sshd_with(tmp_path, "no", "127.0.0.2", listener) as (ssh_port, userkey):
        failure, addresses = _request_forward(ssh_port, userkey, "127.0.0.2", listener, tmp_path)
    assert failure == "", f"sshd refused the forward outright: {failure}"
    assert f"127.0.0.2:{listener}" not in addresses, (
        "GatewayPorts no honoured 127.0.0.2 - sshd behaviour changed, and the doctor check "
        "in app/cli.py::_check_listen_addresses is no longer needed in this form"
    )
    assert f"127.0.0.1:{listener}" in addresses


def test_gateway_ports_clientspecified_binds_exactly_the_permitted_address(tmp_path) -> None:
    """The mode the doctor demands really does put the listener where the setting says."""
    listener = _free_port()
    with _sshd_with(tmp_path, "clientspecified", "127.0.0.2", listener) as (ssh_port, userkey):
        failure, addresses = _request_forward(ssh_port, userkey, "127.0.0.2", listener, tmp_path)
    assert failure == "", f"sshd refused the forward: {failure}"
    assert f"127.0.0.2:{listener}" in addresses


# --------------------------------------------------------------------------- what the SPA sees
def test_the_panel_publishes_both_resolved_addresses(admin_client, settings) -> None:
    """The UI shows them read-only; a wrong value has to be visible before it is debugged."""
    settings.panel_bind_address = "10.0.0.5"
    settings.tunnel_bind_address = "10.0.0.6"
    body = admin_client.get("/api/v1/config").json()
    assert body["panel_listen_address"] == "10.0.0.5"
    assert body["tunnel_listen_address"] == "10.0.0.6"


def test_the_api_reports_the_address_in_force_not_the_stale_column(tmp_path, db, settings) -> None:
    """The UI must not show a loopback address while the key line grants the LAN one.

    router_out used to project Router.bind_address straight onto the wire. After the setting
    became authoritative that column is a stale record on every pre-existing row, so the panel
    would have reported "Bind address 127.0.0.1" for a router whose listener sits on the LAN
    interface - the one page an operator opens when the router is not reachable.
    """
    from app.api.routers import router_out

    settings.tunnel_bind_address = "10.0.0.5"
    item = Router(
        name="Shown",
        slug="shown",
        status="awaiting",
        http_port=20001,
        remote_port=20002,
        bind_address="127.0.0.1",
        ssh_user=settings.ssh_user,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    assert router_out(item, settings=settings).bind_address == "10.0.0.5"


# --------------------------------------------------------------------------- the upgrade trap
def test_changing_the_setting_rerenders_existing_routers_without_a_migration(tmp_path, db) -> None:
    """The whole no-migration claim, measured: same row, same keys, new address.

    Acceptance testing found the opposite - a pre-existing row pinned its router to loopback and
    sshd then refused the agent's forward. This test is the guard: it creates the router under a
    loopback install, changes ONLY the setting, and requires the rendered line to follow. If a
    row value ever regains a say in the resolution, this fails.
    """
    loopback = make_settings(tmp_path)
    item = Router(
        name="Pre-existing",
        slug="pre-existing",
        status="awaiting",
        http_port=20001,
        remote_port=20002,
        bind_address="127.0.0.1",
        ssh_user=loopback.ssh_user,
    )
    db.add(item)
    db.commit()
    keys_service.issue_key(db, item)
    db.commit()
    assert 'permitlisten="127.0.0.1:20002"' in keys_service.render_authorized_keys(db, loopback)

    moved = make_settings(tmp_path, tunnel_bind_address="192.168.88.107")
    body = keys_service.render_authorized_keys(db, moved)
    assert 'permitlisten="192.168.88.107:20002"' in body
    assert 'permitlisten="127.0.0.1:20002"' not in body
    # The row is untouched: it is a record of what was handed out, and nothing rewrites it.
    db.refresh(item)
    assert item.bind_address == "127.0.0.1"


# --------------------------------------------------------------------------- stale routers
def test_the_doctor_names_routers_still_asking_for_the_old_address(tmp_path, db) -> None:
    """A fielded router keeps its own address, so moving the setting strands it silently.

    The panel renders every key line from the setting, but the router persists what the
    exchange handed it and sends that in its -R until it is reinstalled. The mismatch shows up
    only as "remote port forwarding failed for listen port" in the router's own log, so doctor
    has to name the rows instead of leaving the operator to bisect a fleet.
    """
    from app.cli import _check_installed_routers

    s = make_settings(tmp_path, tunnel_bind_address="10.0.0.5")
    stranded = Router(
        name="Stranded",
        slug="stranded",
        status="online",
        http_port=20001,
        remote_port=20002,
        bind_address="127.0.0.1",
        ssh_user=s.ssh_user,
        public_key="ssh-ed25519 AAAA stale",
    )
    current = Router(
        name="Current",
        slug="current",
        status="online",
        http_port=20011,
        remote_port=20012,
        bind_address="10.0.0.5",
        ssh_user=s.ssh_user,
        public_key="ssh-ed25519 AAAA current",
    )
    db.add_all([stranded, current])
    db.commit()

    report = Report()
    _check_installed_routers(s, report)
    check = next(c for c in report.checks if c.name == "installed routers")
    assert check.status == WARN
    assert "stranded" in check.detail
    assert "current" not in check.detail
    assert "rotate-key" in (check.fix or "")


def test_a_loopback_tunnel_address_never_reports_stale_routers(tmp_path, db) -> None:
    """The shipped default must stay quiet, or every normal install gets a warning."""
    from app.cli import _check_installed_routers

    s = make_settings(tmp_path)
    report = Report()
    _check_installed_routers(s, report)
    assert report.checks == []


def test_an_ipv6_tunnel_address_is_probed_with_an_ipv6_socket(tmp_path) -> None:
    """AF_INET on a v6 address fails with EAFNOSUPPORT, which reads as "pool exhausted".

    That is not a hypothetical: allocate_port treats a bind failure as "taken", so every new
    router would be refused with no_free_port while the range sat empty.
    """
    s = make_settings(tmp_path, tunnel_bind_address="::1")
    with (
        mock.patch("app.services.ports.get_settings", return_value=s),
        mock.patch("app.services.ports.socket.socket") as sock,
    ):
        sock.return_value.bind.return_value = None
        assert ports.port_free_in_os(21000) is True
    assert sock.call_args.args[0] == socket.AF_INET6


# ------------------------------------------------------- who the proxy looks like
def test_a_non_loopback_panel_address_is_trusted_as_a_proxy_peer(tmp_path) -> None:
    """The gap this closes, measured on this host with real uvicorn.

    A proxy on the panel host that dials the panel at the address the panel actually binds
    connects FROM that address - the kernel sources a local connection from the address being
    dialled - so 127.0.0.1 is no longer the peer. With the shipped loopback-only list the
    panel ignores every X-Forwarded-For it sends: the audit log records the panel's own
    address and the login limiter hands the whole internet one bucket.
    """
    s = make_settings(tmp_path, panel_bind_address="10.0.0.5")
    assert s.proxy_trust_entries == ["127.0.0.1", "::1", "10.0.0.5"]


def test_a_loopback_panel_address_adds_nothing(tmp_path) -> None:
    """No duplicate entries and no widening on the shipped default."""
    s = make_settings(tmp_path)
    assert s.proxy_trust_entries == ["127.0.0.1", "::1"]


def test_a_wildcard_panel_address_adds_nothing(tmp_path) -> None:
    """0.0.0.0 is not an address a peer can present, and trusting it would mean nothing."""
    for wildcard in ("0.0.0.0", "::"):
        s = make_settings(tmp_path, panel_bind_address=wildcard)
        assert s.proxy_trust_entries == ["127.0.0.1", "::1"], wildcard


def test_a_bracketed_panel_address_is_trusted_unbracketed(tmp_path) -> None:
    """Peers are compared after normalisation, so the brackets must not survive."""
    s = make_settings(tmp_path, panel_bind_address="[fd00::5]")
    assert s.proxy_trust_entries == ["127.0.0.1", "::1", "fd00::5"]


def test_an_address_already_in_the_list_is_not_added_twice(tmp_path) -> None:
    s = make_settings(
        tmp_path, panel_bind_address="10.0.0.5", trusted_proxies=["127.0.0.1", "10.0.0.5"]
    )
    assert s.proxy_trust_entries == ["127.0.0.1", "10.0.0.5"]


def test_the_forwarded_header_is_believed_from_the_panel_own_address(tmp_path) -> None:
    """The property only helps if the client-address rule actually reads it."""
    from app import forwarded

    s = make_settings(tmp_path, panel_bind_address="10.0.0.5")
    request = _request_from("10.0.0.5", {"X-Forwarded-For": "203.0.113.9"})
    assert forwarded.client_ip(request, s) == "203.0.113.9"


def test_the_peer_is_still_the_peer_when_the_panel_is_off_loopback(tmp_path) -> None:
    """Widening trust to our own address must not turn the list into a wildcard."""
    from app import forwarded

    s = make_settings(tmp_path, panel_bind_address="10.0.0.5")
    request = _request_from("198.51.100.7", {"X-Forwarded-For": "203.0.113.9"})
    assert forwarded.client_ip(request, s) == "198.51.100.7"


# ----------------------------------------------------------------- the doctor, again
def test_the_doctor_passes_proxy_trust_on_loopback(tmp_path) -> None:
    report = Report()
    _check_listen_addresses(make_settings(tmp_path), report)
    check = next(c for c in report.checks if c.name == "proxy trust")
    assert check.status == OK
    assert "loopback" in check.detail


def test_the_doctor_warns_about_the_second_list_when_the_panel_leaves_loopback(tmp_path) -> None:
    """The app widens one list; uvicorn has another, and only the launcher passes it.

    Reporting OK here would be the half-right state that reads as finished: the app ignores
    nothing, the audit log is still wrong, and nothing anywhere says why.
    """
    report = Report()
    _check_listen_addresses(make_settings(tmp_path, panel_bind_address="10.0.0.5"), report)
    check = next(c for c in report.checks if c.name == "proxy trust")
    assert check.status == WARN
    assert "--forwarded-allow-ips" in check.fix
    assert "10.0.0.5" in check.detail
    assert report.failures == [], (
        "a launcher other than the shipped one is a warning, not a failure"
    )


# ------------------------------------------------------------------ the sshd drop-in
@pytest.mark.parametrize(
    ("body", "status"),
    [
        ("AllowTcpForwarding remote\nGatewayPorts no\n", OK),
        ("AllowTcpForwarding remote\nGatewayPorts clientspecified\n", OK),
        # The two traps, both of which look installed from the outside.
        ("GatewayPorts no\n", FAIL),
        ("AllowTcpForwarding remote\n", FAIL),
        ("AllowTcpForwarding remote\nGatewayPorts yes\n", FAIL),
        # A comment is not a directive, and must not rescue a missing one.
        ("AllowTcpForwarding remote\n# GatewayPorts no\n", FAIL),
    ],
)
def test_the_installed_drop_in_is_judged_by_what_it_says(body: str, status: str) -> None:
    from app.cli import _report_dropin

    report = Report()
    _report_dropin(body, report, "/etc/ssh/sshd_config.d/tunnelgate.conf")
    check = next(c for c in report.checks if c.name == "sshd drop-in")
    assert check.status == status, check.detail
    if status == FAIL:
        assert check.fix, "a failing check that does not name the remedy is not actionable"
