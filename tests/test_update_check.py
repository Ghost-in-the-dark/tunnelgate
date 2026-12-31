"""Update check: the release feed lookup, its cache and GET /api/v1/update."""

from __future__ import annotations

import httpx
import pytest

from app import __version__
from app.services import update_check


@pytest.fixture(autouse=True)
def _clean_update_cache(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    monkeypatch.delenv("TUNNELGATE_UPDATE_CHECK_URL", raising=False)
    update_check.reset_for_tests()
    yield
    update_check.reset_for_tests()


# --------------------------------------------------------------------------- version helpers
def test_parse_version_accepts_release_tags_and_bare_versions():
    assert update_check.parse_version("v1.12.0") == (1, 12, 0)
    assert update_check.parse_version("1.11.1") == (1, 11, 1)
    assert update_check.parse_version("v2.0.0-rc1") == (2, 0, 0)
    assert update_check.parse_version("v1.12") is None
    assert update_check.parse_version("release-1.12.0") is None
    assert update_check.parse_version("") is None
    assert update_check.parse_version(None) is None


def test_is_newer_compares_numerically():
    assert update_check.is_newer("1.11.1", "v1.12.0") is True
    assert update_check.is_newer("1.11.1", "1.11.1") is False
    assert update_check.is_newer("1.11.1", "1.11.0") is False
    assert update_check.is_newer("1.9.0", "1.10.0") is True
    assert update_check.is_newer("1.11.1", "not-a-version") is False


def test_feed_url_is_the_github_releases_endpoint(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_UPDATE_CHECK_URL", raising=False)
    assert (
        update_check.feed_url()
        == "https://api.github.com/repos/Ghost-in-the-dark/tunnelgate/releases/latest"
    )
    monkeypatch.setenv("TUNNELGATE_UPDATE_CHECK_URL", "https://mirror.example.com/latest.json")
    assert update_check.feed_url() == "https://mirror.example.com/latest.json"
    assert update_check.REPO_URL == "https://github.com/Ghost-in-the-dark/tunnelgate"


def test_check_is_disabled_by_environment_flag(monkeypatch):
    for value in ("0", "false", "no", "OFF"):
        monkeypatch.setenv("TUNNELGATE_CHECK_FOR_UPDATES", value)
        calls: list[object] = []
        monkeypatch.setattr(update_check, "fetch_latest", lambda calls=calls: calls.append(1))
        info = update_check.check()
        assert info.enabled is False
        assert info.current_version == __version__
        assert info.latest_version is None
        assert info.available is False
        assert info.checked_at is None
        assert info.error is None
        assert calls == []


def test_check_is_enabled_by_default(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    assert update_check.is_enabled() is True


def test_fetch_latest_reads_only_the_three_fields(monkeypatch):
    seen: dict[str, object] = {}

    class _Response:
        status_code = 200
        text = (
            '{"tag_name": "v9.9.9", "html_url": "https://example.com/tag/v9.9.9",'
            ' "published_at": "2026-12-30T00:00:00Z", "body": "ignored", "draft": true}'
        )

    def fake_get(url, **kwargs):
        seen["url"] = url
        seen.update(kwargs)
        return _Response()

    monkeypatch.setattr(httpx, "get", fake_get)
    assert update_check.fetch_latest() == (
        "v9.9.9",
        "https://example.com/tag/v9.9.9",
        "2026-12-30T00:00:00Z",
    )
    assert seen["url"] == update_check.feed_url()
    assert seen["timeout"] == update_check.TIMEOUT_SECONDS
    assert seen["follow_redirects"] is False
    headers = seen["headers"]
    assert isinstance(headers, dict)
    assert headers["Accept"] == "application/vnd.github+json"
    assert headers["User-Agent"] == f"tunnelgate/{__version__} update-check"
    assert "Authorization" not in headers


def test_fetch_latest_rejects_bad_answers(monkeypatch):
    def raise_timeout(url, **kwargs):
        raise httpx.TimeoutException("slow")

    monkeypatch.setattr(httpx, "get", raise_timeout)
    try:
        update_check.fetch_latest()
    except ValueError as exc:
        assert str(exc) == "timeout"
    else:
        raise AssertionError("expected a timeout")

    def raise_http(url, **kwargs):
        raise httpx.ConnectError("no route")

    monkeypatch.setattr(httpx, "get", raise_http)
    try:
        update_check.fetch_latest()
    except ValueError as exc:
        assert str(exc) == "network error"
    else:
        raise AssertionError("expected a network error")

    class _Response:
        def __init__(self, status_code: int, text: str) -> None:
            self.status_code = status_code
            self.text = text

    for response, expected in (
        (_Response(404, "{}"), "HTTP 404"),
        (_Response(200, "not json"), "invalid response"),
        (_Response(200, "[1, 2]"), "invalid response"),
        (_Response(200, '{"tag_name": "nightly"}'), "invalid response"),
    ):
        monkeypatch.setattr(httpx, "get", lambda url, _r=response, **kwargs: _r)
        try:
            update_check.fetch_latest()
        except ValueError as exc:
            assert str(exc) == expected
        else:
            raise AssertionError(f"expected {expected}")


def test_check_caches_a_successful_lookup(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    calls: list[int] = []

    def fake_fetch():
        calls.append(1)
        return "v9.9.9", "https://example.com/tag/v9.9.9", "2026-12-30T00:00:00Z"

    monkeypatch.setattr(update_check, "fetch_latest", fake_fetch)
    first = update_check.check()
    second = update_check.check()
    assert calls == [1]
    assert first is second
    assert first.latest_version == "v9.9.9"
    assert first.available is True
    assert first.release_url == "https://example.com/tag/v9.9.9"
    assert first.published_at == "2026-12-30T00:00:00Z"
    assert first.checked_at is not None and first.checked_at.endswith("Z")
    assert first.error is None
    assert first.enabled is True
    assert update_check.check(force=True) is not second
    assert calls == [1, 1]


def test_a_failed_lookup_keeps_the_previous_good_answer(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    monkeypatch.setattr(
        update_check,
        "fetch_latest",
        lambda: ("v9.9.9", "https://example.com/tag/v9.9.9", "2026-12-30T00:00:00Z"),
    )
    good = update_check.check()
    assert good.available is True

    def fail():
        raise ValueError("timeout")

    monkeypatch.setattr(update_check, "fetch_latest", fail)
    failed = update_check.check(force=True)
    assert failed.error == "timeout"
    assert failed.latest_version == "v9.9.9"
    assert failed.available is True
    assert failed.release_url == good.release_url
    assert failed.checked_at == good.checked_at


def test_a_first_lookup_failure_is_cached_and_reported(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)

    def fail():
        raise ValueError("HTTP 403")

    monkeypatch.setattr(update_check, "fetch_latest", fail)
    info = update_check.check()
    assert info.error == "HTTP 403"
    assert info.latest_version is None
    assert info.available is False
    assert info.checked_at is not None and info.checked_at.endswith("Z")
    assert info.enabled is True


def test_an_older_or_equal_release_is_not_offered(monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    monkeypatch.setattr(update_check, "fetch_latest", lambda: (__version__, None, None))
    info = update_check.check()
    assert info.latest_version == __version__
    assert info.available is False


# --------------------------------------------------------------------------- API
def test_update_requires_a_session(client):
    assert client.get("/api/v1/update").status_code == 401


def test_update_reports_the_running_version(client, admin_client, monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    monkeypatch.setattr(
        update_check,
        "fetch_latest",
        lambda: ("v9.9.9", "https://example.com/tag/v9.9.9", "2026-12-30T00:00:00Z"),
    )
    r = admin_client.get("/api/v1/update")
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {
        "current_version",
        "latest_version",
        "available",
        "release_url",
        "published_at",
        "checked_at",
        "error",
        "enabled",
    }
    assert body["current_version"] == __version__
    assert body["latest_version"] == "v9.9.9"
    assert body["available"] is True
    assert body["release_url"] == "https://example.com/tag/v9.9.9"
    assert body["published_at"] == "2026-12-30T00:00:00Z"
    assert body["error"] is None
    assert body["enabled"] is True


def test_update_is_a_200_even_when_the_feed_fails(client, admin_client, monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)

    def fail():
        raise ValueError("network error")

    monkeypatch.setattr(update_check, "fetch_latest", fail)
    r = admin_client.get("/api/v1/update")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["error"] == "network error"
    assert body["available"] is False
    assert body["latest_version"] is None
    assert body["enabled"] is True


def test_update_is_disabled_when_the_operator_opts_out(client, admin_client, monkeypatch):
    monkeypatch.setenv("TUNNELGATE_CHECK_FOR_UPDATES", "0")
    calls: list[int] = []
    monkeypatch.setattr(update_check, "fetch_latest", lambda: calls.append(1))
    r = admin_client.get("/api/v1/update")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False
    assert body["current_version"] == __version__
    assert body["latest_version"] is None
    assert body["available"] is False
    assert body["checked_at"] is None
    assert calls == []


def test_update_answers_the_same_for_a_viewer(client, admin_client, make_user, monkeypatch):
    monkeypatch.delenv("TUNNELGATE_CHECK_FOR_UPDATES", raising=False)
    monkeypatch.setattr(
        update_check,
        "fetch_latest",
        lambda: ("v9.9.9", "https://example.com/tag/v9.9.9", "2026-12-30T00:00:00Z"),
    )
    make_user("update-viewer")
    admin_answer = admin_client.get("/api/v1/update").json()
    with client.__class__(client.app) as viewer:
        login = viewer.post(
            "/api/auth/login", json={"username": "update-viewer", "password": "user-t3st-pass"}
        )
        assert login.status_code == 200, login.text
        viewer_answer = viewer.get("/api/v1/update").json()
    assert viewer_answer == admin_answer
