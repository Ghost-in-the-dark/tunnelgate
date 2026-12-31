"""Update check: ask the public release feed whether a newer panel version exists.

Best effort and read-only. check() performs one small GET against the GitHub releases API with
a short timeout, follows no redirect, and caches the parsed answer in process memory. The SPA
polls GET /api/v1/update; a failure of the lookup is itself an ordinary cached answer (the
error field says what happened) and never surfaces as a 5xx.

Why the check does not live in Settings: tests/test_docs_config.py pins the Settings field
count across three documents and the shipped env example. Disabling the lookup is an
operational choice: set TUNNELGATE_CHECK_FOR_UPDATES=0 in the panel environment (a plain
environment variable read here, not a pydantic setting - it never has to be validated or
exposed to the SPA). For an air-gapped panel set it; the endpoint then still answers, with
available=false and checked_at null, and makes no outbound call.

Network pinning: only the releases/latest URL of REPO_URL is fetched. Redirects are refused
(a redirect target would be an address the operator never configured), only tag_name,
html_url and published_at are read from the JSON, and no panel data is sent beyond a plain
User-Agent naming the current version.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from .. import __version__

REPO_URL = "https://github.com/Ghost-in-the-dark/tunnelgate"
TIMEOUT_SECONDS = 5.0
# One lookup per six hours: a release is rare and the check is not a heartbeat.
UPDATE_CHECK_INTERVAL_SECONDS = 6 * 3600
# A failed lookup retries sooner so a brief network blip does not hide an update for hours.
ERROR_RETRY_SECONDS = 5 * 60

# A leading v is optional (GitHub release tags use v1.12.0). A pre-release suffix sorts
# equal to its base here: the feed offers the latest release, not a channel.
_TAG_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?$")


@dataclass(frozen=True)
class UpdateInfo:
    """Immutable snapshot of what the panel knows about the newest release."""

    current_version: str
    latest_version: str | None = None
    available: bool = False
    release_url: str | None = None
    published_at: str | None = None
    checked_at: str | None = None
    error: str | None = None
    enabled: bool = True


@dataclass(frozen=True)
class _Cached:
    expires_at: float
    info: UpdateInfo


_cache: _Cached | None = None
# Serialises a refresh so a burst of first requests does not make one outbound call each.
_lock = threading.Lock()


def is_enabled() -> bool:
    """False when the operator disabled the outbound check (TUNNELGATE_CHECK_FOR_UPDATES=0)."""
    flag = os.environ.get("TUNNELGATE_CHECK_FOR_UPDATES", "").strip().lower()
    return flag not in ("0", "false", "no", "off")


def parse_version(text: str) -> tuple[int, int, int] | None:
    """Return the numeric triple of a tag or __version__, or None when unparseable."""
    if not text:
        return None
    match = _TAG_RE.match(str(text).strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def is_newer(current: str, latest: str) -> bool:
    """True when latest is a strictly higher release than current (numeric order)."""
    a = parse_version(current)
    b = parse_version(latest)
    if a is None or b is None:
        return False
    return b > a


def feed_url() -> str:
    """The releases/latest endpoint for REPO_URL (env override for a mirror or a test)."""
    override = os.environ.get("TUNNELGATE_UPDATE_CHECK_URL", "").strip()
    if override:
        return override
    base = REPO_URL.rstrip("/")
    if base.startswith("https://github.com/"):
        return (
            "https://api.github.com/repos/"
            + base[len("https://github.com/") :]
            + "/releases/latest"
        )
    return base + "/releases/latest"


def _headers() -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"tunnelgate/{__version__} update-check",
    }


def fetch_latest() -> tuple[str, str | None, str | None]:
    """Ask the feed for the newest release; return (tag, html_url, published_at).

    Raises ValueError on a network failure, a non-200 answer or an unparseable body, which
    check() records as the snapshot error.
    """
    try:
        response = httpx.get(
            feed_url(),
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
            headers=_headers(),
        )
    except httpx.TimeoutException as exc:
        raise ValueError("timeout") from exc
    except httpx.HTTPError as exc:
        raise ValueError("network error") from exc
    if response.status_code != 200:
        raise ValueError(f"HTTP {response.status_code}")
    try:
        data = json.loads(response.text)
    except ValueError as exc:
        raise ValueError("invalid response") from exc
    if not isinstance(data, dict):
        raise ValueError("invalid response")
    tag = data.get("tag_name")
    if not isinstance(tag, str) or parse_version(tag) is None:
        raise ValueError("invalid response")
    html = data.get("html_url") if isinstance(data.get("html_url"), str) else None
    published = data.get("published_at") if isinstance(data.get("published_at"), str) else None
    return tag, html, published


def _now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _result(current: str, latest: str, html: str | None, published: str | None) -> UpdateInfo:
    return UpdateInfo(
        current_version=current,
        latest_version=latest,
        available=is_newer(current, latest),
        release_url=html,
        published_at=published,
        checked_at=_now_iso(),
        error=None,
    )


def _failure(current: str, reason: str) -> UpdateInfo:
    # Keep the last good answer beside the error: a transient outage must not erase a known
    # update that the operator has not acted on yet.
    prior = _cache.info if _cache is not None else None
    if prior is not None and prior.error is None:
        return UpdateInfo(
            current_version=current,
            latest_version=prior.latest_version,
            available=prior.available,
            release_url=prior.release_url,
            published_at=prior.published_at,
            checked_at=prior.checked_at,
            error=reason,
        )
    return UpdateInfo(current_version=current, checked_at=_now_iso(), error=reason)


def check(force: bool = False) -> UpdateInfo:
    """Return the update snapshot, hitting the feed at most once per interval."""
    global _cache
    current = __version__
    if not is_enabled():
        return UpdateInfo(current_version=current, enabled=False)
    now = time.monotonic()
    if not force and _cache is not None and now < _cache.expires_at:
        return _cache.info
    with _lock:
        now = time.monotonic()
        if not force and _cache is not None and now < _cache.expires_at:
            return _cache.info
        try:
            tag, html, published = fetch_latest()
        except ValueError as exc:
            info = _failure(current, str(exc))
            ttl = ERROR_RETRY_SECONDS
        else:
            info = _result(current, tag, html, published)
            ttl = UPDATE_CHECK_INTERVAL_SECONDS
        _cache = _Cached(expires_at=now + ttl, info=info)
        return info


def reset_for_tests() -> None:
    global _cache
    _cache = None
