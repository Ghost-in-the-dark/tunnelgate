"""The nginx `auth_request` subrequest: the authorization boundary for every router vhost.

nginx calls `GET /__tg/auth?router_id=...&uri=...` for each request to
`https://<slug>.<domain>` and proxies the request only on `200`. Two credentials are accepted:

* the panel session cookie - the normal path when the panel cookie happens to cover this host
  (`TUNNELGATE_COOKIE_DOMAIN`), which is why the old flow still works where it used to;
* the router cookie issued by `/__tg/enter` - scoped to this router host, signed with the panel
  secret and bound to exactly one router id. This is the credential a correct deployment uses,
  and it is why the gate no longer requires a domain-wide session cookie to exist at all.

The router id comes from the vhost, never from the client.

Two questions are answered here, and they are not the same one. A credential answers WHO the
caller is; app/services/access.py answers WHETHER that caller may reach THIS router. Before the
second question was asked, every authenticated account - a viewer included - could open every
router's LuCI through the proxy.

Fail closed is the whole design: anything other than a clean 200 makes nginx deny. A panel crash
therefore denies access rather than opening it, and an unknown router id is a plain 401 - the
gate must not become a router-existence oracle for an unauthenticated caller. A router that
exists but was not granted to this caller gets that same plain 401, for the same reason.
"""

from __future__ import annotations

import logging
import re
import time

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse

from ..deps import DbSession, OptionalSession, SettingsDep, client_ip
from ..models import Router, RouterLuciSession, User
from ..services.access import FULL_ACCESS_ROLES, can_access_router
from ..services.audit import record as audit_record
from ..services.launch import router_cookie_names, verify_router_cookie
from ..services.pin import pin_requirement

log = logging.getLogger(__name__)

router = APIRouter(prefix="/__tg", tags=["internal"])

# One audit row per (user, router, minute): a LuCI page pulls dozens of subresources and the log
# must answer "who looked at which router", not "how many PNGs did the browser fetch".
LUCI_AUDIT_WINDOW_SECONDS = 60.0
LUCI_AUDIT_MAX_ENTRIES = 4096
_LUCI_AUDIT: dict[tuple[int, str], float] = {}

# rpcd session ids and LuCI's own cookie values are opaque tokens. Bound them and keep them to
# cookie-safe characters before echoing a browser-supplied value into a response header: this
# header becomes the router's Cookie header verbatim.
_COOKIE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")
_LUCI_COOKIE_NAMES = ("sysauth", "sysauth_http", "sysauth_https")
# nginx's auth_request subrequest does not carry the browser's Cookie header, so the rendered
# auth location forwards the three LuCI cookies in dedicated headers instead. Caddy and a
# direct request to this endpoint still have them in request.cookies(), which is the fallback.
_LUCI_COOKIE_HEADERS = {
    "sysauth": "X-Tg-Sysauth",
    "sysauth_http": "X-Tg-Sysauth-Http",
    "sysauth_https": "X-Tg-Sysauth-Https",
}


def _browser_luci_cookies(request: Request) -> str:
    """The browser's own LuCI session cookies, in the shape the router expects.

    Used when the panel has no agent-minted session to inject (a viewer, or a router whose
    heartbeats predate passwordless LuCI). Values that are not cookie-safe are dropped rather
    than echoed, and nothing except the three LuCI names is ever forwarded.
    """
    parts: list[str] = []
    for name in _LUCI_COOKIE_NAMES:
        value = request.headers.get(_LUCI_COOKIE_HEADERS[name]) or request.cookies.get(name)
        if value and _COOKIE_VALUE_RE.fullmatch(value):
            parts.append(f"{name}={value}")
    return "; ".join(parts)


def _luci_cookie_header(request: Request, db, settings, item: Router, user: User) -> str:
    """The Cookie header the proxy must send to this router's LuCI.

    Admin and operator get the agent-minted rpcd session when the router reported one: LuCI
    accepts that session id without any password, so access rests on the SSH tunnel key and
    the panel gate rather than on per-router LuCI passwords. Everyone else - and every router
    that has not reported a session - keeps the browser's own LuCI cookies, so a viewer who
    knows the router password still logs in normally and never receives an admin session.
    """
    if user.role in FULL_ACCESS_ROLES:
        stored = db.get(RouterLuciSession, item.id)
        if stored is not None and stored.sid and _COOKIE_VALUE_RE.fullmatch(stored.sid):
            return "; ".join(f"{name}={stored.sid}" for name in _LUCI_COOKIE_NAMES)
    return _browser_luci_cookies(request)


def _should_audit(user_id: int, router_id: str, now: float) -> bool:
    key = (user_id, router_id)
    last = _LUCI_AUDIT.get(key)
    if last is not None and now - last < LUCI_AUDIT_WINDOW_SECONDS:
        return False
    _LUCI_AUDIT[key] = now
    # Bound the dict without a background sweeper. Pruning only entries older than the window
    # is not enough on its own: a burst of distinct (user, router) pairs inside one window is
    # all "fresh", so the cap has to evict the oldest survivors too, or the dict grows forever.
    if len(_LUCI_AUDIT) > LUCI_AUDIT_MAX_ENTRIES:
        cutoff = now - LUCI_AUDIT_WINDOW_SECONDS
        for stale in [k for k, ts in _LUCI_AUDIT.items() if ts < cutoff]:
            _LUCI_AUDIT.pop(stale, None)
        overflow = len(_LUCI_AUDIT) - LUCI_AUDIT_MAX_ENTRIES
        if overflow > 0:
            for stale in list(_LUCI_AUDIT)[:overflow]:
                _LUCI_AUDIT.pop(stale, None)
    return True


def _deny(message: str = "Authentication required") -> Response:
    """A 401 with a body nginx will not pass through; the SPA turns it into a login redirect."""
    return JSONResponse(
        status_code=401,
        content={"error": {"code": "not_authenticated", "message": message}},
        headers={"Cache-Control": "no-store"},
    )


def _router_cookie_value(request: Request, settings) -> str | None:
    """The router-host credential as the proxy presents it.

    The proxy copies exactly one cookie into a dedicated header (`$cookie_tg_luci`), because
    nginx cannot hand a cookie to an auth subrequest any other way. Reading the header FIRST
    and the cookie jar second keeps both routes working: the header on a real deployment, the
    cookie when the panel is reached directly (tests, a single-host trial without a vhost).
    """
    name, header = router_cookie_names(settings)
    return request.headers.get(header) or request.cookies.get(name)


@router.get("/auth")
async def auth_request(
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    session: OptionalSession,
    router_id: str | None = Query(default=None),
    uri: str | None = Query(default=None),
) -> Response:
    """200 + X-Tg-* headers when this caller may read this router; 401 otherwise."""
    user: User | None = None
    via_router_cookie = False

    if session is not None:
        user = db.get(User, session.user_id)
        if user is not None and not user.is_active:
            return _deny("Account is disabled")

    if user is None:
        # The panel session is absent (the usual case: it is scoped to the panel host). Fall
        # back to the router-scoped cookie the launch endpoint installed on THIS host.
        if not router_id:
            return _deny("No router in this request")
        user_id = verify_router_cookie(settings, router_id, _router_cookie_value(request, settings))
        if user_id is None:
            return _deny()
        user = db.get(User, user_id)
        if user is None or not user.is_active:
            return _deny("Account is disabled")
        via_router_cookie = True

    if not router_id:
        return _deny("No router in this request")
    item = db.get(Router, router_id)
    if item is None:
        # Deliberately the same answer as "not authenticated": an unauthenticated caller must not
        # learn which router ids exist by comparing status codes.
        log.info("gate: unknown router id %s requested by %s", router_id, user.username)
        return _deny()

    # Per-router authorization. Authentication above only proved WHO the caller is; without this
    # check any logged-in account, a viewer included, reached every router's LuCI - which is the
    # cross-tenant hole this gate exists to close. A viewer who was not granted this router gets
    # the SAME 401 body as an unauthenticated caller, on purpose: answering 403 here and 401 one
    # comment earlier would tell a viewer which of the router ids they guessed are real, and the
    # panel already keeps the two responses byte-identical for that exact reason.
    if not can_access_router(db, user, item):
        log.info(
            "gate: denied router %s for %s (role %s) - no grant",
            item.slug,
            user.username,
            user.role,
        )
        return _deny()

    # The PIN step-up check. A panel-session open needs MFA enrolled, a PIN configured and a
    # PIN entry within the reuse window; a router-cookie open was already authorized by a PIN
    # when the ticket was minted and only keeps the account requirement (MFA + PIN configured),
    # so long-lived LuCI pages do not break sixty seconds after the hand-off.
    if (
        pin_requirement(
            db,
            user,
            require_recent=not via_router_cookie,
            reuse_seconds=settings.pin_reuse_seconds,
            # The reuse window is per panel session: only the session that entered the PIN
            # keeps it open. The router-cookie path has no panel session of its own (it was
            # minted after a verified PIN anyway) and passes session_id=None.
            session_id=session.id if session is not None else None,
        )
        is not None
    ):
        # Same plain 401 as every other refusal: the browser is bounced to the panel login,
        # which hands it to /pin; the gate does not reveal which condition is missing.
        return _deny()

    if _should_audit(user.id, item.id, time.monotonic()):
        audit_record(
            db,
            "luci.open",
            actor=user,
            router=item,
            ip=client_ip(request),
            user_agent=request.headers.get("user-agent"),
            detail={
                "uri": (uri or "/")[:255],
                # How this request authenticated matters when reading the log later: a
                # router-cookie open means the router host held a credential of its own.
                "credential": "router-cookie" if via_router_cookie else "panel-session",
            },
        )
        db.commit()

    return Response(
        content=b"",
        status_code=200,
        headers={
            "X-Tg-User": user.username,
            "X-Tg-Role": user.role,
            "X-Tg-Router": item.slug,
            # The proxy copies this header into the router's Cookie header. It is a response
            # header from this subrequest only and never reaches the browser.
            "X-Tg-Luci-Cookies": _luci_cookie_header(request, db, settings, item, user),
            "Cache-Control": "no-store",
        },
    )
