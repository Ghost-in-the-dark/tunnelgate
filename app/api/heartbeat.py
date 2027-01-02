"""Router heartbeat: metadata refresh, tunnel status echo, console-key delivery.

This endpoint is authenticated with `X-Api-Token`, a value the router can compute from its own
public key and that the panel derives the same way. It is *not* a session and it carries no CSRF:
nothing here touches panel state beyond the router own row.

The token is accepted on three channels, in this order: the `X-Api-Token` header, the HTTP Basic
username, and an `api_token` field in the JSON body. Only the first is available to curl; stock
OpenWrt has no curl and its uclient-fetch only learned `--header` in 24.10, so Basic is what
those devices actually use. Every 401 carries a Basic challenge, without which uclient-fetch never
retries with the credentials it was given.

The important constraint from the contract: **a heartbeat can never mark a router online**. Only
an observed reverse listener can (the monitor owns that). A router that simply claims to be alive
must not turn green in the UI, or "online" would mean "the client said so".
"""

from __future__ import annotations

import hmac
import logging
import re
from typing import Annotated

from fastapi import APIRouter, Header, Request

from ..config import utcnow
from ..deps import DbSession, SettingsDep, client_ip
from ..errors import ApiError
from ..models import (
    STATUS_AWAITING,
    STATUS_OFFLINE,
    STATUS_ONLINE,
    Router,
    RouterLuciSession,
)
from ..schemas import HeartbeatIn, HeartbeatOut, iso
from ..services import agent_bundle, agent_endpoint, agent_signing
from ..services import keys as keys_service
from .bootstrap import (
    json_object,
    ssh_endpoint,
    token_from_request,
    validated_fields,
    with_challenge,
)

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/routers", tags=["heartbeat"])

_LUCI_SID_RE = re.compile(r"^[0-9a-f]{32}$")
_HOST_KEY_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/=]{1,64}$")


def _store_luci_session(db, router: Router, raw: str | None) -> None:
    """Record or withdraw the agent-minted LuCI session id.

    Absent/None means "the agent said nothing" - leave the stored row as it was so older
    agents, and routers without rpcd, do not wipe a working session. An empty string
    withdraws it (the agent noticed the rpcd session died). Anything else is accepted only
    when it looks like an rpcd session id; a malformed value is ignored.
    """
    if raw is None:
        return
    sid = raw.strip().lower() if isinstance(raw, str) else ""
    row = db.get(RouterLuciSession, router.id)
    if not sid:
        if row is not None:
            db.delete(row)
        return
    if not _LUCI_SID_RE.fullmatch(sid):
        log.warning("router %s reported a malformed luci_session id; ignoring", router.slug)
        return
    if row is None:
        db.add(
            RouterLuciSession(
                router_id=router.id,
                sid=sid,
                username="root",
                updated_at=utcnow(),
            )
        )
    else:
        row.sid = sid
        row.username = "root"
        row.updated_at = utcnow()


def _authenticate(db, router_id: str, supplied: str | None) -> Router:
    """Resolve the router and verify the derived token in constant time.

    A revoked router fails here too: its public key is gone, so no token can match it. That is
    the whole revocation mechanism for the heartbeat channel - no denylist needed.

    Both failure modes raise the same challenge-carrying 401: a caller must not be able to tell
    "no such router" from "wrong token", and the challenge is what makes a device retry.
    """
    item = db.get(Router, router_id)
    if item is not None and keys_service.api_token_matches(item, supplied):
        return item
    raise with_challenge(ApiError(401, "invalid_api_token", "Unknown router or invalid api token"))


def _store_console_host_key(router: Router, raw: str | None, now) -> None:
    """Pin the router's SSH host key fingerprint reported by the agent, first value wins.

    Absent/None means "the agent said nothing" - leave the stored pin alone so older agents do
    not clear it. A malformed value is ignored and logged. The first well-formed fingerprint is
    pinned; a later value that differs is logged but never overwrites the pin, because a router
    whose tunnel key was stolen, or a swapped device, would report its own key. An admin who
    verified a reflash/replacement clears the pin with DELETE .../console/host-key, and the next
    heartbeat re-pins the value the router reports.
    """
    if raw is None or not isinstance(raw, str):
        return
    fp = raw.strip()
    if not fp:
        return
    if not _HOST_KEY_FP_RE.fullmatch(fp):
        log.warning(
            "router %s reported a malformed console host key fingerprint; ignoring",
            router.slug,
        )
        return
    current = (router.console_host_key_fingerprint or "").strip() or None
    if current is None:
        router.console_host_key_fingerprint = fp
        router.console_host_key_seen_at = now
        log.info(
            "console host key for router %s reported by heartbeat: %s",
            router.slug,
            fp,
        )
        return
    if not hmac.compare_digest(current, fp):
        log.warning(
            "console host key mismatch for router %s: pinned %s, reported %s; keeping the pin "
            "(an admin must clear it with DELETE .../console/host-key after verifying the device)",
            router.slug,
            current,
            fp,
        )


def _heartbeat_url(item: Router, db, settings) -> str:
    """The address this router should POST to, derived from the effective agent endpoint."""
    base = agent_endpoint.agent_url(db, settings)
    return f"{base}/api/v1/routers/{item.id}/heartbeat"


@router.post("/{router_id}/heartbeat", response_model=HeartbeatOut)
async def heartbeat(
    router_id: str,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    x_api_token: Annotated[str | None, Header(alias="X-Api-Token")] = None,
) -> HeartbeatOut:
    """Refresh metadata, echo the observed tunnel state, hand over the console key once.

    The body is read once and parsed by hand, for two reasons: it may carry the token as a third
    authentication channel, and uclient-fetch always sends a form content type - a declared body
    model would answer 422 before this handler runs. A body that does not parse is simply "the
    router reported nothing", never an error.
    """
    body = json_object(await request.body())
    # Only a string can be a token: a JSON object or list in that field is a malformed request, and
    # str()-ing it would invent a credential out of its repr.
    body_token = body.get("api_token")
    token = token_from_request(x_api_token, request) or (
        body_token.strip() if isinstance(body_token, str) else None
    )
    item = _authenticate(db, router_id, token or None)
    now = utcnow()

    data = validated_fields(body, HeartbeatIn)
    for field in ("hostname", "model", "openwrt_version", "mac", "client_version"):
        value = data.get(field)
        if value:
            setattr(item, field, str(value)[:128])
    if data.get("lan_ip"):
        item.lan_ip = str(data["lan_ip"])[:64]
    if data.get("uptime_seconds") is not None:
        item.uptime_seconds = int(data["uptime_seconds"])
    item.last_heartbeat_at = now
    item.last_seen_at = now
    ip = client_ip(request)
    if ip:
        item.client_ip = ip

    runtime = item.runtime
    tunnel_present = bool(runtime.tunnel_present) if runtime else False
    reported_pid = data.get("tunnel_pid")
    if runtime is not None and reported_pid is not None:
        runtime.tunnel_pid = int(reported_pid)

    # The router sitting in "awaiting" and actually showing a live listener is worth promoting
    # immediately; everything else waits for the monitor. Never the other way round.
    if tunnel_present and item.status == STATUS_AWAITING:
        item.status = STATUS_ONLINE
        item.online_since = item.online_since or now
    elif not tunnel_present and item.status == STATUS_ONLINE:
        item.status = STATUS_OFFLINE

    # Backfill a console key for a router that was added while the console was still created
    # lazily (or whose key was never issued): the same response then carries the registration,
    # and the agent installs it in the very next step. Routers provisioned at exchange already
    # have the key, so this is a no-op for them.
    if settings.console_enabled and not item.has_console_key:
        keys_service.issue_console_key(db, item)

    console_installed = data.get("console_installed") is True
    registration = keys_service.console_key_registration(item)
    if console_installed:
        # The router just told us it wrote the key; stop advertising it on the next poll.
        item.console_installed_at = now
        registration = None

    # The ONLY channel that can re-point an already-installed router: the agent reads this and
    # rewrites its own heartbeat_url when it differs. It exists because an operator who moves the
    # panel (new hostname, TLS in front, another port) cannot re-run the installer on devices
    # that are already in the field - and without it they would silently rot on the old address.
    desired = {"heartbeat_url": _heartbeat_url(item, db, settings)}
    # The SSH endpoint the router's tunnel should dial, with the host key fingerprint it must
    # pin before accepting it. The bootstrap exchange hands the same object to a new install;
    # repeating it here is what lets an ALREADY-installed router follow a panel move whose
    # sshd address changed (the heartbeat_url alone does not move the tunnel). The agent
    # verifies the fingerprint against the host it reaches before rewriting its UCI config,
    # so a wrong endpoint is refused rather than pinned. Older agents ignore the key.
    desired["ssh"] = ssh_endpoint(settings).model_dump()
    shipped = agent_bundle.shipped_agent_version()
    if shipped is not None and agent_bundle.needs_update(item.client_version, shipped):
        # A router that reports an older agent pulls the current one on its next loop. The
        # agent verifies both the archive checksum and every file checksum before replacing
        # its own scripts, and never restarts the tunnel - see app/services/agent_bundle.py.
        try:
            bundle = agent_bundle.build_agent_bundle()
            # Signed with the deployment key whose public half was pinned into the router at
            # install time (TG_AGENT_PUBKEY -> tunnelgate.main.agent_pubkey). The router
            # verifies this signature before touching any file, so a compromised panel cannot
            # smuggle in a bundle that merely matches the sha256 it also supplied.
            signature = agent_signing.sign(bundle.data, settings)
            desired["agent_update"] = {
                "version": shipped,
                "url": f"{agent_endpoint.agent_url(db, settings)}/api/v1/routers/{item.id}/agent-update",
                "sha256": bundle.sha256,
                "signature": signature,
            }
        except agent_bundle.AgentBundleError:
            log.warning("agent bundle is unavailable; not advertising an update")
        except agent_signing.AgentSigningError:
            log.warning("agent signing key is unavailable; not advertising an update")

    _store_luci_session(db, item, data.get("luci_session"))
    _store_console_host_key(item, data.get("console_host_key_fingerprint"), now)

    db.commit()
    db.refresh(item)
    return HeartbeatOut(
        ok=True,
        status=item.status,
        server_time=iso(now) or "",
        tunnel_present=tunnel_present,
        desired=desired,
        console=registration,
    )
