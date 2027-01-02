"""Router-facing agent update bundle.

A router that hears about a newer agent in the heartbeat desired payload downloads the
archive from here, authenticated with the same router API token as the heartbeat. The bundle
is a deterministic tar.gz (see app/services/agent_bundle.py) with a checksum per file and a
checksum the agent already holds from desired.agent_update.sha256; nothing here can be
triggered by a panel session, and a router can only fetch the bundle for itself.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header, Request, Response

from ..deps import DbSession, SettingsDep
from ..errors import ApiError
from ..services import agent_bundle, agent_signing
from .bootstrap import json_object, token_from_request
from .heartbeat import _authenticate

router = APIRouter(prefix="/api/v1/routers", tags=["heartbeat"])


@router.post("/{router_id}/agent-update")
async def agent_update(
    router_id: str,
    request: Request,
    db: DbSession,
    settings: SettingsDep,
    x_api_token: Annotated[str | None, Header(alias="X-Api-Token")] = None,
) -> Response:
    body = json_object(await request.body())
    body_token = body.get("api_token")
    token = token_from_request(x_api_token, request) or (
        body_token.strip() if isinstance(body_token, str) else None
    )
    _authenticate(db, router_id, token or None)
    try:
        bundle = agent_bundle.build_agent_bundle()
    except agent_bundle.AgentBundleError:
        raise ApiError(
            503,
            "agent_bundle_unavailable",
            "This panel deployment has no agent tree to serve.",
        ) from None
    try:
        signature = agent_signing.sign(bundle.data, settings)
    except agent_signing.AgentSigningError:
        raise ApiError(
            503,
            "agent_signing_unavailable",
            "This panel has no usable agent-signing key.",
        ) from None
    return Response(
        content=bundle.data,
        media_type="application/gzip",
        headers={
            "Cache-Control": "no-store",
            "X-TunnelGate-Agent-Version": bundle.version,
            "X-TunnelGate-Agent-Sha256": bundle.sha256,
            "X-TunnelGate-Agent-Signature": signature,
        },
    )
