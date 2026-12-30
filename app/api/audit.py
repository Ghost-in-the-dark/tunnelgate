"""Audit log read API.

Read-only and available to every authenticated role: being able to see who did what is not a
privilege escalation, it is the reason the log exists. Only the panel writes rows (through
`app.services.audit.record`); nothing here can create, edit or delete an entry.
"""

from __future__ import annotations

import json
import logging
from datetime import timedelta

from fastapi import APIRouter, Query
from sqlalchemy import ColumnElement, func, select

from ..config import utcnow
from ..deps import CurrentUser, DbSession
from ..models import AuditLog
from ..schemas import (
    AuditListOut,
    AuditOut,
    FailedLoginRecentOut,
    FailedLoginSourceOut,
    FailedLoginsOut,
    iso,
)

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])

DEFAULT_LIMIT = 100
MAX_LIMIT = 1000

# Failed sign-in summary: the three audit actions every refused sign-in goes through, a
# window that stays small enough to scan on a busy panel, and caps on the lists returned.
FAILURE_ACTIONS = ("auth.login_failed", "auth.mfa_failed", "auth.pin_failed")
DEFAULT_FAILURE_WINDOW_HOURS = 24
MAX_FAILURE_WINDOW_HOURS = 168
FAILURE_TOP_IP_LIMIT = 10
FAILURE_RECENT_LIMIT = 10


def _failure_reason(action: str, detail: str | None) -> str:
    """Best-effort label for why a sign-in was refused, from the JSON `detail` column.

    `auth.login_failed` and `auth.pin_failed` carry `reason`; `auth.mfa_failed` carries
    `reason: rate_limited` or `method` for a wrong TOTP/recovery/passkey code. Rows written by
    older versions may have no detail at all, so the fallback is explicit rather than guessed.
    """
    if detail:
        try:
            data = json.loads(detail)
        except (TypeError, ValueError):
            data = None
        if isinstance(data, dict):
            if data.get("reason"):
                return str(data["reason"])
            if data.get("method"):
                return str(data["method"])
    return "unknown"


def _to_out(entry: AuditLog) -> AuditOut:
    return AuditOut(
        id=entry.id,
        ts=iso(entry.ts),
        actor_username=entry.actor_username,
        action=entry.action,
        outcome=entry.outcome,
        router_id=entry.router_id,
        router_name=entry.router_name,
        ip=entry.ip,
        detail=entry.detail,
    )


@router.get("", response_model=AuditListOut)
async def list_audit(
    db: DbSession,
    user: CurrentUser,
    router_id: str | None = Query(default=None),
    actor: str | None = Query(default=None),
    action: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    limit: int = Query(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0),
) -> AuditListOut:
    """Newest first. `actor` matches the username exactly; `action` matches the dotted name."""
    filters: list[ColumnElement[bool]] = []
    if router_id:
        filters.append(AuditLog.router_id == router_id)
    if actor:
        filters.append(AuditLog.actor_username == actor)
    if action:
        filters.append(AuditLog.action == action)
    if outcome:
        filters.append(AuditLog.outcome == outcome)
    total = db.execute(select(func.count(AuditLog.id)).where(*filters)).scalar_one()
    rows = (
        db.execute(
            select(AuditLog)
            .where(*filters)
            .order_by(AuditLog.id.desc())
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    return AuditListOut(items=[_to_out(r) for r in rows], total=int(total))


@router.get("/failed-logins", response_model=FailedLoginsOut)
async def failed_logins(
    db: DbSession,
    user: CurrentUser,
    window_hours: int = Query(
        default=DEFAULT_FAILURE_WINDOW_HOURS,
        ge=1,
        le=MAX_FAILURE_WINDOW_HOURS,
        description="How far back to count refused sign-ins (1-168 hours).",
    ),
) -> FailedLoginsOut:
    """Summary of refused sign-ins in the last `window_hours`.

    Same access rule as the audit stream itself: every authenticated role can read it. Nothing
    here is derived from a secret a viewer cannot already read in `GET /api/v1/audit`; it is
    the same rows grouped so an operator sees a brute-force attempt without paging the log.
    """
    since = utcnow() - timedelta(hours=window_hours)
    rows = db.execute(
        select(
            AuditLog.id,
            AuditLog.ts,
            AuditLog.actor_username,
            AuditLog.action,
            AuditLog.ip,
            AuditLog.detail,
        )
        .where(AuditLog.action.in_(FAILURE_ACTIONS), AuditLog.ts >= since)
        .order_by(AuditLog.id.desc())
    ).all()

    by_action = dict.fromkeys(FAILURE_ACTIONS, 0)
    reasons: dict[str, int] = {}
    ip_stats: dict[str, dict] = {}
    usernames: set[str] = set()
    ips: set[str] = set()
    recent: list[FailedLoginRecentOut] = []

    for rid, ts, username, action, ip, detail in rows:
        by_action[action] = by_action.get(action, 0) + 1
        reason = _failure_reason(action, detail)
        reasons[reason] = reasons.get(reason, 0) + 1
        if username:
            usernames.add(username)
        if ip:
            ips.add(ip)
        bucket = ip_stats.setdefault(
            ip or "unknown",
            {"attempts": 0, "usernames": set(), "last_seen": None},
        )
        bucket["attempts"] += 1
        if username:
            bucket["usernames"].add(username)
        if bucket["last_seen"] is None:
            bucket["last_seen"] = ts
        if len(recent) < FAILURE_RECENT_LIMIT:
            recent.append(
                FailedLoginRecentOut(
                    id=rid,
                    ts=iso(ts),
                    action=action,
                    actor_username=username,
                    ip=ip,
                    reason=reason,
                )
            )

    top_ips = sorted(
        (
            FailedLoginSourceOut(
                ip=None if key == "unknown" else key,
                attempts=stat["attempts"],
                usernames=len(stat["usernames"]),
                last_seen=iso(stat["last_seen"]),
            )
            for key, stat in ip_stats.items()
        ),
        key=lambda item: (-item.attempts, item.ip or ""),
    )[:FAILURE_TOP_IP_LIMIT]

    return FailedLoginsOut(
        window_hours=window_hours,
        since=iso(since),
        total=len(rows),
        login_failed=by_action.get("auth.login_failed", 0),
        mfa_failed=by_action.get("auth.mfa_failed", 0),
        pin_failed=by_action.get("auth.pin_failed", 0),
        unique_ips=len(ips),
        unique_usernames=len(usernames),
        reasons=dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        top_ips=top_ips,
        recent=recent,
    )
