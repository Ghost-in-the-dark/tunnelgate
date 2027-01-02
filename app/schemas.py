"""Pydantic request/response contracts. The API surface is frozen here."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .config import RESERVED_SLUGS, SLUG_RE
from .security import MIN_PASSWORD_LENGTH

Role = Literal["admin", "operator", "viewer"]
OsType = Literal["linux", "freebsd", "windows"]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


def iso(dt: datetime | None) -> str | None:
    """Naive-UTC datetime -> ISO-8601 with Z, as JSON clients expect."""
    if dt is None:
        return None
    return dt.replace(microsecond=0).isoformat() + "Z"


# ------------------------------------------------------------------ auth
class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserOut(ORMModel):
    id: int
    username: str
    display_name: str | None = None
    role: str
    is_active: bool
    created_at: datetime | None = None
    last_login_at: datetime | None = None


class SessionOut(BaseModel):
    """What POST /api/auth/login and GET /api/auth/me answer.

    There is deliberately no csrf_token here. The token is delivered in the csrf cookie
    (settings.csrf_cookie_name) instead, because a JSON body is readable by any same-origin
    script: in the merged path layout a compromised router page is same-origin with the panel
    and used to fetch /api/auth/me, lift the token out of this body and then perform any
    authenticated mutation with the operator's session cookie. A cookie the panel never
    serialises into a response body removes that one cheap step; see app/api/auth.py.
    """

    user: UserOut
    expires_at: str | None = None
    # Minutes a session lasts when the operator opts in to "keep me signed in on this device".
    # The SPA shows the value in the post-sign-in prompt and POST /api/auth/remember applies it.
    remember_ttl_minutes: int | None = None


class RememberIn(BaseModel):
    """Body of POST /api/auth/remember."""

    remember: bool


class PanelSessionOut(BaseModel):
    """One active panel session of the signed-in account, as listed in Settings."""

    id: str
    current: bool = False
    ip: str | None = None
    user_agent: str | None = None
    created_at: str | None = None
    last_used_at: str | None = None
    expires_at: str | None = None


class UserCreate(BaseModel):
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)
    display_name: str | None = None
    role: Role = "viewer"

    @field_validator("username")
    @classmethod
    def _username(cls, v: str) -> str:
        if not re.match(r"^[a-zA-Z0-9._-]+$", v):
            raise ValueError("username may contain letters, digits, dot, underscore, hyphen")
        return v


class UserUpdate(BaseModel):
    display_name: str | None = None
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=MIN_PASSWORD_LENGTH, max_length=256)


class UserRouterGrantsIn(BaseModel):
    """The complete set of routers a viewer may reach; PUT replaces, it does not merge.

    A set, not a diff: the caller sends the list it wants and gets it back, so re-sending the
    same body changes nothing and a UI does not have to compute additions and removals against
    a stale snapshot. Duplicates are collapsed on the way in for the same reason - the table
    has a unique constraint on (user_id, router_id), and a body listing the same router twice
    should mean "granted", not a 500 from a constraint violation.
    """

    router_ids: list[str] = Field(default_factory=list, max_length=1000)

    @field_validator("router_ids")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        return list(dict.fromkeys(value))


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


# ------------------------------------------------------------------ MFA / passkeys
class MfaRequiredOut(BaseModel):
    """Returned instead of a Session when the account has a second factor enabled.

    No session cookie is set on this response: the sign-in only completes after a
    second-factor endpoint answers with a Session.
    """

    mfa_required: bool = True
    challenge_token: str
    methods: list[str]
    expires_at: str | None = None


class MfaEnrolRequiredOut(BaseModel):
    """Returned instead of a Session when the account has no second factor yet.

    Every sign-in must include a second factor. An account without one is sent to the
    enrolment routes (/mfa/enrol/totp/setup, /mfa/enrol/totp/enable) with this challenge
    token; no session cookie is set until enrolment completes.
    """

    mfa_enrolment_required: bool = True
    challenge_token: str
    expires_at: str | None = None


class MfaEnrolSetupIn(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=512)
    password: str = Field(min_length=1, max_length=256)


class MfaVerifyIn(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=512)
    code: str = Field(min_length=1, max_length=64)


class PasskeyCredentialIn(BaseModel):
    """The browser's PublicKeyCredential serialised to JSON (fields vary by ceremony)."""

    model_config = ConfigDict(extra="allow")

    id: str | None = None
    rawId: str | None = None
    type: str | None = None
    response: dict | None = None


class PasskeyChallengeIn(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=512)


class PasskeyVerifyIn(PasskeyChallengeIn):
    credential: PasskeyCredentialIn


class PasskeyLoginOptionsIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)


class PasskeyLoginVerifyIn(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=512)
    credential: PasskeyCredentialIn


class PasskeyRegistrationVerifyIn(PasskeyChallengeIn):
    credential: PasskeyCredentialIn
    name: str = Field(default="Passkey", max_length=64)


class PasswordConfirmIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)


# ------------------------------------------------------------------ PIN for console/LuCI
class PinSetupIn(PasswordConfirmIn):
    pin: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")


class PinChangeIn(BaseModel):
    # Reproving identity before replacing the PIN: the account password, the current PIN,
    # or both. At least one is required (checked in the endpoint so each has its own error).
    pin: str = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
    password: str | None = Field(default=None, min_length=1, max_length=256)
    old_pin: str | None = Field(default=None, min_length=1, max_length=64)


class PinVerifyIn(BaseModel):
    pin: str = Field(min_length=1, max_length=64)


class PinStatusOut(BaseModel):
    configured: bool
    mfa_enabled: bool
    recently_verified: bool
    reuse_seconds: int
    locked: bool = False
    locked_until: str | None = None


class TotpEnableIn(BaseModel):
    code: str = Field(min_length=1, max_length=16)


class ChallengeOut(BaseModel):
    challenge_token: str
    options: dict


class TotpSetupOut(BaseModel):
    secret: str
    otpauth_uri: str
    qr_svg: str


class TotpEnableOut(BaseModel):
    enabled: bool
    recovery_codes: list[str]


class RecoveryCodesOut(BaseModel):
    recovery_codes: list[str]


class WebAuthnCredentialOut(ORMModel):
    id: int
    name: str
    created_at: datetime | None = None
    last_used_at: datetime | None = None
    transports: list[str] | None = None


class MfaStatusOut(BaseModel):
    enabled: bool
    totp_enabled: bool
    passkeys: list[WebAuthnCredentialOut]
    recovery_codes_remaining: int


# ------------------------------------------------------------------ routers
class RouterCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    slug: str | None = Field(default=None, max_length=63)
    group_name: str | None = Field(default=None, max_length=64)
    integrations: list[str] = Field(default_factory=list)
    os_type: OsType = "linux"
    notes: str | None = None
    http_port: int = Field(default=80, ge=1, le=65535)

    @field_validator("slug")
    @classmethod
    def _slug(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip().lower()
        if not v:
            return None
        if not re.match(SLUG_RE, v):
            raise ValueError("slug must be 1-40 chars of a-z, 0-9 and single hyphens")
        if v in RESERVED_SLUGS:
            # These are the panel's own first path segments (see config.RESERVED_SLUGS): in
            # path mode a router published at <gateway>/<slug>/ would either break nginx
            # outright or shadow - or infinitely redirect around - the panel page.
            raise ValueError("slug is reserved for the panel's own paths; choose another name")
        return v


class RouterUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    group_name: str | None = Field(default=None, max_length=64)
    notes: str | None = None
    http_port: int | None = Field(default=None, ge=1, le=65535)


class RouterOut(BaseModel):
    id: str
    name: str
    slug: str
    group_name: str | None = None
    integrations: list[str] = Field(default_factory=list)
    os_type: str
    notes: str | None = None
    status: str
    online: bool
    http_port: int
    remote_port: int | None = None
    reverse_port: int | None = None
    console_port: int | None = None
    console_ready: bool = False
    bind_address: str | None = None
    url: str | None = None
    # The URL a click must follow: same host, but through /__tg/enter, which turns the panel
    # session into a router-scoped cookie. `url` stays as the plain public address (bookmarks,
    # clipboard, "is it up?" checks); `launch_url` is what "Open LuCI" links to.
    launch_url: str | None = None
    hostname: str | None = None
    model: str | None = None
    openwrt_version: str | None = None
    mac: str | None = None
    lan_ip: str | None = None
    client_ip: str | None = None
    client_version: str | None = None
    # The agent version this panel ships; `agent_update_available` is true while an installed
    # router reports an older one and will pull it on its next heartbeat.
    agent_version: str | None = None
    agent_update_available: bool = False
    uptime_seconds: int | None = None
    key_fingerprint: str | None = None
    has_key: bool = False
    installed: bool = False
    tunnel_present: bool = False
    health_ok: bool | None = None
    created_at: str | None = None
    updated_at: str | None = None
    last_seen_at: str | None = None
    last_heartbeat_at: str | None = None
    online_since: str | None = None
    bootstrap_expires_at: str | None = None


class RouterCreatedOut(RouterOut):
    """Returned exactly once: the only moment the plaintext bootstrap token exists."""

    bootstrap_token: str
    bootstrap_expires_at: str
    install_command: str
    install_script_url: str


class RotateKeyOut(BaseModel):
    bootstrap_token: str
    bootstrap_expires_at: str
    install_command: str
    install_script_url: str
    note: str = "The previous key is revoked immediately; the router re-registers itself."


class RouterListOut(BaseModel):
    items: list[RouterOut]
    total: int
    online: int
    offline: int
    pending: int


# ------------------------------------------------------------------ bootstrap
class BootstrapReport(BaseModel):
    """What the router reports about itself while exchanging the bootstrap token."""

    hostname: str | None = Field(default=None, max_length=128)
    model: str | None = Field(default=None, max_length=128)
    openwrt_version: str | None = Field(default=None, max_length=64)
    mac: str | None = Field(default=None, max_length=32)
    lan_ip: str | None = Field(default=None, max_length=64)
    uptime_seconds: int | None = Field(default=None, ge=0)
    client_version: str | None = Field(default=None, max_length=32)


class SshEndpoint(BaseModel):
    host: str
    port: int
    username: str
    host_key_fingerprint: str | None = None
    host_key_type: str | None = None


class TunnelSpec(BaseModel):
    remote_port: int
    bind_address: str
    router_http_port: int
    local_target: str
    url: str | None = None


class ConsoleSpec(BaseModel):
    """Everything the router needs to accept a console connection from the panel.

    `enabled` false means the operator disabled the console for this router: the installer
    then skips the console users/keys entirely and the panel refuses to open a session.
    """

    enabled: bool = True
    ssh_user: str
    allowed_from: str
    console_port: int
    target_port: int = 22
    authorized_keys_path: str = "/etc/dropbear/authorized_keys"
    shell: str = "/bin/ash"


class BootstrapExchangeOut(BaseModel):
    router_id: str
    router_name: str
    slug: str
    ssh: SshEndpoint
    tunnel: TunnelSpec
    console: ConsoleSpec
    private_key: str
    private_key_path_hint: str
    api_token: str
    heartbeat_url: str
    key_fingerprint: str
    server_time: str


class HeartbeatIn(BaseModel):
    hostname: str | None = None
    model: str | None = None
    openwrt_version: str | None = None
    uptime_seconds: int | None = None
    mac: str | None = None
    lan_ip: str | None = None
    tunnel_pid: int | None = None
    client_version: str | None = None
    # Set by the agent once it has rewritten its authorized_keys to the serial the panel
    # handed out; this is what flips a console from "not_installed" to "ready".
    console_serial: int | None = None
    console_installed: bool | None = None
    # The agent-minted rpcd/ubus LuCI session id (32 lowercase hex), or an empty string to
    # withdraw a stale one. Absent means "no change" so an old agent keeps working.
    luci_session: str | None = None
    # SHA-256 fingerprint of the router's own SSH host key as the console will dial it
    # (dropbear on the console target port), reported by the agent over this authenticated
    # heartbeat. The panel pins the first well-formed value and refuses a different one until
    # an admin clears the pin; absent means "no change" so older agents keep working.
    console_host_key_fingerprint: str | None = None


class ConsoleRegistration(BaseModel):
    """The router's own authorized_keys entry for the panel, delivered once per key version.

    The router compares `serial` with the value it stores in UCI and only rewrites its
    authorized_keys file when the number moved on (rotation), which keeps heartbeat traffic
    idempotent.
    """

    serial: int
    user: str
    public_key: str
    fingerprint: str
    authorized_keys_path: str
    shell: str


class HeartbeatOut(BaseModel):
    ok: bool = True
    status: str
    server_time: str
    tunnel_present: bool
    desired: dict | None = None
    console: ConsoleRegistration | None = None


# ------------------------------------------------------------------ status / audit / meta
class StatusOut(BaseModel):
    id: str
    status: str
    phase: Literal["waiting", "connected", "reporting", "done", "offline"]
    online: bool
    tunnel_present: bool
    health_ok: bool | None = None
    last_seen_at: str | None = None
    last_heartbeat_at: str | None = None
    message: str | None = None


class AuditOut(BaseModel):
    id: int
    ts: str | None = None
    actor_username: str | None = None
    action: str
    outcome: str
    router_id: str | None = None
    router_name: str | None = None
    ip: str | None = None
    detail: str | None = None


class AuditListOut(BaseModel):
    items: list[AuditOut]
    total: int


class FailedLoginRecentOut(BaseModel):
    id: int
    ts: str | None = None
    action: str
    actor_username: str | None = None
    ip: str | None = None
    reason: str | None = None


class FailedLoginSourceOut(BaseModel):
    ip: str | None = None
    attempts: int
    usernames: int
    last_seen: str | None = None


class FailedLoginsOut(BaseModel):
    window_hours: int
    since: str
    total: int
    login_failed: int
    mfa_failed: int
    pin_failed: int
    unique_ips: int
    unique_usernames: int
    reasons: dict[str, int]
    top_ips: list[FailedLoginSourceOut]
    recent: list[FailedLoginRecentOut]


class ConsoleStartOut(BaseModel):
    """Returned when the panel has dialled the router and is ready to hand out a ticket."""

    router_id: str
    ticket: str
    ws_path: str
    expires_at: str
    console_port: int


class ConsoleInfoOut(BaseModel):
    """Read-only console state for one router (GET /routers/{id}/console).

    `fingerprint` is the console KEY the panel presents to the router. `host_key_fingerprint`
    is the mirror image: the router's own SSH host key, reported by the agent over the
    authenticated heartbeat and required never to change. They are separate fields on purpose -
    an operator comparing the wrong one to `ssh-keygen -lf` on the device would "confirm" a key
    the console never looks at.
    """

    state: str
    console_port: int | None = None
    console_ssh_port: int | None = None
    ssh_user: str | None = None
    installed_at: str | None = None
    fingerprint: str | None = None
    host_key_fingerprint: str | None = None
    host_key_pinned_at: str | None = None
    active_sessions: int = 0
    idle_timeout_seconds: int = 0
    max_session_seconds: int = 0
    max_sessions_per_user: int = 0


class ConsoleSessionOut(BaseModel):
    id: str
    router_id: str
    router_name: str | None = None
    username: str | None = None
    client_ip: str | None = None
    started_at: str | None = None
    closed_at: str | None = None
    close_reason: str | None = None
    bytes_in: int = 0
    bytes_out: int = 0


class ConsoleSessionListOut(BaseModel):
    items: list[ConsoleSessionOut]
    total: int


class AgentEndpointOut(BaseModel):
    """Where routers are told to dial, and whether that came from the env file or the UI."""

    scheme: Literal["http", "https"]
    host: str
    # None means "the scheme default" (80/443), which is also what the SPA renders when the
    # operator leaves the port box empty.
    port: int | None = None
    source: Literal["environment", "database"]
    # True = the router verifies the panel certificate. False = it was told to accept a
    # self-signed one. Always True on an http endpoint (there is nothing to verify).
    verify_tls: bool = True


class AgentEndpointIn(BaseModel):
    """PUT body. Validation lives in app/services/agent_endpoint.py so the 422 can carry the
    per-field messages the SPA maps onto its inputs."""

    scheme: str
    host: str
    port: int | None = None
    verify_tls: bool = True


class AgentEndpointOutEnvelope(BaseModel):
    """What a save or reset returns: the effective URL plus the row behind it."""

    agent_url: str
    agent_endpoint: AgentEndpointOut


class AgentEndpointTestIn(BaseModel):
    """POST body for the probe: a candidate that is validated but never stored."""

    scheme: str
    host: str
    port: int | None = None
    # The probe must test the policy the operator is about to save, not the default.
    verify_tls: bool = True


class AgentEndpointTestOut(BaseModel):
    """Result of the "Test connection" button. Nothing is persisted by a test."""

    ok: bool
    checked_url: str
    status_code: int | None = None
    latency_ms: int | None = None
    error: str | None = None


class ConfigOut(BaseModel):
    panel_url: str
    subdomain_suffix: str
    # How routers are published: "subdomain" (https://<slug>.<suffix>) or "path"
    # (https://<gateway>/<slug>/). The SPA needs this to explain the shape of a router URL
    # and to know which host the gateway lives on.
    route_mode: str = "subdomain"
    gateway_host: str = ""
    bootstrap_ttl_minutes: int
    poll_interval_seconds: int
    proxy_driver: str
    version: str
    # The agent-facing URL is separate from panel_url on purpose: panel_url is the panel's own
    # internal address (what nginx proxy_passes to), while agent_url is what a router dials.
    agent_url: str = ""
    agent_endpoint: AgentEndpointOut | None = None
    # False when the effective endpoint cannot be probed from the panel (no hostname at all).
    agent_endpoint_testable: bool = True
    # The two listen addresses the panel resolved from TUNNELGATE_PANEL_BIND_ADDRESS /
    # TUNNELGATE_TUNNEL_BIND_ADDRESS, already through their fallbacks. Shown read-only: both are
    # launcher-level settings (uvicorn --host and sshd's PermitListen), so the SPA can display
    # them but never change them.
    panel_listen_address: str = "127.0.0.1"
    tunnel_listen_address: str = "127.0.0.1"
    # How long a verified PIN unlocks console/LuCI opens (TUNNELGATE_PIN_REUSE_SECONDS).
    pin_reuse_seconds: int = 60


class StatsOut(BaseModel):
    routers_total: int
    routers_online: int
    routers_offline: int
    routers_pending: int
    ports_free: int
    users_total: int
    console_sessions_active: int = 0


class UpdateOut(BaseModel):
    """What the panel knows about the newest release (GET /api/v1/update).

    current_version is the running __version__. latest_version and the fields beside it come
    from the release feed and stay null until the first successful lookup. error describes a
    failed lookup in operator words; available is true only when latest_version is strictly
    higher than current_version. enabled is false when the operator turned the check off
    (TUNNELGATE_CHECK_FOR_UPDATES=0) and no outbound call is made at all.
    """

    current_version: str
    latest_version: str | None = None
    available: bool = False
    release_url: str | None = None
    published_at: str | None = None
    checked_at: str | None = None
    error: str | None = None
    enabled: bool = True
