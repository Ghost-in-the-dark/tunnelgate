"""Central configuration. Every knob is an environment variable prefixed TUNNELGATE_."""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parent.parent
SLUG_RE = r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$"

# A bare host name as bind(2) and PermitListen accept it: no scheme, no port, no path.
# Deliberately permissive about shape and strict about the two mistakes that produce a
# SILENT outage rather than an error: "http://10.0.0.5" and "10.0.0.5:8080" are each a host
# with something attached, and both would end up interpolated into an authorized_keys line
# that sshd then discards whole - the fleet stops authenticating and nothing logs it.
_HOSTISH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")

# Addresses that mean "this host" and therefore cannot be dialled from anywhere else. Used
# both by ssh_dial_host (is the configured sshd address reachable from a router?) and by the
# doctor check that reports the same question, so the two can never drift apart.
LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost", "0.0.0.0", "::")


def bracket_address(address: str) -> str:
    """Render an address the way it must appear inside a host:port pair."

    Only IPv6 needs it, but every caller that builds "<address>:<port>" for nginx, for
    sshd PermitListen or for a dial target has to go through here. An unbracketed literal
    such as ::1:20001 is not parsed as address-plus-port by anything, and inside
    authorized_keys it makes sshd reject the WHOLE line ("bad key options"), whose only
    symptom is "Permission denied (publickey)" for every router at once.
    """
    text = str(address or "").strip()
    if ":" in text and not text.startswith("["):
        return f"[{text}]"
    return text


def validate_listen_address(value: str) -> str:
    """Validate one listen address. Empty means unset and is allowed."

    An empty value carries meaning: follow the deprecated TUNNELGATE_BIND_ADDRESS, then
    127.0.0.1. Anything else has to be a bare host, because the value is handed to bind(2),
    to sshd PermitListen and to nginx proxy_pass, none of which re-parse a URL - and
    uvicorn treats an empty --host as the wildcard, which would publish the panel.
    """
    text = str(value or "").strip()
    if not text:
        return ""
    if any(ch.isspace() for ch in text):
        raise ValueError(f"{text!r} contains whitespace")
    if "://" in text or "/" in text:
        raise ValueError(f"{text!r} is a URL; give the address only, for example 10.0.0.5")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if ":" in text:
        try:
            ipaddress.IPv6Address(text)
        except ValueError:
            host, _, maybe_port = text.rpartition(":")
            if host and maybe_port.isdigit():
                raise ValueError(
                    f"{text!r} carries a port; give the address only - the port is set by "
                    "TUNNELGATE_PORT or by the tunnel port pool"
                ) from None
            raise ValueError(
                f"{text!r} is not an IPv6 literal; give the address without brackets or port"
            ) from None
        return text
    if not _HOSTISH_RE.match(text):
        raise ValueError(f"{text!r} is not a usable address; give an IP or host name")
    return text


# Slugs that must never be handed to a router. In subdomain mode a slug is a DNS label and
# any valid label works, but path mode publishes the router at <gateway>/<slug>/ on the
# PANEL's own host in the merged layout, so a slug is also a first-path-segment there - and
# the panel already owns several of those. The collision is not cosmetic, and which one you
# get depends on the name:
#
#   * "api", "assets"  - nginx rejects the whole config ("duplicate location"): the panel
#     vhost already declares location /api/ and /assets/. nginx -t fails, so the panel can
#     no longer render routes at all until the router is renamed.
#   * "login", "hosts", "routers", "audit", "settings", "automations", "access" - the config
#     parses and the router silently SHADOWS the panel page. A router slugged "login" is
#     worse than silent: /login 308s to /login/, the router location 401s, and the bounce
#     goes back to /login?router=login - an unbreakable loop that locks the operator out of
#     the panel entirely, so it cannot even be renamed through the UI.
#   * "__tg" - the internal gate namespace.
#
# Refusing these only costs an operator a different name, and the alternative is a locked-out
# panel, so they are rejected at creation time in both modes (a deployment can switch to path
# mode later, and slugs never change once baked into DNS).
RESERVED_SLUGS = frozenset(
    {
        "__tg",
        "access",
        "api",
        "assets",
        "audit",
        "automations",
        "hosts",
        "login",
        "routers",
        "settings",
    }
)


def utcnow() -> datetime:
    """Naive UTC now. Every datetime inside TunnelGate is naive UTC; the API adds a Z."""
    return datetime.now(UTC).replace(tzinfo=None)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="TUNNELGATE_",
        env_file=os.environ.get("TUNNELGATE_ENV_FILE", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ------------------------------------------------------------------ runtime
    env: str = "dev"
    log_level: str = "info"
    db_url: str = "sqlite:///./data/tunnelgate.db"
    data_dir: Path = Path("./data")

    # ------------------------------------------------------------------ panel / http
    panel_url: str = "http://127.0.0.1:8080"
    panel_host: str = "panel.example.com"
    # The origin a BROWSER sees, used by every redirect this panel writes (the login bounce
    # from a router vhost, and the launch hand-off). Unset, it is derived from panel_url's
    # scheme and panel_host - which is right on a flat install, where those name the same
    # thing. It must be set whenever panel_url is loopback, i.e. behind a TLS terminator:
    # redirecting a browser to http://127.0.0.1:8080 cannot work.
    public_url: str | None = None
    cookie_name: str = "tg_session"
    cookie_domain: str | None = None
    cookie_secure: bool = False
    session_ttl_minutes: int = 720
    # How long a session lives when the operator answers "yes" to the prompt shown after
    # signing in ("keep me signed in on this device?"). It only ever extends the session above:
    # POST /api/auth/remember moves the expiry and both cookie lifetimes to this value, and
    # SessionOut.remember_ttl_minutes carries the number to the SPA so the prompt can name the
    # exact number of days instead of hardcoding it.
    remember_session_ttl_minutes: int = 14400
    csrf_header: str = "X-CSRF-Token"
    # The double-submit half of the CSRF check: the session's token is written to this cookie
    # beside the session cookie, and every mutating request must echo it in csrf_header.
    #
    # The token used to travel only in the JSON body of POST /api/auth/login and GET
    # /api/auth/me. That is safe exactly as long as /api/ is a different origin from anything
    # that can run script, which stops being true in the MERGED path layout
    # (TUNNELGATE_GATEWAY_HOST == TUNNELGATE_PANEL_HOST): a compromised router page is then
    # same-origin with the panel, calls /api/auth/me with the operator's cookie, reads the
    # token out of the response and performs any authenticated mutation - adding an admin
    # account, for instance. Measured in a real browser, not theorised. Moving the token to a
    # cookie that the panel never serves in a body removes that fetch-and-read step: the
    # reader now has to read a cookie, which requires script execution in the origin rather
    # than merely a page served from it.
    #
    # This cookie is deliberately NOT HttpOnly, because the SPA has to read it to build the
    # header. The session cookie stays HttpOnly: the token is useless on its own, the session
    # is not. Setting samesite/secure/domain/path to the session's values keeps the two in
    # step, and an operator who narrows the session cookie narrows this one with it.
    csrf_cookie_name: str = "tg_csrf"
    # ------------------------------------------------------------------ router launch
    # The "Public route" link and every "Open LuCI" action open
    # https://<slug>.<host_suffix>, a host the browser holds no panel cookie for. A one-time
    # launch ticket carries the operator from the panel to a single router vhost instead of
    # widening the session cookie to the whole domain: /__tg/enter redeems it, sets a cookie
    # scoped to THAT router host only, and redirects to the page that was asked for. The gate
    # then accepts either credential. Name/scope of the per-router cookie (deliberately a
    # different name from the panel session, so the two can never be confused).
    router_cookie_name: str = "tg_luci"
    # How long the launch ticket stays redeemable. Short on purpose: it is created by a click
    # and consumed by the redirect that follows it, so anything longer is only exposure.
    launch_ticket_ttl_seconds: int = 120
    # How long the browser keeps the router-host cookie. LuCI has no session of its own here,
    # so this is the whole authorization lifetime for that one device.
    router_session_ttl_minutes: int = 60
    # How long a successful PIN entry (POST /api/auth/pin/verify) unlocks console and LuCI
    # opens for that user. The PIN is a step-up check, not a second sign-in: once proved, the
    # user may open another console or LuCI page inside this window without typing it again,
    # then the panel asks for it again. 0 effectively asks on every open; a long window
    # weakens the step-up. Bounds are enforced by the validator below.
    pin_reuse_seconds: int = 60
    # Reverse-proxy support. The panel is usually published by nginx, Caddy, Traefik or a cloud
    # load balancer, so the socket peer is the proxy and the client address arrives in
    # X-Forwarded-For. Those headers are attacker-controlled unless the peer is one of ours,
    # which is why the list below is the whole trust boundary: everything else falls back to
    # the socket peer. Keeping the loopback defaults means "behind a proxy on this host works
    # out of the box, a proxy anywhere else must be named".
    trust_proxy_headers: bool = True
    trusted_proxies: list[str] = Field(default_factory=lambda: ["127.0.0.1", "::1"])
    # How many proxy hops of our own sit in front of the panel. 1 = one proxy appending XFF
    # (nginx/Caddy default). Set 2 for e.g. Cloudflare -> nginx, so the client address is read
    # one entry further from the right. Higher values move the answer left, never right.
    forwarded_allow_hops: int = 1
    # Believe "X-Forwarded-Proto: https" from a trusted peer, so a panel published behind a TLS
    # terminator marks its session cookie Secure without the operator also setting
    # TUNNELGATE_COOKIE_SECURE. Off means the scheme is whatever uvicorn saw. Never believed
    # from an untrusted peer, so a client cannot upgrade its own request.
    trust_forwarded_proto: bool = True
    login_rate_limit: int = 10
    login_rate_window_seconds: int = 900
    admin_username: str = "admin"
    admin_password: str | None = None
    cors_origins: list[str] = Field(default_factory=list)
    # Whether the panel's agent-endpoint "Test" button may probe a private/LAN destination.
    #
    # The probe (app/services/agent_endpoint.py::probe) is an admin-only outbound GET to an
    # address the operator types. Without a guard that is an SSRF pivot from the panel onto its
    # own loopback services, the LAN, or a cloud metadata endpoint (169.254.169.254); every
    # resolved address must therefore be globally routable, and redirects stay disabled. A panel
    # that itself lives on a private network (a LAN-only install, a lab) needs this flag true or
    # its own endpoint cannot be tested - so it is an explicit operator opt-in, not a default.
    agent_probe_allow_private: bool = False

    # ------------------------------------------------------------------ ssh
    ssh_host: str = "127.0.0.1"
    ssh_port: int = 22
    ssh_user: str = "tunnelgate"
    ssh_host_key_path: Path = Path("/etc/ssh/ssh_host_ed25519_key.pub")
    authorized_keys_path: Path = Path("./data/authorized_keys")
    authorized_keys_mode: int = 0o600
    sshd_reload_command: str = ""

    # ------------------------------------------------------------------ tunnels
    port_min: int = 20000
    port_max: int = 25000
    # Address the sshd reverse-tunnel listeners bind, i.e. what goes into each router's
    # authorized_keys permitlisten= and what nginx proxy_passes to. Empty means "follow
    # TUNNELGATE_BIND_ADDRESS, then 127.0.0.1"; see tunnel_listen_address.
    #
    # Changing this to a non-loopback address is a TWO-part change, and half of it fails
    # silently: sshd with GatewayPorts no DISCARDS the requested address and binds 127.0.0.1
    # instead, so the panel looks configured and the listener is still local. The drop-in has
    # to say GatewayPorts clientspecified as well, and then the ports are reachable on that
    # interface, which means the firewall rule this project otherwise never needs. `tunnelgate
    # doctor` checks both halves against the live sshd.
    tunnel_bind_address: str = ""
    # Address the PANEL (uvicorn) binds. Empty means "follow TUNNELGATE_BIND_ADDRESS, then
    # 127.0.0.1"; see panel_listen_address. Only the launcher can act on this - the app
    # validates it at startup so a typo is a refusal, not a server that came up somewhere
    # unexpected (uvicorn treats an empty --host as the wildcard).
    #
    # This is the setting that lets the panel and the tunnel listeners live on different
    # interfaces: the panel on a private network the operator's reverse proxy reaches, the
    # tunnel listeners on loopback, or the reverse.
    panel_bind_address: str = ""
    # Deprecated: the single address both of the above used to share. Still read as the
    # fallback so an existing /etc/tunnelgate.env keeps working unchanged.
    bind_address: str = "127.0.0.1"
    router_http_port: int = 80
    bootstrap_ttl_minutes: int = 15
    tunnel_poll_seconds: int = 5
    health_timeout_seconds: float = 3.0
    health_path: str = "/"
    stale_offline_seconds: int = 90
    require_health_for_online: bool = True

    # ------------------------------------------------------------------ reverse proxy
    proxy_driver: str = "nginx"  # nginx | caddy | none
    proxy_routes_path: Path = Path("./data/tunnelgate.routes.conf")
    proxy_reload_command: str = "nginx -s reload"
    caddy_admin_url: str = "http://127.0.0.1:2019"
    caddy_server: str = "srv0"
    subdomain_suffix: str | None = None
    # How a router's LuCI is addressed.
    #
    #   subdomain  https://<slug>.<host_suffix>      (one vhost per router, wildcard cert)
    #   path       https://<gateway_host>/<slug>/    (one vhost for the whole fleet)
    #
    # Path routing exists because a wildcard certificate and DNS for *.<suffix> are not always
    # available: with a single name (a free dynamic-DNS host, say) subdomains cannot be issued
    # at all, and an IP address can never be a subdomain suffix. It costs three rewrites in the
    # proxy layer (cookies, redirects, root-absolute URLs in LuCI's own HTML), which
    # render_nginx() emits in path mode.
    route_mode: str = "subdomain"
    # The one host that serves every router in path mode. Unset it defaults to
    # gate.<host_suffix>; the panel keeps its own host, so a router credential is still
    # scoped to this host and never travels to the panel origin.
    gateway_host: str | None = None
    # Whether the nginx this panel renders into serves PLAIN HTTP to a reverse proxy in
    # front of it, instead of terminating TLS itself.
    #
    # This describes the hop nginx serves, NOT the scheme a browser sees, which is why
    # public_scheme() cannot answer it: on the deployment this exists for the operator's own
    # proxy serves https to browsers (so TUNNELGATE_PUBLIC_URL is https, and public_scheme()
    # correctly says "https") while nginx answers on a loopback-ish plain port behind it.
    # scripts/quick-install.sh writes TUNNELGATE_PROXY_PLAIN_HTTP=true for exactly that shape.
    #
    # It decides one thing in render_nginx_path(): a SEPARATE-layout gateway (gateway host
    # != panel host) rendered for plain HTTP cannot live in the generated file at all. The
    # generated file is rewritten by the panel on every router change, so it cannot carry the
    # operator's listen port; and a server{} block for the gateway inside it would be the
    # first block for that name and would shadow the routes the installer's vhost includes -
    # the panel then 404s while nginx -t stays green. In this mode the renderer therefore
    # emits LOCATIONS ONLY, exactly as the merged layout does, and the operator's gateway
    # vhost (deploy/nginx/tunnelgate-gateway-behind-proxy.conf) includes them inside its own
    # server block for the gateway name. Left false, every rendering is byte-identical to
    # what it was before this field existed.
    proxy_plain_http: bool = False

    # ------------------------------------------------------------------ console (web terminal)
    console_enabled: bool = True
    console_port_min: int = 25001
    console_port_max: int = 30000
    console_idle_timeout_seconds: int = 900
    console_max_sessions_per_user: int = 3
    console_max_session_seconds: int = 7200
    console_term: str = "xterm-256color"
    # The account the panel logs in as on the router. "root" is the dropbear default and the
    # only account guaranteed to exist on OpenWrt; docs/SECURITY.md explains how to create a
    # dedicated user and point this at it. Changing it makes the panel re-issue console keys,
    # because the key registration tells the installer which account to authorise.
    console_ssh_user: str = "root"
    console_connect_timeout_seconds: float = 10.0
    secret_key: str | None = None

    # ------------------------------------------------------------------ frontend
    static_dir: Path | None = None
    # Swagger UI and the OpenAPI document are development aids: an unauthenticated /api/docs
    # advertises every route and every schema to anyone who can reach the panel. None means
    # "on unless TUNNELGATE_ENV=production", which keeps the dev experience and closes the
    # hole in the default production deployment.
    docs_enabled: bool | None = None

    @field_validator("pin_reuse_seconds")
    @classmethod
    def _check_pin_reuse_seconds(cls, value: object) -> int:
        """Refuse a PIN reuse window that would defeat the step-up (negative or unbounded)."""
        seconds = int(value)  # type: ignore[arg-type]
        if seconds < 0:
            raise ValueError("TUNNELGATE_PIN_REUSE_SECONDS must not be negative")
        if seconds > 3600:
            raise ValueError("TUNNELGATE_PIN_REUSE_SECONDS must be at most 3600 (1 hour)")
        return seconds

    @field_validator("panel_bind_address", "tunnel_bind_address", "bind_address", mode="before")
    @classmethod
    def _check_listen_address(cls, value: object) -> str:
        """Refuse a listen address that would silently bind somewhere else.

        These values reach bind(2) (directly or through uvicorn), sshd PermitListen and an
        nginx proxy_pass. Each of those fails in its own quiet way: uvicorn turns an empty
        --host into the wildcard, sshd discards an authorized_keys line it cannot parse, and
        a URL in proxy_pass fails nginx -t long after the panel collected the value. Validating
        once here turns all three into one refusal at startup.
        """
        if value is None:
            return ""
        try:
            return validate_listen_address(str(value))
        except ValueError as exc:
            raise ValueError(f"TUNNELGATE listen address: {exc}") from None

    # ------------------------------------------------------------------ derived
    @property
    def is_sqlite(self) -> bool:
        return self.db_url.startswith("sqlite")

    @property
    def docs_visible(self) -> bool:
        """Whether /api/docs and /api/openapi.json are served (secure by default)."""
        if self.docs_enabled is not None:
            return bool(self.docs_enabled)
        return (self.env or "").strip().lower() not in ("prod", "production")

    @property
    def host_suffix(self) -> str:
        return self.subdomain_suffix or self.panel_host

    @property
    def route_mode_normalized(self) -> str:
        """route_mode, reduced to the two values the renderers understand.

        Unknown values fall back to "subdomain" rather than raising: a typo in one env var
        must not stop the panel from booting, and the renderers' behaviour is what defines a
        mode. `tunnelgate doctor` fails the unknown value, so the mistake is still visible.
        """
        text = str(self.route_mode or "").strip().lower()
        return text if text in ("subdomain", "path") else "subdomain"

    @property
    def path_routing(self) -> bool:
        return self.route_mode_normalized == "path"

    @property
    def gateway(self) -> str:
        """The host every router is published on in path mode (unused for subdomains).

        Defaults to gate.<host_suffix> so a deployment only has to set a DNS name once. A
        separate name is still the recommended shape - see gateway_merged - but an operator
        whose only public name is the panel's own can collapse the two, and the renderer
        handles that case instead of refusing it.
        """
        explicit = str(self.gateway_host or "").strip()
        if explicit:
            return explicit
        return f"gate.{self.host_suffix}"

    @property
    def gateway_merged(self) -> bool:
        """True when path mode publishes routers under the panel's own host.

        The renderer has to know, because the two layouts are structurally different:

          * separate - routes.conf declares its own server{} block for the gateway name and
            is included from the nginx *http* context;
          * merged   - routes.conf declares LOCATIONS ONLY and must be included inside the
            panel server block, because a second server block for the same name would be
            served first (nginx picks the first name match) and would answer 404 on every
            panel page while nginx -t stayed green.

        Comparing the names is exact and deliberately not fuzzy: "gate." + panel_host is a
        different name and keeps the separate, origin-isolated layout.
        """
        if not self.path_routing:
            return False
        panel = str(self.panel_host or "").strip().strip(".").lower()
        gateway = str(self.gateway or "").strip().strip(".").lower()
        return bool(panel) and panel == gateway

    @property
    def web_dist(self) -> Path:
        return self.static_dir or (REPO_ROOT / "web" / "dist")

    @staticmethod
    def router_prefix(slug: str) -> str:
        """The path a router owns in path mode: '/<slug>'.

        One function so the renderers, the launch hand-off and the API cannot drift apart
        about where a router lives.
        """
        return "/" + str(slug).strip().strip("/")

    def router_url(self, slug: str) -> str:
        """The public address of a router's LuCI.

        Delegated on purpose: the scheme depends on TUNNELGATE_PUBLIC_URL and the merged
        layout's port, and two copies of that decision is exactly how the panel ended up
        advertising https URLs on an install that only answers http. app.services.proxy owns
        the rendering; this is here because callers hold a Settings and nothing else.
        """
        from .services.proxy import router_url as _router_url

        return _router_url(self, slug)

    @property
    def panel_listen_address(self) -> str:
        """Address the panel (uvicorn) should bind: the new knob, else the shared fallback.

        ONLY the launcher can act on this. uvicorn is started by systemd, by the docker
        entrypoint or by an operator's own command line, and none of them read Python
        settings - the unit passes the variable through and this property exists so the app
        can tell doctor what the launcher was supposed to do, and can refuse to start when
        the value is something uvicorn would turn into a wildcard bind.
        """
        return self.panel_bind_address or self.bind_address or "127.0.0.1"

    @property
    def tunnel_listen_address(self) -> str:
        """Address the sshd reverse listeners bind, and the address nginx proxies to."""
        return self.tunnel_bind_address or self.bind_address or "127.0.0.1"

    @property
    def proxy_trust_entries(self) -> list[str]:
        """Peers whose forwarded headers are believed: the configured list plus our own address.

        A reverse proxy on this host that dials the panel at a NON-loopback address - which is
        exactly what TUNNELGATE_PANEL_BIND_ADDRESS is for - presents that address as its socket
        peer, because the kernel sources a local connection from the address it is dialling.
        With the shipped loopback-only list, such a proxy is untrusted: every client address in
        X-Forwarded-For is then ignored, every audit row records the panel's own address, and
        the login limiter serves one bucket for the whole internet. Measured, not assumed.

        Trusting the panel's own address is safe in the direction that matters: a remote client
        cannot make its source address be the panel's, so it cannot borrow this entry. The same
        widening has to reach uvicorn's own list (--forwarded-allow-ips in the unit and the
        entrypoint), which is why both launchers derive that flag from the address they resolve.
        """
        entries = [str(item) for item in self.trusted_proxies]
        own = str(self.panel_listen_address or "").strip().strip("[]")
        if own and own not in ("127.0.0.1", "::1", "0.0.0.0", "::") and own not in entries:
            entries.append(own)
        return entries

    @property
    def ssh_dial_host(self) -> str:
        """The sshd address a ROUTER should dial, which is not always ssh_host.

        ssh_host is meant for this host's own probes (doctor connects to it), and the
        documented install shape sets it to 127.0.0.1 because sshd runs beside the panel.
        Handing that to a router is the same defect environment_endpoint() already fixed for
        HTTP: the value is baked into the install command, and 127.0.0.1 on a customer network
        is the ROUTER's own dropbear. The host then answers, offers its own key, and the
        installer refuses with HOST KEY MISMATCH - a security alert for a configuration typo.

        So a loopback ssh_host falls through to TUNNELGATE_PUBLIC_URL's hostname, which is the
        address an operator already published and the same one routers reach the panel on.
        A non-loopback ssh_host is returned untouched: naming a separate SSH front end is a
        legitimate shape and must not be overridden.

        Nothing here can invent an address. With no public origin configured this returns the
        loopback value, and doctor reports it rather than the panel handing out a command that
        cannot work.
        """
        host = str(self.ssh_host or "").strip().strip("[]")
        if host not in LOOPBACK_HOSTS:
            return host
        raw = str(self.public_url or "").strip()
        if raw:
            try:
                public_host = urlsplit(raw).hostname
            except ValueError:
                public_host = None
            if public_host and public_host not in LOOPBACK_HOSTS:
                return public_host
        return host

    @property
    def tunnel_dial_address(self) -> str:
        """Where this host should DIAL a tunnel listener.

        Not the same as tunnel_listen_address: a listener bound to the wildcard is not a
        usable destination, and connecting to 0.0.0.0 or :: succeeds only by accident of the
        kernel. The health check always runs on the panel host, so a wildcard listener is
        reached over loopback.
        """
        address = self.tunnel_listen_address
        return "127.0.0.1" if address in ("0.0.0.0", "::", "[::]") else address

    @property
    def console_bind_address(self) -> str:
        """The console listener lives on loopback only; the panel dials it from the same host."""
        return "127.0.0.1"

    @property
    def console_ttl_seconds(self) -> int:
        """Router-side single-use console registration TTL (independent of install tokens)."""
        return 900

    def ensure_dirs(self) -> None:
        Path(self.data_dir).mkdir(parents=True, exist_ok=True)
        Path(self.authorized_keys_path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.proxy_routes_path).parent.mkdir(parents=True, exist_ok=True)


_OVERRIDE: Settings | None = None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    if _OVERRIDE is not None:
        return _OVERRIDE
    return Settings()


def set_settings_override(settings: Settings | None) -> None:
    """Used by the app factory and by tests to install an explicit Settings object."""
    global _OVERRIDE
    _OVERRIDE = settings
    get_settings.cache_clear()


def clear_settings_cache() -> None:
    global _OVERRIDE
    _OVERRIDE = None
    get_settings.cache_clear()


def reload_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()
