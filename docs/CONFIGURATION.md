# Configuring TunnelGate

Every knob the panel reads is an environment variable with the prefix `TUNNELGATE_`, and every
one of them has a default that is safe to leave alone. This page is the reference: what each
variable means, what the default costs you, and what breaks when it is wrong. The operator
skeleton you will actually copy is [`deploy/env/tunnelgate.env.example`](../deploy/env/tunnelgate.env.example);
the install walk-through is [`INSTALL_SERVER.md`](INSTALL_SERVER.md); day-2 behaviour is
[`OPERATIONS.md`](OPERATIONS.md); the security reasoning behind the cookie, proxy-trust and
path-mode settings is [`SECURITY.md`](SECURITY.md).

This document is authoritative. The appendix at the end of `INSTALL_SERVER.md` predates the
current `app/config.py` and is known to be incomplete and, for `TUNNELGATE_TRUST_FORWARDED_PROTO`,
wrong - see [Trap 1](#trap-1-x-forwarded-proto-is-used-by-the-panel-not-just-uvicorn).

## How settings are loaded

`app/config.py` defines one `pydantic_settings.BaseSettings` subclass, `Settings`, with 68
fields (the count is checked by the tests). Its `model_config` says how they are read:

| Config | Value | Consequence |
|---|---|---|
| `env_prefix` | `TUNNELGATE_` | The variable for field `panel_host` is `TUNNELGATE_PANEL_HOST`. No field is readable under its bare name. |
| `env_file` | `os.environ.get("TUNNELGATE_ENV_FILE", ".env")` | A `.env` file in the process working directory is read automatically. `TUNNELGATE_ENV_FILE` points somewhere else instead. |
| `env_file_encoding` | `utf-8` | A non-UTF-8 env file is a startup error, not a warning. |
| `extra` | `ignore` | Unknown `TUNNELGATE_*` variables are ignored, and so are the other variables in the env file - which matters because the same file carries `TUNNELGATE_PORT` (see below) and is often shared with the shell. |
| `case_sensitive` | `False` | `tunnelgate_panel_host` and `TUNNELGATE_PANEL_HOST` are the same variable. |

**Precedence**, highest first:

1. **Real process environment** (what systemd's `EnvironmentFile=`, `docker compose`'s `env_file:`,
   your shell, or `sudo -E` puts there).
2. **The env file** named by `TUNNELGATE_ENV_FILE`, else `.env` in the working directory.
3. **Field defaults in `app/config.py`.**

That order is the one operators expect and the one pydantic-settings implements: putting a key in
`/etc/tunnelgate.env` cannot override an environment variable that is already exported, so a
systemd drop-in with `Environment=TUNNELGATE_ROUTE_MODE=path` beats the env file silently.

Two consequences of how the file is wired, both verified against `app/config.py:59`:

* The env-file **path** is resolved when `app/config.py` is imported, not each time settings are
  built. `TUNNELGATE_ENV_FILE` has to be set before the process imports the app - i.e. in the
  unit's environment or on the command line - and setting it at runtime does nothing.
* Switching the env file does not restart anything. The panel reads its settings once at startup
  (see the cache below); a change needs a restart of the panel process, not a reload of the file.

### Read once, then cached

`get_settings()` is `lru_cache`d and returns one `Settings` object per process. Every module calls
it rather than re-reading the environment, so the whole panel sees a single consistent snapshot.
Changing an environment variable while the panel runs changes nothing; restart it.

The four module helpers in `app/config.py` are the whole lifecycle:

| Function | What it does | Who uses it |
|---|---|---|
| `get_settings()` | Returns the cached `Settings` - or the installed override, if one is set. | Every module. |
| `set_settings_override(settings)` | Installs an explicit `Settings` object and clears the cache. `None` removes the override. | `create_app(settings=...)` and the test suite. |
| `clear_settings_cache()` | Drops both the override and the cache, so the next call rebuilds from the environment. | Tests. |
| `reload_settings()` | Clears the cache and returns a freshly built `Settings`, leaving any override in place. | `app.cli` before it validates a deployment. |

`Settings.ensure_dirs()` is called from the app lifespan: it creates `data_dir`, the parent of
`authorized_keys_path` and the parent of `proxy_routes_path`. A path whose parent cannot be created
fails the panel at startup, which is deliberate - a panel that cannot write its own
`authorized_keys` is a panel that silently never activates a tunnel.

### Settings an operator changes from the UI

Not everything lives in the environment. Exactly one setting has a database override today: the
**agent endpoint** (the base URL routers are told to dial). It is stored in the `panel_settings`
table by `app/services/agent_endpoint.py`, edited at **Settings -> Agent endpoint**, and it
**wins over** `TUNNELGATE_PANEL_URL`. The env var stays the fallback, so a fresh install behaves
exactly as its env file says and an operator who moves the panel can re-point already-installed
routers without touching the file or restarting. See [`OPERATIONS.md`](OPERATIONS.md) "Move the
panel to a new address" and [`API.md`](API.md) for the routes.

That row holds four values, not three: scheme, host, port and **`verify_tls`**, the TLS policy a
router is told to apply to the panel's certificate (`true` by default; `false` accepts a
self-signed one). It is a column of that stored row and **not an environment variable**: there is
no `TUNNELGATE_*` setting for it, and adding one would be wrong, because the policy has to move
with the address it belongs to. The env file therefore stays silent about it, the setting count
does not change, and the only ways to read or write it are
`GET`/`PUT /api/v1/settings/agent-endpoint` and the checkbox under **Settings -> Agent
endpoint**. What it costs to turn off is in [`SECURITY.md`](SECURITY.md), "When to turn
certificate verification off".

### The probe button is guarded against SSRF

**Settings -> Agent endpoint -> Test** (and `POST /api/v1/settings/agent-endpoint/test`) makes
the panel issue an outbound `GET` to the address being tested, so an admin-only route would
otherwise be a pivot onto the panel's own loopback services, the LAN, or a cloud metadata
endpoint. `app/services/agent_endpoint.py:probe` therefore refuses a destination unless every
address its hostname resolves to is globally routable (private, loopback, link-local and
reserved ranges all fail), and redirects stay disabled. A hostname that does not resolve is
refused before any HTTP is attempted. The one case that needs an opt-in is a panel that itself
lives on a private network: its own endpoint cannot be probed unless
`TUNNELGATE_AGENT_PROBE_ALLOW_PRIVATE=true` is set (see the table below). That flag only relaxes
the probe; it does not change anything a router dials or how the endpoint is stored.

`TUNNELGATE_PANEL_URL` and `TUNNELGATE_PUBLIC_URL` are **not** that override. The first is the
panel's internal address (what nginx `proxy_pass`es to); the second is the origin a browser sees.
Confusing them is what makes a router visitor get redirected to `http://127.0.0.1:8080`.

## The one variable that is not a setting: `TUNNELGATE_PORT`

`TUNNELGATE_PORT` is read by the **installer and the launcher**, never by the application. There is
no `port` field in `Settings`, so setting it in the env file does not change what the panel
listens on unless the thing that starts uvicorn also honours it:

| Where | Line | What it does |
|---|---|---|
| `deploy/docker/entrypoint.sh` | 33, 36 | `--port "${TUNNELGATE_PORT:-8080}"` - the container entrypoint passes it to uvicorn. |
| `docker-compose.yml` | 52 | `TUNNELGATE_PORT: "8080"` - the compose default for the panel service. |
| `scripts/quick-install.sh` | 643 | Writes `TUNNELGATE_PORT=$PANEL_PORT` into the generated env file. |
| `scripts/update.sh` | 738 | Falls back to `http://127.0.0.1:${TUNNELGATE_PORT:-8080}` for the health probe when `PANEL_URL` is not an absolute URL. |

The bare-metal unit hard-codes it instead: `deploy/systemd/tunnelgate.service:13` runs uvicorn with
`--port 8080`. If you change the panel port there, change the `ExecStart` line, and keep
`TUNNELGATE_PANEL_URL` pointing at the same port - `PUBLIC_URL`, the agent endpoint and the
generated nginx `proxy_pass` are derived from it.

The rule: `TUNNELGATE_PORT` describes **how the panel is started**, not **what the panel is**. The
env example carries it because the container needs it; a systemd install carries the port in the
unit.

## Reference

Defaults below are the literals in `app/config.py`. Types matter: a `list[str]` field is JSON in
the environment, an `int` is decimal digits, a `Path` is a filesystem path.

### Runtime

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_ENV` | `dev` | Deployment mode. `production` (or `prod`) makes `TUNNELGATE_SECRET_KEY` mandatory, hides the API docs, and is what doctor checks against. |
| `TUNNELGATE_LOG_LEVEL` | `info` | Level for the `tunnelgate` logger tree: proxy rendering, monitor state changes, console lifecycle, auth events. `critical`/`error`/`warning`/`info`/`debug`. |
| `TUNNELGATE_DB_URL` | `sqlite:///./data/tunnelgate.db` | SQLAlchemy URL. Only SQLite is tested; `is_sqlite` keys off the `sqlite` prefix. Four slashes for an absolute path: `sqlite:////var/lib/tunnelgate/tunnelgate.db`. |
| `TUNNELGATE_DATA_DIR` | `./data` | Directory for the dev secret key, the default `authorized_keys` and the default routes file. Created at startup. |

`debug` logs one line per proxy decision. It is for a troubleshooting window, not a steady state -
at fleet size the journal becomes unreadable.

### Panel and HTTP

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_PANEL_URL` | `http://127.0.0.1:8080` | The panel's **internal** address: what the reverse proxy forwards to. Not what routers dial (that is the agent endpoint, below) and not what browsers are redirected to. |
| `TUNNELGATE_PANEL_HOST` | `panel.example.com` | The panel's own host name. Used as nginx `server_name`, as the fallback router suffix, and as the comparison for the merged path layout. |
| `TUNNELGATE_PUBLIC_URL` | unset | The **browser-facing** origin. Every redirect the panel writes names it (the login bounce from a router vhost, the launch hand-off), and it decides the scheme of advertised router URLs and the agent endpoint when `PANEL_URL` is loopback. Unset, it is derived from `PANEL_URL`'s scheme plus `PANEL_HOST`. |
| `TUNNELGATE_COOKIE_NAME` | `tg_session` | Panel session cookie name. Deliberately different from the router cookie so the two can never be confused. |
| `TUNNELGATE_COOKIE_DOMAIN` | unset | Domain scope of the session cookie. Unset means host-only. Read [Trap 5](#trap-5-cookie_domain-hands-the-session-to-every-router) before touching it. |
| `TUNNELGATE_COOKIE_SECURE` | `false` | Force the `Secure` flag. The cookie is already marked `Secure` whenever the request arrives over HTTPS from a trusted proxy, so a normal TLS deployment needs nothing here. Read [Trap 4](#trap-4-cookie_secure-forcing-it-on-breaks-plain-http-deployments). |
| `TUNNELGATE_SESSION_TTL_MINUTES` | `720` | Panel session lifetime: both the cookie `max-age` and the stored session expiry. |
| `TUNNELGATE_REMEMBER_SESSION_TTL_MINUTES` | `14400` | Lifetime of a session after the operator answers "keep this device signed in" on the post-sign-in prompt (`POST /api/auth/remember` with `remember: true`): ten days by default. It only ever extends `TUNNELGATE_SESSION_TTL_MINUTES`; both cookie `max-age` values follow it, so set it above the default TTL. `SessionOut.remember_ttl_minutes` carries the value to the SPA. |
| `TUNNELGATE_PIN_REUSE_SECONDS` | `60` | How long a verified per-user PIN unlocks console and LuCI opens before the panel asks for it again (the console/LuCI step-up PIN, distinct from the panel session lifetime). `0` asks on every open; bounded to at most `3600` (one hour) by a validator in `app/config.py`, so a typo cannot turn the step-up off permanently. A negative value or a value above `3600` refuses to boot. The panel exposes the effective value as `PinStatusOut.reuse_seconds` and `ConfigOut.pin_reuse_seconds`. The default 60 s is the shortest window that still lets a page load its subresources after one entry. |
| `TUNNELGATE_CSRF_HEADER` | `X-CSRF-Token` | Header every state-changing API call must carry. |
| `TUNNELGATE_CSRF_COOKIE_NAME` | `tg_csrf` | Name of the CSRF cookie that `POST /api/auth/login` writes beside the session cookie. Its value is the session's CSRF token, and a mutating request must echo it in `TUNNELGATE_CSRF_HEADER` *and* send the cookie back; `app/deps.py:csrf_protect` requires the header, the cookie and the session row to agree. Deliberately **not** `HttpOnly` - the SPA reads it with `document.cookie` because the token is no longer in any JSON body. The SPA reads a hardcoded `tg_csrf` (a static bundle cannot see server settings), so a deployment that renames this must rebuild `web/` with the new name - renaming it on the server alone leaves the panel able to sign in but unable to mutate anything. |
| `TUNNELGATE_ADMIN_USERNAME` | `admin` | Username of the account seeded on first start. |
| `TUNNELGATE_ADMIN_PASSWORD` | unset | Password for that first admin. Read only when the users table is empty. Generate it, do not invent it: `openssl rand -base64 24`. With no users and no password the panel starts with **no login at all** and logs a warning. |
| `TUNNELGATE_LOGIN_RATE_LIMIT` | `10` | Failed logins allowed per window, per client address. |
| `TUNNELGATE_LOGIN_RATE_WINDOW_SECONDS` | `900` | The window for the limiter above. |
| `TUNNELGATE_CORS_ORIGINS` | `[]` | Extra origins allowed to make credentialed requests. JSON list. Empty means same-origin only, which is the normal deployment. A `*` entry is refused at startup, because credentialed CORS with a wildcard lets any site read authenticated responses. |
| `TUNNELGATE_AGENT_PROBE_ALLOW_PRIVATE` | `false` | Allow the agent-endpoint **Test** probe to reach a private, loopback or link-local destination. Off by default so the admin-only probe cannot be used as an SSRF pivot into the panel's network; set `true` only on a panel whose own endpoint lives on a LAN, where otherwise the probe would always refuse the address the panel is supposed to be reachable at. |

`PUBLIC_URL` has one failure mode worth repeating: behind a TLS terminator `PANEL_URL` is loopback,
and every redirect derived from it names `127.0.0.1` - a name the operator's browser cannot reach.
`app.cli doctor` warns under "public origin" when it sees exactly that combination.

### Update check (environment only, not pydantic settings)

`GET /api/v1/update` answers whether a newer TunnelGate release exists. The lookup is one small
`GET` of the GitHub releases API, cached in process memory for six hours (five minutes after a
failure), and it never makes the endpoint fail: a failed lookup is a `200` with `error` set.

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_CHECK_FOR_UPDATES` | unset (enabled) | Set to `0`, `false`, `no` or `off` to disable the outbound lookup entirely. The endpoint still answers, with `enabled: false`, `available: false` and no fields from the feed. For an air-gapped panel. |
| `TUNNELGATE_UPDATE_CHECK_URL` | unset | Absolute URL to fetch instead of the `releases/latest` endpoint of the repository. Point it at a mirror that serves the same JSON shape. |

These two are read directly from the panel environment by `app/services/update_check.py` and are
deliberately **not** `Settings` fields: the check is an operational choice with no validation or
SPA exposure, and the settings inventory (68 settings) stays fixed. The SPA shows a dismissible
notice in the shell while a newer release exists, and a read-only Updates card in
**Settings -> Panel** with the last check time, its result and the release link.

### How routers are published

These are the settings that decide where a router's LuCI answers. `ROUTE_MODE` picks the shape,
`SUBDOMAIN_SUFFIX` and `GATEWAY_HOST` name the hosts.

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_ROUTE_MODE` | `subdomain` | `subdomain`: `https://<slug>.<host_suffix>`, one vhost per router, needs a wildcard certificate. `path`: `https://<gateway>/<slug>/`, one vhost for the fleet, needs one ordinary certificate and nginx. Unknown values fall back to `subdomain`; doctor reports them. |
| `TUNNELGATE_SUBDOMAIN_SUFFIX` | unset (= `PANEL_HOST`) | Suffix of router vhosts in subdomain mode: a router with slug `lab` is `lab.<suffix>`. |
| `TUNNELGATE_GATEWAY_HOST` | unset (= `gate.<host_suffix>`) | The one host serving every router in path mode. Must be a real DNS name, not an IP. Equal to `PANEL_HOST` selects the merged layout. |
| `TUNNELGATE_PROXY_DRIVER` | `nginx` | `nginx`, `caddy` or `none`. `none` renders no router vhosts at all (dev only). Path mode requires `nginx`: it needs HTML rewriting and per-prefix cookie scoping, which the caddy driver does not do. |
| `TUNNELGATE_PROXY_ROUTES_PATH` | `./data/tunnelgate.routes.conf` | The generated include the proxy reads. Its sibling `*.auth.conf` carries the shared `auth_request` snippet. |
| `TUNNELGATE_PROXY_RELOAD_COMMAND` | `nginx -s reload` | Command run after a route change. It is split into argv with `shlex` and executed directly, **without a shell**: pipes, redirects and `&&`/`;` are literal arguments, not operators, and doctor warns when the value still contains them. **Leave empty under systemd and compose**: the unit sets `NoNewPrivileges=yes`, so the panel cannot signal root's nginx; the `tunnelgate-nginx-reload.path` unit does it instead. |
| `TUNNELGATE_PROXY_PLAIN_HTTP` | `false` | `true` when this nginx serves **plain HTTP to a proxy that terminates TLS**, i.e. the shape `scripts/quick-install.sh` installs. It describes the hop nginx serves, not the scheme a browser uses: `PUBLIC_URL` stays `https`, which is why `public_scheme()` cannot answer this question. It changes one thing: in path mode with the gateway on its own name, the gateway's `server` block lives in the installer's vhost and `routes.conf` holds locations only. Left `false` - every other install shape - the rendering is unchanged. |
| `TUNNELGATE_CADDY_ADMIN_URL` | `http://127.0.0.1:2019` | Caddy admin API, used only when the driver is `caddy`. Must be loopback - doctor fails a remote admin API. |
| `TUNNELGATE_CADDY_SERVER` | `srv0` | The Caddy server name routes are pushed into. |

Subdomain mode needs a **wildcard** certificate (`*.<suffix>`), because `<slug>` is not known before
the router is registered; that needs DNS-01. If you have no wildcard and no DNS control, path mode
exists for you - see [`INSTALL_SERVER.md`](INSTALL_SERVER.md) "Decide the DNS layout first".

### Router launch hand-off

Opening a router does not widen the panel cookie. The panel mints a single-use ticket; the router
vhost redeems it at `/__tg/enter`, sets a cookie scoped to **that** router host, and the gate
accepts either credential. These four settings tune that window; the defaults are correct for
almost everyone.

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_ROUTER_COOKIE_NAME` | `tg_luci` | Name of the per-router cookie. The `X-...-Cookie` header the vhost uses for the auth subrequest is derived from it, so renaming it keeps snippet, gate and launcher in step - but every operator has to open their router once more. |
| `TUNNELGATE_LAUNCH_TICKET_TTL_SECONDS` | `120` | How long a launch ticket stays redeemable. It is created by a click and consumed by the redirect that follows, so a longer window buys an interrupted redirect, not convenience. |
| `TUNNELGATE_ROUTER_SESSION_TTL_MINUTES` | `60` | Lifetime of the router-host cookie. LuCI has no session of its own here, so this is the whole authorization lifetime for that one device. There is no per-cookie revocation - lower it if a shared browser reaching a router's LuCI is a concern. |
| `TUNNELGATE_TRUST_PROXY_HEADERS` | `true` | Master switch for believing forwarded headers. Off means the client address is always the socket peer. |
| `TUNNELGATE_TRUSTED_PROXIES` | `["127.0.0.1", "::1"]` | Peers or CIDRs whose `X-Forwarded-For` / `X-Real-IP` is believed. **JSON list syntax**, see [Trap 2](#trap-2-trusted_proxies-is-json-and-the-comma-form-refuses-to-boot). |
| `TUNNELGATE_FORWARDED_ALLOW_HOPS` | `1` | How many of **our own** proxies sit in front of the panel, i.e. how many entries to skip from the right of `X-Forwarded-For`. 1 for nginx/Caddy; 2 for e.g. Cloudflare in front of nginx. Higher values move the answer left, never right. |
| `TUNNELGATE_TRUST_FORWARDED_PROTO` | `true` | Believe `X-Forwarded-Proto` from a trusted peer. This makes a panel behind a TLS terminator mark its session cookie `Secure` without also setting `COOKIE_SECURE`. It is consumed by the panel - see [Trap 1](#trap-1-x-forwarded-proto-is-used-by-the-panel-not-just-uvicorn). |

Two properties of this trust boundary are worth stating because they are the whole reason it
exists: the headers are only read when the **socket peer** is in `TRUSTED_PROXIES`, and if the
configured hop count exceeds the entries actually present, the panel falls back to the socket peer
rather than reading an entry the client could have typed. Both fail closed.

### SSH

The panel never opens a tunnel itself. It renders `authorized_keys` and lets the host sshd own the
listeners; these settings tell it where that file is and how to reach sshd.

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_SSH_HOST` | `127.0.0.1` | Where sshd is, for doctor's own reachability probe. The panel does not dial it to run tunnels. **This is not what routers are told to dial** — see `ssh_dial_host` below, and [Trap 13](#trap-13-a-loopback-ssh-host-points-every-router-at-itself). |
| `TUNNELGATE_SSH_PORT` | `22` | sshd port for the same probe. |
| `TUNNELGATE_SSH_USER` | `tunnelgate` | The system account that holds the forwards. Every key line is constrained to it. |
| `TUNNELGATE_SSH_HOST_KEY_PATH` | `/etc/ssh/ssh_host_ed25519_key.pub` | Host key whose fingerprint the installer pins for the router. |
| `TUNNELGATE_AUTHORIZED_KEYS_PATH` | `./data/authorized_keys` | The rendered key file sshd reads. Must be writable by the panel and readable **as** the account sshd reads it as: the tunnel user, or the `AuthorizedKeysCommandUser` helper when the installer ran with `--run-as NAME` (then the panel's own account owns the file). Must not live somewhere world-writable. |
| `TUNNELGATE_AUTHORIZED_KEYS_MODE` | `384` (`0o600`) | File mode applied to `authorized_keys`. **Decimal integer** - see [Trap 6](#trap-6-authorized_keys_mode-is-a-decimal-int-holding-an-octal-value). |
| `TUNNELGATE_SSHD_RELOAD_COMMAND` | empty | Command to reload sshd after a rewrite. Like the proxy reload command, it is split into argv with `shlex` and run without a shell - pipes and redirects do not work; give one executable with arguments. Empty is correct: sshd re-reads `authorized_keys` on the next authentication, so a new key works without a reload. |

The file is written atomically - temp file, `chmod`, `fsync`, `rename` - because sshd may read it at
any moment and a half-written file locks operators out of their own routers. The security model of
the key lines themselves (the `restrict` and `permitopen` traps) is [`SECURITY.md`](SECURITY.md) §3,
not configuration.

### Listen sockets

Two different processes open a listening socket on this host, and they answer to different
settings: uvicorn binds the panel, sshd binds the reverse tunnel ports. Each address is set
separately, so the panel can sit on a private interface your reverse proxy reaches while the
tunnel listeners stay on loopback - or the other way round.

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_PANEL_BIND_ADDRESS` | unset | Address the panel's uvicorn socket binds. Empty means `TUNNELGATE_BIND_ADDRESS`, then `127.0.0.1`. |
| `TUNNELGATE_TUNNEL_BIND_ADDRESS` | unset | Address the sshd reverse listeners bind: it is rendered into every router's `permitlisten=` and it is what the generated vhosts `proxy_pass` to. Empty means `TUNNELGATE_BIND_ADDRESS`, then `127.0.0.1`. |
| `TUNNELGATE_BIND_ADDRESS` | `127.0.0.1` | Deprecated: the single address the two above used to share. Still read as their fallback, so an existing env file keeps working; doctor warns when it is off loopback and neither split setting overrides it. |

Neither address is acted on by the app itself: uvicorn and sshd are started by the launcher
(`deploy/systemd/tunnelgate.service`, `deploy/docker/entrypoint.sh`, or your own command line) and
the panel never opens either socket. What the app does with them is derive
`panel_listen_address` and `tunnel_listen_address` (see [Derived values](#derived-values)), render
`permitlisten=`, point the generated proxies at the tunnel address, dial the health check through
it, and refuse at startup a value that is not a bare address.

The fallback chain exists for one reason: an empty value is dangerous in exactly one place.
uvicorn treats `--host ""` as the wildcard and binds `0.0.0.0` and `[::]`, which publishes the
panel on every interface the host has. A launcher that passes the variable through without
resolving the chain does that; a launcher that falls back to `TUNNELGATE_BIND_ADDRESS` and then to
`127.0.0.1` does not. Both shipped launchers resolve it.

Leaving both unset is correct for the documented single-host install: the TLS terminator runs on
this host, dials the panel over loopback, and nothing else should reach either socket. Pointing
`TUNNELGATE_TUNNEL_BIND_ADDRESS` off loopback is a supported but two-part change - read
[Trap 11](#trap-11-a-non-loopback-tunnel-address-silently-stays-on-loopback) before you do it.

### Storage, port pools and health

The tunnel listeners are sshd's. On the default install they are on loopback, and then **neither
pool may be opened in the firewall**: nginx is the only public listener. Move
`TUNNELGATE_TUNNEL_BIND_ADDRESS` off loopback and that sentence stops being true - the pool becomes
reachable on that interface and the firewall rule is required (see
[Trap 11](#trap-11-a-non-loopback-tunnel-address-silently-stays-on-loopback)). The console pool is
unaffected either way; the console address is fixed in the app.

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_PORT_MIN` | `20000` | Low end of the tunnel (LuCI) port pool. |
| `TUNNELGATE_PORT_MAX` | `25000` | High end of the tunnel pool. |
| `TUNNELGATE_CONSOLE_PORT_MIN` | `25001` | Low end of the console pool. Keep it disjoint from the tunnel pool. |
| `TUNNELGATE_CONSOLE_PORT_MAX` | `30000` | High end of the console pool. |
| `TUNNELGATE_ROUTER_HTTP_PORT` | `80` | LuCI's port **on the router**, the local target of a forward. Per-router override wins. |
| `TUNNELGATE_BOOTSTRAP_TTL_MINUTES` | `15` | How long an install or rotate token stays valid. It is baked into the install command, so it must outlive "paste this into a router" - the quick-install script raises it to 30. |
| `TUNNELGATE_TUNNEL_POLL_SECONDS` | `5` | Monitor loop interval. Minimum 1. |
| `TUNNELGATE_HEALTH_TIMEOUT_SECONDS` | `3.0` | HTTP timeout for the router health probe. |
| `TUNNELGATE_HEALTH_PATH` | `/` | Path probed on the router for health. |
| `TUNNELGATE_STALE_OFFLINE_SECONDS` | `90` | A router silent longer than this is declared offline. `0` disables the staleness rule. |
| `TUNNELGATE_REQUIRE_HEALTH_FOR_ONLINE` | `true` | With this on, a listener alone is not enough: the router must also answer its health probe before it is shown online. Turn it off only if your devices legitimately cannot answer. |

A port pool is sized in the hundreds for a reason: entries are not reclaimed while a router row
holds a port, so shrinking `PORT_MAX` below an already-allocated port makes that router
unrepairable through the UI until the row is fixed. Size up, not down.

Online means "listener present **and** healthy" by default, which is the only definition that
distinguishes a working LuCI from a forwarded port whose target is dead. `REQUIRE_HEALTH_FOR_ONLINE=false`
makes the status cheaper and less useful.

### Console (web terminal)

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_CONSOLE_ENABLED` | `true` | Master switch. Off, no console ports are allocated and no console key is installed on routers. |
| `TUNNELGATE_CONSOLE_IDLE_TIMEOUT_SECONDS` | `900` | Idle timeout for a shell. |
| `TUNNELGATE_CONSOLE_MAX_SESSIONS_PER_USER` | `3` | Concurrent shells per panel user. |
| `TUNNELGATE_CONSOLE_MAX_SESSION_SECONDS` | `7200` | Hard cap on one shell's lifetime, idle or not. |
| `TUNNELGATE_CONSOLE_TERM` | `xterm-256color` | `TERM` handed to the shell. |
| `TUNNELGATE_CONSOLE_SSH_USER` | `root` | Account the panel logs in as **on the router**. It is also the account the console key is installed for, so the dial and the key cannot drift - but it means changing it re-issues every console key. `root` is the dropbear default and the only account guaranteed on OpenWrt; [`SECURITY.md`](SECURITY.md) §5 explains the dedicated-user alternative. |
| `TUNNELGATE_CONSOLE_CONNECT_TIMEOUT_SECONDS` | `10.0` | Timeout for opening the SSH session to the router. |

The console binds loopback only. It is not configurable on purpose: the listener is dialled from
the same host, and exposing it would add a second public surface for no benefit.

### Secrets and frontend

| Variable | Default | Meaning |
|---|---|---|
| `TUNNELGATE_SECRET_KEY` | unset | Master key for secrets at rest - today the console private keys, sealed with AES-256-GCM. Any passphrase is stretched with SHA-256, but generate one: `openssl rand -base64 48`. **Required when `ENV=production`**: without it the app refuses to start, and losing it invalidates every console key (tunnels and LuCI keep working). In dev a key is generated once into `<data_dir>/secret.key`, and that fallback is refused in production. |
| `TUNNELGATE_STATIC_DIR` | unset (= `<repo>/web/dist`) | Where the built SPA lives. Without it the panel serves the API only and every page returns the API's 404. |
| `TUNNELGATE_DOCS_ENABLED` | unset | Serve `/api/docs` and `/api/openapi.json`. Unset means **on unless `ENV` is `prod` or `production`** - see [Trap 8](#trap-8-docs_enabled-defaults-off-in-production-but-not-in-staging). |

The env example sets `TUNNELGATE_ENV=production`, so on a normal install the Swagger UI and the
OpenAPI document return 404 to unauthenticated callers. That is the intent: they advertise every
route and every schema.

## Derived values

`Settings` also exposes properties. They are **read-only derivations**, not knobs - there is no
environment variable for any of them, and setting one is impossible. They exist so that the
renderers, the API and the launch hand-off cannot drift apart about the same decision.

| Property | Value | Why it exists |
|---|---|---|
| `is_sqlite` | `db_url` starts with `sqlite` | Gates SQLite-only handling, e.g. skipping the in-memory database in maintenance commands. |
| `docs_visible` | `docs_enabled` if set, else `env` not in `prod`/`production` | One place decides the docs question; `create_app` reads only this. |
| `host_suffix` | `subdomain_suffix` or `panel_host` | A deployment only has to name the panel host once; router hosts and the console host derive from it. |
| `route_mode_normalized` | `path` or `subdomain` | Reduces `route_mode` to the two values the renderers understand: trimmed, lowercased, unknown falls back to `subdomain`. |
| `path_routing` | `route_mode_normalized == "path"` | The boolean every renderer branches on. |
| `gateway` | `gateway_host`, else `gate.<host_suffix>` | The host routers are published on in path mode. Defaults to a `gate.` subdomain so one DNS name suffices. |
| `gateway_merged` | path mode **and** `gateway` equals `panel_host` (case- and dot-insensitive on both sides) | Selects between the two path layouts, which are structurally different files - see [Trap 7](#trap-7-gateway_host--panel_host-silently-selects-the-merged-layout). |
| `web_dist` | `static_dir` or `<repo>/web/dist` | Where the SPA is, so the static mount and doctor agree. |
| `router_prefix(slug)` | `/<slug>` | The path a router owns in path mode. A static method, so a router location is computed one way only. |
| `router_url(slug)` | the router's public URL | Delegated to `app/services/proxy.py`, because the scheme depends on `PUBLIC_URL` and the merged layout's port; two copies of that decision is how a panel ends up advertising `https` on an install that answers `http`. |
| `panel_listen_address` | `panel_bind_address`, else `bind_address`, else `127.0.0.1` | What the launcher was supposed to hand uvicorn. Doctor compares it with the setting, and the fallback chain is written once instead of in three launchers. |
| `tunnel_listen_address` | `tunnel_bind_address`, else `bind_address`, else `127.0.0.1` | The address sshd binds, that every `permitlisten=` grants and that every generated vhost proxies to. Every renderer reads this, never the raw field and never a router row - so a change applies to all routers at once. |
| `proxy_trust_entries` | `trusted_proxies`, plus `panel_listen_address` when that is neither loopback nor a wildcard (brackets stripped) | Peers whose `X-Forwarded-For` is believed. A proxy on this host dialling a non-loopback panel address connects *from* that address, so the configured list alone would stop matching and every client would collapse into one - see [Trap 12](#trap-12-a-non-loopback-panel-address-takes-the-client-address-away). uvicorn's `--forwarded-allow-ips` is a separate list the launcher must widen to match. |
| `tunnel_dial_address` | `tunnel_listen_address`, with `0.0.0.0`/`::` folded back to `127.0.0.1` | What the health check dials. A wildcard is a bind address, not a destination. |
| `ssh_dial_host` | `ssh_host` when that is not loopback, else the hostname of `public_url`, else `ssh_host` unchanged | What a **router** is told to dial, which is not the same question as where doctor looks. A loopback `ssh_host` baked into an install command makes the router dial its own sshd and refuse with `HOST KEY MISMATCH` — see [Trap 13](#trap-13-a-loopback-ssh-host-points-every-router-at-itself). |
| `console_bind_address` | `127.0.0.1` | Always loopback; fixed rather than configurable. |
| `console_ttl_seconds` | `900` | TTL for the router-side single-use console registration, deliberately independent of the install-token TTL. |

`router_prefix` and `router_url` take a slug, so they are methods rather than properties. Everything
else in the table is a `@property`.

## Router slugs: `SLUG_RE` and `RESERVED_SLUGS`

A slug is the router's identity in DNS and in the path namespace, so it is constrained in one place
(`app/config.py`) and validated in one place (`app/schemas.py`, plus a check on create in
`app/api/routers.py`).

```python
SLUG_RE = r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$"
```

In words: 1 to 40 characters, lower-case ASCII letters, digits and single internal hyphens; it
starts and ends alphanumeric, so no leading or trailing hyphen and no leading digit hyphen
confusion. No dots (it is a DNS label), no underscores, no upper case, no spaces. Input is stripped
and lower-cased before it is checked, so `Lab-Router` is accepted as `lab-router`.

`RESERVED_SLUGS` is a frozen set of ten names that may never be handed to a router:

```
__tg  access  api  assets  audit  automations  hosts  login  routers  settings
```

The reason is path routing. In **subdomain** mode a slug is a DNS label and any valid label works -
nothing collides. In **path** mode, and especially in the merged layout where the gateway is the
panel's own host, a slug is also the **first path segment on the panel host**, and the panel
already owns several of those. The collision is not cosmetic, and what happens depends on the
name:

* **`api` and `assets`** - the panel vhost already declares `location /api/` and `location /assets/`.
  A router published there produces a duplicate location and `nginx -t` rejects the **whole**
  config: the panel can no longer render routes at all until the router is renamed, which in path
  mode may be unfixable from the UI.
* **`login`, `hosts`, `routers`, `audit`, `settings`, `automations`, `access`** - the config parses
  and the router silently **shadows** the panel page. `login` is the expensive one: `/login` 308s to
  `/login/`, the router location answers 401, and the bounce returns to `/login?router=login` - an
  unbreakable loop that locks the operator out of the panel entirely, so the router cannot even be
  renamed through the UI.
* **`__tg`** - the internal gate namespace (`/__tg/enter`, `/__tg/auth`). A router there would
  collide with the hand-off itself.

Refusing these costs an operator a different name; the alternative is a locked-out panel. They are
rejected **at creation in both modes** on purpose: a deployment can switch to path mode later, and
a slug never changes once it is baked into DNS and into an installed agent's configuration.

**Picking a safe slug:** use lower-case letters, digits and hyphens, describe the site
(`lab-router`, `branch-berlin-1`), do not use a name from the list above, and remember that it
becomes a DNS label in subdomain mode and a URL path in path mode - so it should read acceptably
in both. A panel upgraded from an older build may already own a reserved slug; `app.cli doctor`
reports that under "slug namespace" in path mode, because only path mode renders the colliding
locations.

## Traps

Each of these has cost someone a deployment. They are ordered roughly by how long the symptom
takes to diagnose.

### Trap 1: `X-Forwarded-Proto` is used by the panel, not just uvicorn

Some older documentation says `TUNNELGATE_TRUST_FORWARDED_PROTO` is "declared for symmetry and
unused by the app". That is false. `app/forwarded.py:132` defines `request_scheme()`, which reads
`settings.trust_forwarded_proto` and, when the peer is a trusted proxy, returns the scheme from
`X-Forwarded-Proto`. `tests/test_forwarded.py:177` covers the flag-off path. Its consumer is the
`Secure` flag on the session cookie: a panel behind a TLS terminator marks the cookie `Secure`
because the request says so, not because the operator remembered `TUNNELGATE_COOKIE_SECURE`.

The transport-level part is separate: uvicorn runs with `--proxy-headers --forwarded-allow-ips
127.0.0.1` (`deploy/systemd/tunnelgate.service:13`, `deploy/docker/entrypoint.sh:37-38`), which is
what makes the *scheme uvicorn saw* correct in the first place. The two are independent, and the
panel-side flag also applies to untrusted peers only by refusing to believe them: an untrusted
client cannot upgrade its own request.

### Trap 2: `TRUSTED_PROXIES` is JSON, and the comma form refuses to boot

The field is `list[str]`, so pydantic-settings parses it as **JSON**:

```bash
TUNNELGATE_TRUSTED_PROXIES='["127.0.0.1", "::1"]'   # correct
TUNNELGATE_TRUSTED_PROXIES='["10.0.0.0/8"]'         # CIDRs work too
TUNNELGATE_TRUSTED_PROXIES=127.0.0.1,::1            # SettingsError, panel does not start
```

The failure is at startup with a message about "error parsing value for field
trusted_proxies", so it is at least loud. Note the quoting: in a shell assignment the outer
single quotes are required; in an `EnvironmentFile=` they are not needed, which is why the env
example writes the value bare.

The default is loopback, which means "a proxy on this host works out of the box, a proxy anywhere
else must be named". A proxy on another host that is not listed has its `X-Forwarded-For` ignored,
so every client address in the audit log is the proxy's. That is a correctness problem, not a
security one - the direction of the failure is safe.

### Trap 3: a `route_mode` typo silently falls back to subdomain

`route_mode_normalized` accepts only `subdomain` (case-insensitively, trimmed) and `path`; anything
else, including an empty string, becomes `subdomain`. This is deliberate - a typo must not stop the
panel from booting - but the panel therefore renders subdomain vhosts while the operator believes
path mode is on, and the symptom is every router 404ing on a host that does not resolve.

`app.cli doctor` catches it: it compares the raw `route_mode` against the two accepted values and
warns "TUNNELGATE_ROUTE_MODE=... is not 'subdomain' or 'path'". If routers are unreachable after a
configuration change, run doctor before debugging DNS.

### Trap 4: `COOKIE_SECURE` forcing it on breaks plain-HTTP deployments

`true` forces the `Secure` flag unconditionally. `true` on a LAN deployment reached over
`http://` makes browsers drop the cookie, and the symptom is that login appears to succeed and
then bounces straight back to the login page - with no error anywhere, because from the server's
point of view it did answer correctly.

Leave it `false` and let the request scheme decide: the cookie is marked `Secure` whenever the
request arrived over HTTPS from a trusted proxy. Set it `true` only when the panel is **never**
reachable over plain HTTP. Doctor warns when it is `false` in production, which is informative
rather than a demand.

### Trap 5: `COOKIE_DOMAIN` hands the session to every router

Unset, the session cookie is **host-only**: `panel.example.com` sets it and the browser never sends
it to `lab.panel.example.com` or `console.panel.example.com`. That is the posture everything else
assumes.

Setting a domain sends `tg_session` to **every name under the domain**, including every router's LuCI.
The blast radius inverts: the operator's panel session travels to a device whose only job is to be a
cheap, internet-exposed router, and anyone who compromises one router gets a live panel session, not
just that router. The panel does strip `Cookie` on the router hop in both drivers
(`app/services/proxy.py:440`, `:661`), which keeps the cookie off the router's *server* - but the
browser has still attached it to the router's origin, and that is the part a generated vhost cannot
fix.

Router access does not need it: the launch ticket and the per-router cookie exist precisely so the
session cookie does not have to travel. Doctor warns on any value under "cookie scope".

### Trap 6: `AUTHORIZED_KEYS_MODE` is a decimal int holding an octal value

The field is an `int` with default `0o600` = **384 decimal**. The environment only ever gives
pydantic a decimal string, and `0o600` is not accepted:

```bash
TUNNELGATE_AUTHORIZED_KEYS_MODE=384   # correct: 384 decimal == 0o600
TUNNELGATE_AUTHORIZED_KEYS_MODE=0o600 # ValidationError: not a valid integer
TUNNELGATE_AUTHORIZED_KEYS_MODE=600   # accepted, and means 0o1130 - wrong file mode
```

The dangerous case is the last one: `600` parses fine and `chmod` sets an odd mode that sshd may
reject under `StrictModes`, after which no router can authenticate. If you must set this, compute
the decimal value (`printf '%d' 0o600`) rather than typing the octal digits.

### Trap 7: `GATEWAY_HOST == PANEL_HOST` silently selects the merged layout

There is no flag for the path-mode layout; it is decided by comparing the two names, case- and
trailing-dot-insensitively. Equal selects the **merged** layout, which is a structurally different
file: locations only, included *inside* the panel `server` block, sharing the panel's origin. Not
equal keeps the **separate** layout: a complete `server{}` block plus the upgrade map, included
from the nginx *http* context.

Two consequences. Getting the include context wrong is caught loudly - nginx refuses the config
outright rather than serving something wrong, and doctor's "routes include" check runs `nginx -t`
and names the context the current layout wants. The security consequence is quiet: in merged mode a
path is not an origin boundary, so a hostile router page runs JavaScript in the panel's origin and
can act as the signed-in operator. It is supported, but it is a trade - see [`SECURITY.md`](SECURITY.md) §6.1.
Keep the gateway on its own name whenever DNS and certificates allow it.

Also remember that `gateway_host` must be a **DNS name**, not an IP: a public CA cannot issue a
certificate for a bare address. Doctor fails an IP, an empty value and a dotless name under "router
hostnames".

### Trap 8: `docs_enabled` defaults off in production, but not in staging

`docs_visible` is `false` only when `ENV` is exactly `prod` or `production` (trimmed and
lower-cased). `staging`, `prod-eu` and an unset value all leave the Swagger UI and the OpenAPI
document **on**. If a deployment is internet-facing but does not call itself production, set
`TUNNELGATE_DOCS_ENABLED=false` explicitly.

### Trap 9: `TRUSTED_PROXIES` and `FORWARDED_ALLOW_HOPS` disagree

These two must describe the same topology. `TRUSTED_PROXIES` says *who* may assert a client
address; `FORWARDED_ALLOW_HOPS` says *how far from the right* to read in the chain. Trust loopback
but have Cloudflare in front of nginx, and with the default `1` you will read Cloudflare's address
instead of the client's. Trust a proxy you do not actually run, and a client can forge its own
address. Set hops to the number of proxies **you** operate.

### Trap 10: `PROXY_RELOAD_COMMAND` under a hardened unit fails forever

The systemd unit runs with `NoNewPrivileges=yes`, so the panel cannot `sudo` to reload a root-owned
nginx. A reload command there fails on every route change, silently from the UI's point of view
except for `reload_pending` in `/api/v1/stats`. Leave it empty and use the
`tunnelgate-nginx-reload.path` unit, which runs as root and validates with `nginx -t` first. The
same applies to compose, where the nginx service watches the file.

Two further things about the reload command itself changed with the shell removal: the panel runs
it as argv (no `/bin/sh`), so a value like `nginx -t && nginx -s reload` no longer chains two
commands - doctor warns about the uninterpreted shell syntax - and a missing executable is
reported as a failed reload rather than a shell exit code. The shipped systemd path unit keeps
its own shell wrapper, which is where validation-before-reload belongs.

### Trap 11: a non-loopback tunnel address silently stays on loopback

Setting `TUNNELGATE_TUNNEL_BIND_ADDRESS` to a LAN address is half a change, and the half that is
missing has no error message. sshd's `GatewayPorts no` - the value the shipped drop-in sets -
**discards** a `permitlisten=` address that is not loopback and binds `127.0.0.1` instead. The
authorized_keys line is still valid, the router still authenticates, the tunnel still comes up, and
`ss -ltn` still shows the listener - on `127.0.0.1`. Nothing reports that the address you set was
dropped, and the only way to notice is to look at where the listener actually landed.

The address takes effect only when sshd runs `GatewayPorts clientspecified`. That value binds
exactly the address the key line was granted and still refuses any other address the client asks
for, so it does not widen what a router may do - it makes `permitlisten=` mean what it says. Both
halves are required:

```bash
# 1. sshd must honour the permitlisten address
sed -i 's/^GatewayPorts no/GatewayPorts clientspecified/' /etc/ssh/sshd_config.d/tunnelgate.conf
sshd -t && systemctl reload ssh

# 2. the environment must name the address
TUNNELGATE_TUNNEL_BIND_ADDRESS=10.20.30.41
```

Two more things follow from the same change. First, the ports become reachable on that interface,
so a firewall rule that this document otherwise tells you is never needed becomes required: allow
the tunnel pool from the networks that should reach the routers, and drop it from everywhere else.
Moving the address without the rule publishes every router's LuCI on that network. Second, the
value has to be a bare address and is validated at startup: a URL and a path are refused outright,
a value containing `:` must parse as an IPv6 literal, and anything else must look like a host name.
An `address:port` pair fails, because a half-parsed address is worse than a rejected one - the
port here belongs to the router's pool, not to the setting.

An IPv6 literal is written bare in the environment and is bracketed when it is rendered:
`TUNNELGATE_TUNNEL_BIND_ADDRESS=fd00::41` becomes `permitlisten="[fd00::41]:20001"`. A
`permitlisten="fd00::41:20001"` is not parseable, and sshd rejects the **entire key line** with
`bad key options` - so not just that listener but every router fails, and the only symptom on the
router is `Permission denied (publickey)`. The app brackets the address for you; do not write the
brackets in the environment, where they are unwrapped anyway.

The panel side needs no migration: the address in force is the setting alone, and
`services/keys.py`, the bootstrap exchange and the vhost renderer all read
`tunnel_listen_address` directly. Rows created before the setting existed carry
`127.0.0.1` in `Router.bind_address`, and that column is a record, not an input, so it changes
nothing and cannot pin a router to the old address. That column is also not client-editable -
`RouterUpdate` accepts `name`, `group_name`, `notes` and `http_port` only - so it cannot express a
per-router override; honouring it would be exactly the bug that made the setting a no-op on an
upgraded database.

Moving the setting on a live fleet is still not a single edit, because the router holds the other
half. The installer writes the address the exchange returned into the router's UCI
(`option bind_address`) and the agent asks for exactly that on every `-R`; a heartbeat does not
update it. Meanwhile `authorized_keys` is rendered for all routers at once, and it is rewritten
whenever any exchange or revoke happens - a new router, a `rotate-key`, a deletion. So the first
such event after the change rewrites every grant to the new address while every installed agent
still requests the old one, sshd refuses the mismatch, and `remote port forwarding failed`
appears on routers that were working a minute earlier. Treat this as an install-time decision: set
it before the fleet is installed, or move routers in batches by installing them again with a fresh
token (`rotate-key` hands out a new install command), which rewrites the grant, the vhost and the
agent's `-R` together. To find the routers still on the old address, ask doctor: with a
non-loopback tunnel address it lists them under "installed routers" by slug, and that list is the
work queue - the panel cannot see what a router is actually sending, only what it was last handed.

Setting the address to a wildcard - `0.0.0.0` or `::` - is a different move, not a bigger version
of the same one. sshd binds every interface, and the panel then folds the value back to
`127.0.0.1` for its own health dial (`tunnel_dial_address`), because a wildcard is something to
bind, not something to dial. It also widens the listeners as far as they can go, which is what
the firewall rule then has to compensate for.

`app.cli doctor` reports all of this. Under "tunnel listener" it reads the effective
`GatewayPorts` value from `sshd -T` and compares it with the setting: a non-loopback address that
sshd will discard is a failure naming both halves to fix, and an address sshd will honour is an
`OK` followed by a "tunnel firewall" warning that the port range is reachable there. It then
continues into "installed routers", which lists by slug the routers that were handed a different
address than the one now in force - the work queue for the previous paragraph.

### Trap 12: a non-loopback panel address takes the client address away

The panel has two ways of being reached and they disagree about who the client is. On the
default install nginx dials `127.0.0.1:8080`, so the socket peer is loopback - trusted - and
`X-Forwarded-For` is believed. Move the panel off loopback with
`TUNNELGATE_PANEL_BIND_ADDRESS` and a proxy **on the same host** dialling that address
connects *from* that address: the kernel sources a local connection from the address being
dialled, so the peer is now, say, `10.20.30.41`, not `127.0.0.1`. Measured on this box with
a real uvicorn behind a real proxy; it is not a guess.

Both trust lists then stop matching, and neither says a word:

- **the app** - `TUNNELGATE_TRUSTED_PROXIES` (default `127.0.0.1,::1`) no longer contains
  the peer, so `app/forwarded.py` returns the socket peer and ignores the header. Every
  audit row records the panel's own address, and the login rate limiter serves **one bucket
  for the whole internet** - one attacker can lock out every operator, and nobody can be
  identified from the log.
- **uvicorn** - `--forwarded-allow-ips` is a second, independent list read by
  `ProxyHeadersMiddleware` before the app ever sees the request. Even with the app fixed,
  leaving this flag at its loopback default discards the header in the ASGI scope.

The app half needs no action: `Settings.proxy_trust_entries` adds the panel's own listen
address to the configured list automatically, and deliberately does not trust the wildcard
(`0.0.0.0`/`::` is not a peer) or a loopback spelling. The uvicorn half is the launcher's,
and both shipped launchers derive it from the same address:

```bash
# deploy/systemd/tunnelgate.service, inside the /bin/sh body
ADDR="${TUNNELGATE_PANEL_BIND_ADDRESS:-${TUNNELGATE_BIND_ADDRESS:-127.0.0.1}}"
TRUSTED="127.0.0.1,::1"
case "$ADDR" in
    "127.0.0.1" | "::1" | "0.0.0.0" | "::" | "") ;;
    *) TRUSTED="127.0.0.1,::1,$(printf %s "$ADDR" | tr -d '[]')" ;;
esac
exec ... uvicorn app.main:app --host "..." --proxy-headers --forwarded-allow-ips "$TRUSTED" --ws-per-message-deflate False
```

The brackets are stripped because uvicorn splits the flag on commas and matches addresses
textually: a `[::1]` entry never matches the `::1` it compares against.

So the trap is only reachable with a hand-written command line, which is exactly where nothing
else would tell you. `app.cli doctor` reports it under **proxy trust**: `OK` and one line when
the panel is on loopback, a **warning** naming the address when it is not - including the
wildcard, which is not loopback - with a fix that says to widen
`--forwarded-allow-ips` to match or, if no proxy sits in front of the panel at all, to close
the port instead. Trusting the panel's own address is safe in the direction that matters: a
remote client cannot make its source address be the panel's, so it cannot borrow the entry.

## Trap 13: a loopback `ssh_host` points every router at itself

The documented install shape sets `TUNNELGATE_SSH_HOST=127.0.0.1`, because sshd and the panel
share a host. That value is correct for doctor, which connects to it from this machine, and it
is wrong for the install command, which is run on a customer network where `127.0.0.1` is the
router.

The panel therefore never hands `ssh_host` to a router. `Settings.ssh_dial_host` resolves the
address separately:

* a non-loopback `ssh_host` is used as it is — naming a separate SSH front end is legitimate;
* a loopback or wildcard `ssh_host` falls through to the hostname in `TUNNELGATE_PUBLIC_URL`,
  which is an address the operator has already published;
* if there is no public origin either, the loopback value comes back unchanged and doctor
  reports it as a warning rather than the panel issuing a command that cannot work.

**The symptom is not an error message.** A router told to dial `127.0.0.1:22` reaches its own
dropbear, which answers with its own host key, and the installer refuses:

```text
[tunnelgate] error: HOST KEY MISMATCH for 127.0.0.1:22: the host answered, but no key it
offered has fingerprint SHA256:t0B6mHRlnWwDPvuILOCqPq+BP+tH99Fday8SRXj2AXk. Refusing to continue
```

That reads as a machine in the middle, and it is the install-time equivalent of a MITM alert —
the most alarming possible wording for a configuration typo. Note what the message does *not*
say: the fingerprint it lists is the panel's real key, and the router is comparing it against
its own.

**The fallback is a name, so the name must carry port 22.** Falling through to
`TUNNELGATE_PUBLIC_URL` answers "which name do routers already use", not "does SSH answer there".
A panel behind a proxy that only forwards 443 gets a public name whose port 22 is closed - the
install then fails at the tunnel step instead of the host-key pin, which is a better error but
still an error. So:

1. Set `TUNNELGATE_PUBLIC_URL` to the panel's public origin **when port 22 is reachable at that
   name**. Nothing else is needed; the install command picks the hostname up automatically.
2. Otherwise set `TUNNELGATE_SSH_HOST` **and** `TUNNELGATE_SSH_PORT` to an endpoint routers can
   reach. On a LAN-only fleet that is the panel's LAN address on port 22, and it is the correct
   answer even though it looks less tidy than the public name: routers on 192.168.50.0/24 dial
   `192.168.50.10:22`, not a name that resolves to an edge where nothing listens on 22. When the
   only public port is a proxy's 443 or a forwarded port like 9445, both values name that
   public endpoint: `TUNNELGATE_SSH_HOST=gate.example.com` and `TUNNELGATE_SSH_PORT=9445`, plus
   a TCP stream/forward on the edge from 9445 to the panel's sshd port (quick-install and
   setup-server's `--ssh-port` writes the sshd listener for it, but neither opens it in ufw or
   configures the edge - that stays yours).

   The **port is never inherited from the scheme or the proxy**: a 443 that terminates TLS in a
   web proxy is not an SSH listener, so a panel behind such a proxy needs a separate forwarded
   port (or a stream/SNI passthrough at the edge), not `SSH_PORT=443` pointed at the web proxy.
   The panel's own `ssh_dial_host` only falls back on the *host*; if `ssh_host` is loopback it
   uses the public hostname and whatever `TUNNELGATE_SSH_PORT` says.
3. If neither is possible, fix the install command by hand — but a router dialling loopback
   never works, so this is a stopgap.

Doctor probes the resolved address and downgrades the `OK` to a warning when it does not answer
from the panel. A panel behind NAT usually cannot reach its own public name (hairpinning), so
that warning is phrased as uncertainty rather than a verdict - check from outside the network
before acting on it.

## Checking a deployment

`app.cli doctor` validates this whole surface - data dir, database, `authorized_keys` path and
mode, sshd reachability, both port pools, the listen-address split, the routers still on an old
tunnel address, nginx and its modules, the route include and its context, the reload command, the
cookie flags, the public origin, the slug namespace, the version and the secret key. It exits
non-zero on a blocking problem and prints the fix. Run it after any change to this file, before
looking anywhere else.

```bash
sudo -u tunnelgate /opt/tunnelgate/.venv/bin/python -m app.cli doctor
```

The CLI's other configuration-aware commands are covered in `CLI.md`.

## Related documents

* [`INSTALL_SERVER.md`](INSTALL_SERVER.md) - the install walk-through and the env-file skeleton.
* [`INSTALL_ROUTER.md`](INSTALL_ROUTER.md) - what the router side reads.
* [`OPERATIONS.md`](OPERATIONS.md) - day-2 behaviour, moving the panel, backups, diagnosis.
* [`SECURITY.md`](SECURITY.md) - cookie scope, proxy trust, path-mode origins, console key handling.
* [`ARCHITECTURE.md`](ARCHITECTURE.md) - how the pieces fit together.
* [`API.md`](API.md) - the agent-endpoint settings routes and their audit events.
* [`deploy/env/tunnelgate.env.example`](../deploy/env/tunnelgate.env.example) - the annotated skeleton.
