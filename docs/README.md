<div align="center">

# TunnelGate

### Your routers dial out. You open them in a browser.

Centralised, authenticated access to the LuCI web UI **and** a shell on an OpenWrt fleet over SSH
reverse tunnels - no inbound port, no public IP and no VPN client on any router.

<a href="#quick-start"><img alt="Quick start" src="https://img.shields.io/badge/QUICK_START-ONE_COMMAND-22C55E?style=for-the-badge&labelColor=111827"></a>
<a href="#how-it-works"><img alt="Reverse tunnels" src="https://img.shields.io/badge/SSH-REVERSE_TUNNEL-7C3AED?style=for-the-badge&labelColor=111827"></a>
<a href="SECURITY.md"><img alt="Security model" src="https://img.shields.io/badge/SECURITY-THREAT_MODEL-00A3E0?style=for-the-badge&labelColor=111827"></a>
<a href="INDEX.md"><img alt="Documentation" src="https://img.shields.io/badge/DOCS-READ_THE_MAP-F97316?style=for-the-badge&labelColor=111827"></a>

<br>

<img alt="Release" src="https://img.shields.io/github/v/release/Ghost-in-the-dark/tunnelgate?style=flat-square&color=blue&label=release">
<img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Ghost-in-the-dark/tunnelgate/ci.yml?style=flat-square&label=ci">
<img alt="Python" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white">
<img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white">
<img alt="React" src="https://img.shields.io/badge/React%20%2B%20TypeScript-61DAFB?style=flat-square&logo=react&logoColor=111111">
<img alt="nginx" src="https://img.shields.io/badge/nginx-gateway-009639?style=flat-square&logo=nginx&logoColor=white">
<img alt="OpenWrt" src="https://img.shields.io/badge/OpenWrt-19.07%20%E2%86%92%2024.10-00A3E0?style=flat-square&logo=openwrt&logoColor=white">
<img alt="License" src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square">

</div>

---

## The problem

An OpenWrt fleet lives behind CGNAT, a dynamic IPv4 address or a carrier firewall, so
`http://192.168.1.1` is unreachable from outside. Port-forwarding LuCI is the usual shortcut and it
is both fragile and wrong: it publishes the admin UI of every router to the internet, which is
exactly the scanner traffic that hunts for it.

The classic fix is a reverse SSH tunnel. Doing it *by hand* for 100 routers means hand-managing
keys, ports and `authorized_keys` lines. Doing it *safely* also requires that a compromised router
cannot pivot into the VPS, that a leaked install command cannot be replayed, and that the operator
can prove who opened which router's UI and when. TunnelGate automates all of it.

---

## How it works

```
    router (behind NAT, no public IP)                        VPS (public IP)
  ┌────────────────────────────────────┐       ┌──────────────────────────────────────────┐
  │ ssh -R 127.0.0.1:20001:localhost:80│──────▶│ sshd  ──▶ 127.0.0.1:20001  (LuCI)        │
  │ ssh -R 127.0.0.1:25001:localhost:22│──────▶│        ──▶ 127.0.0.1:25001  (console)    │
  │ procd keeps it alive, retries      │       │ nginx ──▶ auth_request ──▶ proxy_pass    │
  └────────────────────────────────────┘       │ panel ──▶ FastAPI + SQLite + React SPA   │
                                               └──────────────────────────────────────────┘
```

**1. The router dials out.** Nothing on the router has to be reachable. The agent asks sshd for two
forward-only listeners: one feeding the router's own `127.0.0.1:80` (LuCI) and one feeding its
`127.0.0.1:22` (the console).

**2. The key can do one thing.** It carries `permitlisten="127.0.0.1:<port>"` for exactly those two
ports - the address is a setting, `127.0.0.1` on every default install - plus
`no-pty,command="/bin/false",no-agent-forwarding`. There is no shell in it and no `-L`,
and a second sshd `Match` block enforces the same limits server-side. The private half exists only
inside the exchange response and is never stored. (The obvious `restrict` prefix **breaks**
`permitlisten` - see [SECURITY.md §3](SECURITY.md).)

**3. The panel gates every request.** nginx runs `auth_request /__tg/auth` before proxying a byte of
LuCI, and injects the router id itself, so a user cannot point their session at another router by
editing a URL. The panel never proxies LuCI traffic: a 30 MB firmware upload goes straight through
nginx, not through Python.

**4. Online means reachable.** A listener alone is not enough - the monitor also fetches LuCI over
the tunnel. Status is `pending → awaiting → online → offline`, driven by observed sockets and a
health check, not by a database flag an operator sets.

**5. The console inverts the direction.** The panel holds a sealed ed25519 key and logs into the
router's dropbear over the second reverse forward; the router only ever holds the public half,
delivered by heartbeat and revocable by rotation.

---

## Screenshots

<table align="center">
<tr>
<td align="center" width="50%">
<a href="screenshots/hosts.png"><img src="screenshots/hosts.png" alt="Router list with live status, group membership and per-router actions" width="100%"></a>
<br><b>Fleet list</b><br>
<sub>Live status from observed sockets plus a LuCI health check - not a flag.</sub>
</td>
<td align="center" width="50%">
<a href="screenshots/router-detail.png"><img src="screenshots/router-detail.png" alt="A single router: tunnel port, key state, Open LuCI and Console actions" width="100%"></a>
<br><b>One router</b><br>
<sub>Tunnel port, key state, status history, and the two doors in.</sub>
</td>
</tr>
</table>

<table align="center">
<tr>
<td align="center" width="50%">
<a href="screenshots/wizard.png"><img src="screenshots/wizard.png" alt="New router wizard showing the generated one-line install command" width="100%"></a>
<br><b>Onboarding</b><br>
<sub>Three steps to a single-use install command that works on a stock image.</sub>
</td>
<td align="center" width="50%">
<a href="screenshots/console.png"><img src="screenshots/console.png" alt="Browser console into a router over the reverse tunnel" width="100%"></a>
<br><b>Browser console</b><br>
<sub>xterm.js over a WebSocket to a panel-side SSH client, down the same tunnel.</sub>
</td>
</tr>
</table>

<table align="center">
<tr>
<td align="center" width="50%">
<a href="screenshots/audit.png"><img src="screenshots/audit.png" alt="Append-only audit log of every access and mutation" width="100%"></a>
<br><b>Audit</b><br>
<sub>Who opened which router, from which address, and what they changed.</sub>
</td>
<td align="center" width="50%">
<a href="screenshots/users-grants.png"><img src="screenshots/users-grants.png" alt="Per-router grants for a viewer account" width="100%"></a>
<br><b>Per-router grants</b><br>
<sub>A viewer reaches only the routers an admin granted - and nothing else.</sub>
</td>
</tr>
</table>

---

## Features

### Access

| Capability | What it does |
|---|---|
| **LuCI over your own domain** | `https://<slug>.<domain>` per router over TLS, gated by `auth_request`. Subdomain mode is the default and needs no URL rewriting, so nothing in a LuCI app can escape its own host. |
| **One host, many paths** | No wildcard certificate? `TUNNELGATE_ROUTE_MODE=path` publishes every router as `https://<gateway>/<slug>/` on one ordinary certificate - a free dynamic-DNS name is enough. nginx rewrites LuCI's absolute links and scopes each router's cookie to `/<slug>/`. |
| **Separation is a setting you choose** | Router content normally lives on its own name, a different origin from the panel. The merged layout (routers on the panel's own origin) is still possible, but the installer asks first and refuses when it cannot ask, and [SECURITY.md §6.2](SECURITY.md) states what it costs. |
| **No session sharing** | **Open LuCI** hands the browser off through a single-use ticket and lands it on that router's host with a short-lived cookie scoped to that host alone. The panel session never leaves the panel origin, and `TUNNELGATE_COOKIE_DOMAIN` is never needed. |

### Onboarding and lifecycle

| Capability | What it does |
|---|---|
| **One-line, single-use install** | Each command carries a 15-minute token and nothing else - no key, no port, no secret. The key is minted when the router exchanges the token, so a leaked command is worth one attempt, once. |
| **Works on a stock image** | No `curl` on OpenWrt? The command probes for `curl`/`wget`, fetches to a file and checks it before running it. The installer then bootstraps anything the exchange and the forever-heartbeat need, including a missing `libustream` on 19.07. The one fetch it cannot rescue is the download of itself - [INSTALL_ROUTER.md §8](INSTALL_ROUTER.md) covers that row. |
| **Rotation and deletion revoke immediately** | Rotating a key rewrites `authorized_keys` and reloads sshd; deleting a router closes its live sessions. |
| **Agent endpoint from the UI** | Move the panel to a new name without reinstalling a router: new install commands use the new endpoint at once, and installed routers are re-pointed over the heartbeat. |

### Console and control

| Capability | What it does |
|---|---|
| **Browser console into any router** | xterm.js over a WebSocket to a panel-side SSH client that travels down the same reverse tunnel. The router needs no inbound port for it either. |
| **Console on a phone** | A key bar under the terminal supplies what a touch keyboard lacks: sticky Ctrl/Alt, Esc, Tab, arrows, Home/End, PgUp/PgDn, Enter, Backspace and common Ctrl shortcuts. The panel's navigation becomes a bottom bar below 768 px and the terminal uses the full viewport height. |
| **The console host key is pinned** | The agent reports the router's dropbear host-key fingerprint over the authenticated heartbeat and the panel pins it before the first console open; until then the console is refused as `host_key_unverified`. Every handshake must match the pin: a replaced or reflashed device is refused with a message naming the remedy instead of silently accepting a new key. An admin clears the pin explicitly, after verifying the device out of band, and the next heartbeat re-pins it. |
| **Force-close a session** | Any live console can be terminated from the UI, with the reason recorded in the audit log. |

### Security and operations

| Capability | What it does |
|---|---|
| **Roles with per-router grants** | `admin` and `operator` reach every router; a `viewer` reaches only the routers granted to them - enforced identically at the proxy gate, the API, the launch hand-off, the console and the counters. |
| **CSRF that does not travel in a body** | The token is a cookie plus a header, both compared in constant time against the session row, so no API response hands it to a same-origin reader. |
| **MFA that is required to sign in** | Every account uses an authenticator app (TOTP), passkeys (WebAuthn) or both, enrolled under Settings → Account or in the login flow itself. Password alone never opens a session: it returns a challenge, and an account with no factor is walked through TOTP enrolment (first code verified) before the session is written; recovery codes cover a lost device. The login page also offers sign-in with only a username and a passkey. |
| **Session inventory and sign-out** | Settings → Account lists every live panel session of the account (browser, IP, last seen, signed in), marks the calling one and can sign out any single device or all other devices. `POST /api/auth/remember` rotates the bearer and the CSRF token, so a copied cookie cannot ride a remembered session. |
| **PIN step-up for console and LuCI** | Opening a console or a router's LuCI requires MFA plus a per-user 6-digit PIN (set in Settings → Account, re-asked after `TUNNELGATE_PIN_REUSE_SECONDS`, 60 s by default). The enforcement is shared by the gate, the launch hand-off and `console/start`; browsers are sent to `/pin` to set or enter it. |
| **Login throttling, refused-sign-in summary and a real audit trail** | Append-only, covering every access and mutation, with the actor, the address and the outcome. The Audit page's Failed sign-ins card groups refused password, MFA and PIN attempts by source IP, username and reason over 1 hour, 24 hours or 7 days. |
| **Release check, in the panel** | The panel asks the GitHub releases API once every six hours whether a newer TunnelGate exists and shows a dismissible notice in the shell plus an Updates card in Settings -> Panel with the release link. `TUNNELGATE_CHECK_FOR_UPDATES=0` turns the outbound lookup off for air-gapped panels; it never installs anything by itself. |
| **Forwarded headers only from where you say** | `X-Forwarded-For` is believed only from `TUNNELGATE_TRUSTED_PROXIES` and read from the right, so rate limits and audit addresses cannot be forged by a header. When another proxy sits in front of this host's nginx (NPMplus, nginx-proxy-manager, ...), `--edge-proxy` makes nginx resolve the real client with `http_realip_module` first, so `client_ip` and the audit log record the client instead of the edge. |
| **Two addresses per router** | `lan_ip` is the LAN address the router reports for itself (LAN `br-lan`, e.g. `192.168.50.150`); `client_ip` is the source address the panel observed. The router list and detail page show both, and the LAN IP is never used for routing or security decisions. |
| **Your stack, not ours** | nginx **or** Caddy as the proxy driver, SQLite **or** PostgreSQL, Docker Compose **or** systemd. |

---

## Quick start

### The panel

If your own reverse proxy terminates TLS, one command installs everything up to that point - no
certificate, no ACME client, no DNS change:

```bash
curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/quick-install.sh \
  | sudo sh -s -- --host panel.example.com --gateway-host gate.example.com
```

It asks one question (which account the panel service runs as) and serves plain HTTP on one port;
you point your proxy at it. `--gateway-host` gives routers their own name, so a compromised router
page cannot act as the operator - it costs one ordinary DNS record and one extra name on the
certificate you already have, **not** a wildcard. With only one name available,
`--allow-shared-origin` accepts routers on the panel's origin instead; read
[SECURITY.md §6.2](SECURITY.md) before choosing that. Add `--edge-proxy 192.0.2.10` when your
proxy appends the client to `X-Forwarded-For` (the usual case) so the panel records the real
client address rather than the proxy. `--dry-run` prints the plan and changes nothing.

<details>
<summary>Installing on a host that terminates TLS itself</summary>

```bash
curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/setup-server.sh \
  | sudo sh -s -- --host panel.example.com --email you@example.com
```

Packages, the tunnel account, sshd, the venv, the SPA build, systemd units, the nginx vhost and
ufw - full walkthrough in [INSTALL_SERVER.md](INSTALL_SERVER.md). It refuses to invent a wildcard
certificate: you either sign one with DNS-01 (`--skip-cert` leaves that to you) or use path mode.

</details>

<details>
<summary>Docker</summary>

```bash
docker compose up -d          # panel + nginx, see docker-compose.yml
```

</details>

<details>
<summary>Development checkout</summary>

```bash
git clone https://github.com/Ghost-in-the-dark/tunnelgate.git && cd tunnelgate
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
(cd web && npm ci && npm run build)
./scripts/dev.sh                        # init db, seed admin, run on :8080
```

Log in as `admin` / `admin-changeme-now` (the [`scripts/dev.sh`](../scripts/dev.sh) exports;
override them with `TUNNELGATE_ADMIN_PASSWORD`). In development the proxy driver is `none`, so
routers are reachable at `http://127.0.0.1:<tunnel_port>` directly and no nginx is needed to try the
whole flow.

```bash
pytest -q                                   # backend + installer tests
cd web && npm run typecheck && npm run test && npm run build
```

</details>

### A router

UI → **Add router** → choose the OS → copy the command → paste it on the router. The command is
fetched to a file, checked (sentinel, then the SHA-256 pinned in `H`) and only then run, because
an expired token answers an empty body and piping that into `sh` is a silent success.

```sh
TK='<token>'; U='https://panel.example.com/api/v1/routers/install?os=linux'; F=/tmp/tg-install.$$.sh; H='<sha256>'
if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$F" -u "$TK:" "$U"
elif command -v wget >/dev/null 2>&1; then wget -q -O "$F" --user="$TK" --password=x "$U"
else echo 'TunnelGate: neither curl nor wget is installed on this router' >&2; exit 1; fi
grep -q 'TunnelGate router agent installer' "$F" 2>/dev/null || {
  echo "TunnelGate: the panel did not return the installer; mint a fresh install" \
       "command and retry" >&2; rm -f "$F"; exit 1; }
command -v sha256sum >/dev/null 2>&1 || {
  echo "TunnelGate: sha256sum is missing on this router; cannot verify the installer" >&2; rm -f "$F"; exit 1; }
S=$(sha256sum "$F" 2>/dev/null); [ "${S%% *}" = "$H" ] || {
  echo "TunnelGate: the downloaded installer failed its checksum; mint a fresh install" \
       "command and retry" >&2; rm -f "$F"; exit 1; }
sh "$F"
```

Then **Open LuCI** or **Console** from the router list.

### Upgrading an installed panel

```bash
curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/update.sh \
  | sudo sh -s -- --ref v1.11.5-r1
```

Omit `--ref` for the latest release; `--check-only` prints installed versus available and changes
nothing. It backs up the database, env file, `authorized_keys`, routes files and code first, checks
the schema against a *snapshot* (never the live file), rebuilds the SPA, and swaps the code only
once all of that passes - then proves the new version over `/api/v1/health` and rolls back by
itself if it does not come up. Live tunnels stay up throughout: their forwards belong to sshd, not
to the panel.

---

## Repository layout

```
app/                  FastAPI application
  api/                routers grouped by resource (auth, routers, bootstrap, heartbeat, audit,
                      users, meta, gate, console, console_ws, mfa, pin)
  services/           ports, keys, bootstrap, tunnels, monitor, proxy, console, audit, access,
                      mfa, pin
  config.py db.py models.py schemas.py security.py deps.py errors.py main.py cli.py
agent/                OpenWrt installer, procd init script, uninstaller (POSIX sh / dropbear)
deploy/               nginx + Caddy configs, sshd drop-in, systemd units, docker-compose
scripts/              quick-install.sh (behind your own proxy), setup-server.sh (full TLS host),
                      update.sh (in-place upgrade with backup and rollback), dev.sh
web/                  React + TypeScript + Vite SPA (list, wizard, router page, console)
tests/                pytest suite
docs/                 the documents listed below
CHANGELOG.md          what changed in each release, and why
```

## Documentation

[index](INDEX.md) is the map - a routed path for operators, integrators and contributors, plus a
task-to-document table. The short version:

| Document | Read it when |
|---|---|
| [INSTALL_SERVER.md](INSTALL_SERVER.md) | you deploy the VPS side, or run it behind a proxy |
| [INSTALL_ROUTER.md](INSTALL_ROUTER.md) | you install, upgrade or remove the agent on a router |
| [CONFIGURATION.md](CONFIGURATION.md) | you need the meaning, default or failure mode of any `TUNNELGATE_` setting |
| [ARCHITECTURE.md](ARCHITECTURE.md) | you want the design, the sequence diagrams and why the pieces are shaped this way |
| [SECURITY.md](SECURITY.md) | you are reviewing the threat model, the `authorized_keys` line or the console |
| [OPERATIONS.md](OPERATIONS.md) | something is broken, or it is 3 a.m. |
| [API.md](API.md) | you are integrating with the REST API |
| [CLI.md](CLI.md) | you want the exact `app.cli` command and its flags |
| [UI.md](UI.md) | you are working on the SPA |

## Assumptions and deliberate limits

These are decisions, not gaps - each one is written down with its reasoning.

- **A calm TTL, not a long-lived secret, protects onboarding.** If your operators paste install
  commands into chat, the 15-minute window is the mitigation; lower it if you need more.
- **One panel instance.** `authorized_keys` and the nginx route file are files, not a leased
  resource. Run one instance (PostgreSQL does not change this).
- **The console grants root on the router by default.** It is an operator tool, gated by role and
  audited - not a sandbox. A dedicated router user is supported and documented.
- **No migration engine.** SQLite plus additive schema changes; `app.cli check-schema` prints the
  `ALTER TABLE` statements to apply, and the updater refuses to run ahead of the database.
- **TLS, DNS and a wildcard certificate are prerequisites** for subdomain mode (`path` mode needs
  one ordinary certificate, not a wildcard), and TLS is not built in; the panel assumes it is
  reached over HTTPS and sets `Secure` cookies accordingly.
- **LuCI keeps its own users on the router**, but you do not have to type their passwords.
  The router agent mints an rpcd/ubus session and reports its id on every heartbeat; for
  `admin` and `operator` the panel injects that session as LuCI's cookie, so opening a router
  goes straight to its LuCI without a LuCI login. `viewer` accounts and routers whose agent has
  not reported a session keep the normal LuCI password prompt.
- **The trust boundary is a setting, not a guess.** Behind a proxy, forwarded headers are believed
  only from `TUNNELGATE_TRUSTED_PROXIES` (default `127.0.0.1,::1`); `TUNNELGATE_FORWARDED_ALLOW_HOPS`
  says how many proxies of your own are in the path. Leave both alone for a direct-to-nginx setup.

## Known limitations (not implemented, on purpose or by scope)

1. **A panel RCE can decrypt console keys** (they must be unsealed per handshake). Tunnel keys are
   never stored. Mitigate by keeping the panel minimal and ringing it with a network policy.
2. **scrypt parameters** (`n=2^16`, 64 MiB) make a leaked hash costly but are still weaker than Argon2id at equal wall-clock time; verification is bounded (`SCRYPT_MAX_N/R/P`, ~160 MiB) and a weaker stored hash is rehashed on the next successful password or PIN check.
3. **MFA is mandatory for panel sign-in and for protected opens.** TOTP, passkeys and recovery
   codes can be enrolled in Settings, and passkey-only sign-in is available from the login page.
   An account with nothing enrolled cannot get a session: the login flow hands it a TOTP
   enrolment challenge and only verifies its first code before signing it in. Opening a console
   or a router's LuCI additionally requires a per-user 6-digit PIN (set in Settings → Account,
   re-asked after the configured reuse window, 60 s by default). The window is per panel session:
   a second session of the same account asks for the PIN again. WebAuthn needs a secure context
   (HTTPS or localhost).
4. **Per-router access is grant-based, not group-based.** `admin` and `operator` reach every router;
   a `viewer` reaches only the routers an admin grants them
   (`GET/PUT /api/v1/users/{id}/routers`). Groups stay labels. There is no cross-tenant mode: every
   `operator` is trusted with the whole fleet, and in the merged path layout a router page can read
   its neighbours with the operator's session ([SECURITY.md §6.2](SECURITY.md)).
5. **Windows/MacOS router-side script is experimental** - only the POSIX path is tested in CI.
6. **FreeBSD client support is best-effort** (`pkg` + `autossh`) and not covered by tests.
7. **No graceful handing-off of live SSH sessions on panel restart** - consoles drop and the user
   reconnects; tunnels are unaffected (sshd owns them).
8. **`luci.open` audit is throttled** to one row per user/router/minute.
9. **A router grant is per-router, not per-request.** `tg_luci` is a signed, Host-scoped cookie
   (default 1 h, `TUNNELGATE_ROUTER_SESSION_TTL_MINUTES`) and is stateless, so it cannot be revoked
   individually: delete the router or rotate `TUNNELGATE_SECRET_KEY` to invalidate every one of
   them. Panel sign-out does not clear it.
10. **In-flight launch tickets live in process memory** (like console tickets). A panel restart
    mid-hand-off drops them - the operator clicks the link again - and one process per deployment is
    assumed, as everywhere else.
11. **No built-in metrics endpoint** (Prometheus); `/api/v1/stats` is what exists.
12. **The wizard's connection check is polling, not WebSocket** - simpler, and 2 s latency is
    invisible next to a firmware install.
13. **Passwordless LuCI signs in as LuCI's `root` administrator.** When a router agent reports
    an rpcd session, `admin` and `operator` accounts opening that router get its full LuCI admin
    ACLs without entering the router's LuCI password - the panel gate is the only login, and a
    panel operator already has console/root reach. The rpcd session is minted and kept by the
    agent on every heartbeat; if ubus/rpcd is unavailable the gate falls back to the browser's
    own LuCI cookies, so the password prompt returns. `viewer` accounts never get the injected
    session. Agents from 1.1 onward self-update from the panel on their next heartbeat; older
    agents need one installer re-run or key rotation before they join the self-updating fleet.

---

## License

MIT - see [LICENSE](../LICENSE).
