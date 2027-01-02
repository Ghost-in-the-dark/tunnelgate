<div align="center">

# TunnelGate

### Your routers dial out. You open them in a browser.

Centralised, authenticated access to the LuCI web UI **and** a shell on an OpenWrt fleet over SSH
reverse tunnels - no inbound port, no public IP and no VPN client on any router.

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

<a href="docs/screenshots/hosts.png"><img src="docs/screenshots/hosts.png" alt="TunnelGate router list: live status, group membership and per-router actions" width="100%"></a>

<div align="center"><sub><b>Fleet list</b> - status comes from observed sockets plus a LuCI health check, not from a flag.</sub></div>

---

## What it is

An OpenWrt fleet lives behind CGNAT, a dynamic IPv4 address or a carrier firewall, so
`http://192.168.1.1` is unreachable from outside. Port-forwarding LuCI is the usual shortcut, and it
publishes the admin UI of every router to the internet.

TunnelGate turns that around: each router dials **out** over SSH and asks the VPS for two
forward-only listeners - one into its own LuCI, one into its own `sshd`. nginx gates every request
behind a panel login before a byte of LuCI is served, and the panel offers a browser console over
the same tunnel. No port forwarding, no public IP, no VPN client on the router.

```
    router (behind NAT, no public IP)                        VPS (public IP)
  ┌────────────────────────────────────┐       ┌──────────────────────────────────────────┐
  │ ssh -R 127.0.0.1:20001:localhost:80│──────▶│ sshd  ──▶ 127.0.0.1:20001  (LuCI)        │
  │ ssh -R 127.0.0.1:25001:localhost:22│──────▶│        ──▶ 127.0.0.1:25001  (console)    │
  │ procd keeps it alive, retries      │       │ nginx ──▶ auth_request ──▶ proxy_pass    │
  └────────────────────────────────────┘       │ panel ──▶ FastAPI + SQLite + React SPA   │
                                               └──────────────────────────────────────────┘
```

**The key can do one thing.** It carries `permitlisten` for exactly those two ports plus
`no-pty,command="/bin/false"`: no shell, no `-L`, and a second sshd `Match` block enforces the same
limits server-side. **Onboarding is one line** with a single-use 15-minute token that mints the key
on exchange - a leaked command is worth one attempt, once. **The console is pinned**: the router's
SSH host key is verified on every handshake, not trusted on every connection.

---

## Quick start

If your own reverse proxy terminates TLS, one command installs everything up to that point - no
certificate, no ACME client, no DNS change:

```bash
curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/quick-install.sh \
  | sudo sh -s -- --host panel.example.com --gateway-host gate.example.com
```

`--gateway-host` gives routers their own name, so a compromised router page cannot act as the
operator. It costs one ordinary DNS record and one extra name on the certificate you already have -
**not** a wildcard. With only one name available, `--allow-shared-origin` accepts routers on the
panel's origin instead; read [SECURITY.md §6.2](docs/SECURITY.md) before choosing that.

If your proxy sits on another host (NPMplus, nginx-proxy-manager, ...) and appends the client to
`X-Forwarded-For`, add `--edge-proxy <proxy address>` (repeatable, bare IP or CIDR): nginx then
resolves the real client with `http_realip_module` before the panel records `client_ip` in the
audit log and rate limits.

Then add a router in the UI, copy the one-line command it generates, and paste it on the router.

<details>
<summary>Other ways to install</summary>

```bash
# a host that terminates TLS itself (packages, sshd, systemd, nginx, ufw)
curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/setup-server.sh \
  | sudo sh -s -- --host panel.example.com --email you@example.com

# upgrade an existing panel (backs up, stages, verifies, rolls back on failure)
curl -fsSL https://raw.githubusercontent.com/Ghost-in-the-dark/tunnelgate/main/scripts/update.sh \
  | sudo sh -s -- --ref v1.11.5-r1

# docker
docker compose up -d
```

</details>

---

## Documentation

The full guided tour - screenshots of every screen, the feature tables, the install walkthrough,
the repository layout and the thirteen known limitations - is
**[docs/README.md](docs/README.md)**.

[docs/INDEX.md](docs/INDEX.md) is the map: a routed path for operators, integrators and
contributors, plus a task-to-document table.

| Document | Read it when |
|---|---|
| [docs/README.md](docs/README.md) | you want the pitch, the pictures and the full feature list in one page |
| [docs/INSTALL_SERVER.md](docs/INSTALL_SERVER.md) | you deploy the VPS side, or run it behind a proxy |
| [docs/INSTALL_ROUTER.md](docs/INSTALL_ROUTER.md) | you install, upgrade or remove the agent on a router |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | you need the meaning, default or failure mode of any `TUNNELGATE_` setting |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | you want the design, the sequence diagrams and why the pieces are shaped this way |
| [docs/SECURITY.md](docs/SECURITY.md) | you are reviewing the threat model, the `authorized_keys` line or the console |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | something is broken, or it is 3 a.m. |
| [docs/API.md](docs/API.md) | you are integrating with the REST API |
| [docs/CLI.md](docs/CLI.md) | you want the exact `app.cli` command and its flags |
| [docs/UI.md](docs/UI.md) | you are working on the SPA |
| [CONTRIBUTING.md](CONTRIBUTING.md) | you are about to open a change |
| [CHANGELOG.md](CHANGELOG.md) | you want to know what changed, and which release fixed it |

---

## Development

```bash
git clone https://github.com/Ghost-in-the-dark/tunnelgate.git && cd tunnelgate
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
(cd web && npm ci && npm run build)
./scripts/dev.sh                        # init db, seed admin, run on :8080
```

Log in as `admin` / `admin-changeme-now` (the [`scripts/dev.sh`](scripts/dev.sh) exports; override
them with `TUNNELGATE_ADMIN_PASSWORD`). In development the proxy driver is `none`, so routers are
reachable at `http://127.0.0.1:<tunnel_port>` directly - no nginx needed to try the whole flow.

```bash
pytest -q                                   # backend + installer tests
ruff check app tests && ruff format --check app tests
cd web && npm run typecheck && npm run test && npm run build
```

---

## License

MIT - see [LICENSE](LICENSE).
