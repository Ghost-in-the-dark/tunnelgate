# TunnelGate security model

This document states what TunnelGate protects, what it deliberately does **not** protect, and
how each control is implemented. Read it before you change `authorized_keys` rendering, the
bootstrap flow, or anything in `app/security.py`.

## 1. Threat model

### Assets

| Asset | Consequence of compromise |
|---|---|
| Router SSH private keys (tunnel + console) | An attacker with the tunnel key can open the *one* remote listener that key is restricted to; an attacker with the console key can log into that one router |
| Panel sessions | Full panel access within the user's role |
| Bootstrap tokens | A 15-minute, single-use ability to install *a specific router's* tunnel |
| VPS `authorized_keys` | Ability to run code as the tunnel user |
| LuCI itself (router admin UI) | Full router control |
| Audit log | Integrity of the "who did what" record |

### Adversaries considered

| # | Adversary | Goal | Mitigation |
|---|---|---|---|
| A1 | Internet scanner | Reach a router's LuCI | Nothing listens on a public port; listeners are `127.0.0.1` by default; nginx requires a panel session. Setting a non-loopback tunnel address deliberately gives this up for the network that can route to it, unless the firewall rule is added - see [When the tunnel address is not loopback](#when-the-tunnel-address-is-not-loopback) |
| A2 | Someone who steals an install command (shoulder-surf, chat log) | Onboard a rogue router / hijack a router slot | Token single use, 15 min, hashed at rest, bound to one router row; unconsumed tokens are invalidated on rotate |
| A3 | Compromised **router** | Pivot into the VPS, reach other routers | Tunnel key is a `permitlisten`-only key: no shell, no pty, no local forwarding, no agent forwarding; sshd `Match user tunnelgate` additionally enforces `ForceCommand /bin/false`, `PermitOpen none`, `GatewayPorts no`, and `AllowTcpForwarding remote` only |
| A4 | Compromised **VPS panel** (RCE in the app) | Steal keys that grant access to routers | Tunnel private keys are never stored at all; console private keys are AES-GCM sealed and only unsealed per handshake (an RCE with the master key can still decrypt them - documented limitation). The panel **cannot** push an arbitrary agent bundle: the router verifies a usign Ed25519 signature made with the agent-signing key whose public half was pinned into UCI at install time, and a compromised panel that lacks the key (or only rewrites `desired.agent_update` / the bundle) cannot sign its own bytes |
| A5 | Panel user without rights | Touch routers they should not | RBAC (`viewer` cannot create/rotate/delete or open a console); audit of every mutation |
| A6 | Panel user tampering with another router's URL | Access a router they were not authorised for | The `router_id` is injected by nginx from the matched `server` block, never taken from the request |
| A7 | CSRF from a malicious site | Perform panel mutations with the operator's cookie | Double submit on every mutating request: `X-CSRF-Token` header **and** the `tg_csrf` cookie, which must agree with each other and with the session row (`app/deps.py:csrf_protect`) + `SameSite=Lax` session cookie |
| A8 | MITM during onboarding | Learn the private key | TLS to the panel - and note this row assumes the agent **verifies** the certificate: with the agent endpoint's `verify_tls` off (§7) the next link in the chain, the bootstrap token, is handed to an impostor instead; `ssh-keyscan` fingerprint is compared with the value returned by the API over TLS before `known_hosts` is written; `StrictHostKeyChecking=yes` afterwards |
| A9 | Dump of the panel database | Replay credentials | Passwords are scrypt-hashed; session and bootstrap tokens are stored as SHA-256; only public keys are stored in plaintext |
| A10 | Operator error (deleting the wrong router) | Outage | Delete is key revocation + port release, reversible by re-creating the router (the router keeps retrying/needs a reinstall) |
| A11 | Compromised **router** (or anything that can read the traffic reaching its LuCI) | Take over the panel: every router, every console, every mutation - not just the one device | The panel cookie is **host-only by default** (`TUNNELGATE_COOKIE_DOMAIN` unset), so the browser never sends `tg_session` to `<slug>.<suffix>`; every panel-generated router vhost additionally rebuilds the `Cookie` header from the gate's `X-Tg-Luci-Cookies` response (or the browser's own `sysauth*` cookies) in both drivers, never forwarding the panel session; the console WS re-validates the session cookie on `console.<suffix>`, a host the browser reaches only over TLS. What a router *does* get is `tg_luci`: a signed, Host-scoped cookie for that one device, obtainable only from a single-use ticket minted by an authenticated panel request (`/__tg/launch` -> `/__tg/enter`), so it grants that router's LuCI and nothing else, and nginx forwards it to the gate in a dedicated header instead of `$http_cookie`. Replaying it against the panel is worthless: `/api/*` reads only `tg_session` from the panel host, which the browser never sends there. Enabling `COOKIE_DOMAIN` collapses this control - see §6. **In path mode's merged layout this row is weakened**: the router's page is same-origin with the panel, so it does not need to *receive* `tg_session` to use it - the browser sends it on same-origin requests the router's script issues, and a same-origin script can read the CSRF cookie. The cookie strip and the host-only default still hold against exfiltration; nothing holds against same-origin abuse. **It is also no longer confined to the one device**: the same session that reads `/api/...` also reaches `/<other-slug>/`, so one compromised router can read every *other* router's LuCI - see §6.2. See §6.1 |

### Explicitly out of scope

* A **root** attacker on the VPS. They own the tunnels, the panel and the sealed console keys.
* A **root** attacker on a router. They own that router; the console gives them nothing new, and
  their tunnel key still cannot reach other routers. What such an attacker *does* get is the
  traffic proxied to their LuCI - which is why the panel session cookie is stripped on that hop
  (A11) and host-only by default.
* Physical access, DoS, and side channels.
* Protecting LuCI's own credentials - TunnelGate is the door, LuCI is the room. Use a strong
  LuCI password and, ideally, disable LuCI's WAN listener entirely.

## 2. The two-level token model

```
operator clicks "Add router"
        │
        ▼
bootstrap token  ── 256 bits, base64url, 15 min, single use, sha256 at rest
        │           delivered inside an HTTPS script body (not a URL)
        ▼
router proves possession by exchanging it  ──►  receives:
        │                                        · an ed25519 private key, ONCE
        │                                        · its remote port
        │                                        · the server host key fingerprint
        ▼
the private key is the long-lived credential; it can only open its permitted listeners
```

Why two levels: a long-lived key cannot be safely embedded in a copy-paste command (it would be
in shell history, in the operator's clipboard history, and valid forever if leaked). A
short-lived token cannot be used to reconnect. Splitting them gives a copy-paste artefact that
is worthless 15 minutes later, and a machine credential that is never typed by a human.

## 3. `authorized_keys` - the important part

Every router gets exactly one line, rendered by `app/security.py:authorized_key_line()`:

```
no-pty,no-agent-forwarding,no-X11-forwarding,no-user-rc,command="/bin/false",permitopen="127.0.0.1:1",
permitlisten="127.0.0.1:20001",permitlisten="127.0.0.1:25001" ssh-ed25519 AAAA... tunnelgate:office-ap:1
```

### The `restrict` trap (read this before "fixing" the line)

The obvious-looking line starts with `restrict`. It does **not** work. `restrict` expands to
`no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty,no-user-rc`, and OpenSSH
evaluates `permitlisten` **after** the blanket `no-port-forwarding` denial, so every `ssh -R`
fails with `remote port forwarding failed for listen port N`. Verified against OpenSSH 10.0p2 with
a throwaway sshd during development. The renderer therefore spells the restrictions out and
adds `permitopen="127.0.0.1:1"` explicitly; a unit test (`tests/test_keys.py`) asserts
that `restrict` never appears in the output.

### The `permitopen="none"` trap (the second one, and the more expensive)

`PermitOpen none` is valid in `sshd_config` and blocks `-L` there. It is **not** valid as a
key option: sshd parses key options through a different table, and the literal `none` fails with
`authorized_keys:1: bad key options: invalid permission port`, after which **the whole line is
discarded**. The only symptom is `Permission denied (publickey)` for every router - the fleet
stops working silently, and the panel's own logs say nothing, because the rejection never reaches
it (sshd logs it to `auth.log` / `journalctl -u ssh` at `LogLevel INFO`).

This project shipped that bug in 1.0.0 and it was caught only by a real sshd, never by the test
suite. The line now pins local forwarding to a dead loopback endpoint (`127.0.0.1:1`) instead:
it parses, `-L` still cannot reach anything real, and `tests/test_keys.py` proves both halves
behaviourally - a real throwaway sshd must accept the rendered line and open the `-R` listener,
and the same key must fail when the line says `none`.

If you tighten this yourself, verify with an actual sshd (one `ssh -R`), not by reading the
file: a rejected line and a working line look identical until a connection is tried.

What the key **cannot** do: run a command, allocate a pty, forward the agent, forward X11, run
`~/.ssh/rc`, open any local forward, or listen on any port except its own.

What it **can** do: open a listener on the panel host's tunnel address at its tunnel port and on
`127.0.0.1:<its console port>`, and feed connections to the router's own sshd. That is the whole
capability, and it is exactly what is needed. The tunnel address is `127.0.0.1` unless the
operator moved it - see [When the tunnel address is not loopback](#when-the-tunnel-address-is-not-loopback).

### sshd side (defence in depth)

`deploy/sshd/tunnelgate.conf`:

```
Match User tunnelgate
    PasswordAuthentication no
    PubkeyAuthentication yes
    AuthenticationMethods publickey
    AllowAgentForwarding no
    AllowTcpForwarding remote      # no local forwarding at all
    PermitOpen none                # -L is refused
    GatewayPorts no                # listeners stay on loopback
    PermitTTY no
    X11Forwarding no
    PermitUserRC no
    ForceCommand /bin/false
    AllowUsers tunnelgate
```

Load it with `Include /etc/ssh/sshd_config.d/tunnelgate.conf` and validate with `sshd -t`
before reloading - a broken `Match` block locks you out.

When the panel runs as a custom unprivileged account (`--run-as NAME`, see
[INSTALL_SERVER.md](INSTALL_SERVER.md) §3), the installers add a second drop-in,
`/etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf`, with the same `Match User tunnelgate`
block plus `AuthorizedKeysFile none`, `AuthorizedKeysCommand /bin/cat <authorized_keys>` and
`AuthorizedKeysCommandUser NAME`. The capability is unchanged - the key still opens only a
reverse listener - sshd merely reads the file as `NAME` because the panel's `0700` data
directory is no longer traversable by `tunnelgate`. `deploy/sshd/tunnelgate.conf` itself stays
byte-identical to the block above.

The panel's own listen address and the tunnel listeners' address are two separate settings
(`TUNNELGATE_PANEL_BIND_ADDRESS` and `TUNNELGATE_TUNNEL_BIND_ADDRESS`), and moving the panel
does not move the listeners. Everything below assumes the shipped value: the listeners are on
`127.0.0.1`.

### When the tunnel address is not loopback

Setting `TUNNELGATE_TUNNEL_BIND_ADDRESS` to a LAN address changes what this section claims, and
it is not a one-line change. sshd's `GatewayPorts no` - the line above - **discards** a
non-loopback `permitlisten=` address and binds `127.0.0.1` in its place. Nothing errors: the key
line is accepted, the router authenticates, the forward comes up, and the listener is simply not
where the setting says it is. The vhost proxies to an address nothing answers on, and every
router 502s with no message anywhere except the browser. This was measured against OpenSSH 10.0p2;
a value that lands on the wrong interface is the normal outcome, not an edge case.

The address takes effect only when sshd runs `GatewayPorts clientspecified`. That value binds
exactly the address the key line was granted - it still refuses a client that asks for any other
address, so `permitlisten=` keeps enforcing the per-router address and nothing is widened. Both
the setting and the drop-in line have to change together; either alone is a no-op or a lie.

Three things follow, none of them optional:

1. **The firewall rule becomes required.** With loopback listeners the tunnel port range is
   unreachable from outside and this document's "never open it" rule holds. On a LAN address the
   ports answer on that interface, and moving the address without the rule publishes every
   router's LuCI - unauthenticated at the TCP level, with only LuCI's own login in the way. Allow
   the range from exactly the networks that must reach it and nothing else.
2. **`permitlisten` still constrains the port, and now the address too.** A router still cannot
   ask for a port it was not granted, and `clientspecified` binds the granted address rather than
   whatever the client requested. The blast radius of one stolen device key is unchanged in the
   port dimension; it grows in the network dimension, because the listener is reachable by
   anything that can route to that address instead of only by the local proxy.
3. **IPv6 needs brackets, and getting it wrong is silent at the file and fatal at the door.** A
   bare `::1` inside `permitlisten="::1:20001"` is not parseable, and sshd rejects the **entire**
   `authorized_keys` line with `bad key options` - not just that one forward. Every router then
   fails authentication with `Permission denied (publickey)` and nothing else. The app brackets
   the address itself (`bracket_address()`) and the agent does the same for its `-R`, so the
   value goes in the environment bare: `TUNNELGATE_TUNNEL_BIND_ADDRESS=fd00::41`.

`app.cli doctor` compares the setting with what `sshd -T` actually reports under "tunnel
listener": with a non-loopback address and anything other than `clientspecified` it fails and
names both halves; when the two agree it warns that the port range is now reachable on that
address. Run it after the change, before trusting the deployment.

Existing routers need no migration. The address comes from the setting alone, not from any router
row, so the `permitlisten=` grants and the generated vhosts follow the new value the next time
they are rendered - the column that records what a router was handed is not an input and cannot
pin a router to the old address. What does not move by itself is the router's own half: the agent
stores the bind address the exchange gave it, so an installed router keeps asking for the address
it was installed with until it is installed again with a fresh token. Change this at install time,
or reinstall the routers that should move, so the grant, the vhost and the `-R` agree -
`app.cli doctor` names the routers still on the old address under "installed routers". See
[docs/CONFIGURATION.md](CONFIGURATION.md) Trap 11 for the procedure.

## 4. Key material lifecycle

| Key | Generated | Stored | Rotated by | Destroyed |
|---|---|---|---|---|
| Router tunnel ed25519 | at exchange | **never** (only the public half) | rotate-key | immediately after the exchange response is serialised |
| Router console ed25519 | at bootstrap exchange (backfilled on the next heartbeat) | private half AES-256-GCM sealed in `routers.console_key_sealed`; public half in `console_public_key` | rotate-key | re-sealed on rotation |
| Panel session | at login | SHA-256 hash + CSRF token in `panel_sessions` | logout / TTL / password change / `POST /api/auth/remember` (rotates both) / revoked by its owner in Settings | row revoked (`revoked_at`) |
| Bootstrap token | at create/rotate/script | SHA-256 only | new token invalidates the old | row kept for audit, marked used |
| VPS host key | at VPS install | `/etc/ssh/ssh_host_ed25519_key` | never (pin it) | - |
| Agent-bundle signing key | on first install script rendered (or first agent update offered) | private half in `<data_dir>/agent-signing.key` (0600); public half pinned into each router as `tunnelgate.main.agent_pubkey` | delete the key pair and re-run the installer on each router to pin a new key | old key pair removed from the data directory |

### Console key material

The console inverts the trust direction (the panel logs into the router), so the panel does hold
a private key. It is sealed with AES-256-GCM; the key is derived from `TUNNELGATE_SECRET_KEY`
(SHA-256 of the configured value) and the nonce is per-secret, so the same plaintext seals to
different ciphertext each time. In `production` the app refuses to start without
`TUNNELGATE_SECRET_KEY`; in development a throwaway key file is generated at
`<data_dir>/secret.key` (mode 0600) so a checkout works without configuration.

Losing `TUNNELGATE_SECRET_KEY` means every console key must be reissued (rotate each router, or
drop `console_key_sealed` and let the next heartbeat issue and reinstall one). Losing it does
**not** affect tunnels or LuCI access.

The router's own `authorized_keys` entry for the panel is:

```
no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... tunnelgate-console
```

The option set is deliberately conservative: routers run **dropbear**, whose
`authorized_keys` parser understands `no-pty`, `restrict`, `command=`, `permitopen`,
`permitlisten`, `environment=`, `no-port-forwarding`, `no-agent-forwarding` and
`no-X11-forwarding` - and nothing else. An option dropbear does not know makes it **discard
the whole line** (`Bad public key options at ...:1`), so the panel's key is refused and the
console never opens. That is why the list above is short.

There is **no `from=`** here, and that is not an omission. dropbear has never implemented the
`from=` option; OpenSSH does. An earlier release of TunnelGate wrote `from="127.0.0.1"` on
this line, which made dropbear throw the key away - measured on dropbear: the line
with `from=` fails public-key auth, the line without it opens a shell. The restriction is
unnecessary anyway: the panel reaches the router's console listener through an SSH reverse
forward that terminates on the router's own loopback, so the peer address is `127.0.0.1` and
cannot be spoofed from off the device. See ARCHITECTURE.md §6.

`no-pty` is **absent** on purpose - an interactive shell is the point of this key. If you want
to be stricter, add `command=` with a shell wrapper; that is not the default because it breaks
`ash` job control.

## 5. Console-specific risks

| Risk | Control |
|---|---|
| Anyone with a panel login gets root on 100 routers | Role gate: only `operator`/`admin`; every session is logged with user, IP, duration and byte counts; sessions can be force-closed |
| A stolen session cookie grants root | Ticket is bound to the session *and* to the router, is single-use, and lives 30 s; the browser cannot reuse a URL from a shared chat |
| Replay of the WebSocket URL | Ticket consumption is atomic (single use), and the WS handler re-validates the cookie |
| Someone leaves a shell open forever | `console_idle_timeout_seconds` (900) and `console_max_session_seconds` (7200) enforced server-side, not by the client |
| Too many concurrent shells | `console_max_sessions_per_user` (3) + global registry |
| Keystrokes leak into logs | The WS handler logs open/close only; never payloads. `paramiko` logging is pinned to WARNING and its transport log is not enabled |
| No trace of what happened | `ConsoleSession` row + `console.open`/`console.close` audit events; `bytes_in/out` give volume evidence |
| Router-side audit gap | The console connects as a real (usually `root`) user; the router's own `logread` records the dropbear login. Rotating the console key is the way to cut off a stolen one |
| A router answers the panel's SSH dial with a forged host key | The router's agent reports its dropbear host key fingerprint over the authenticated heartbeat (agent 1.6+) and the panel pins the first well-formed value (`Router.console_host_key_fingerprint`) before any console exists; a console open is refused with `console_host_key_unverified` while nothing is pinned and with `console_auth_failed` when a later handshake presents a different key, instead of exposing the operator's keystrokes. A differing heartbeat report never overwrites the pin: it is logged as a mismatch, and an admin clears the pin with `DELETE /api/v1/routers/{id}/console/host-key` after verifying a reflashed device out of band, so the next heartbeat re-pins the key the router reports |

**Recommended production posture:** create a dedicated `tunnelgate` user on the router with
shell `/bin/ash` and no password, then set `TUNNELGATE_CONSOLE_SSH_USER` to it on the panel (and
re-register the router, or let the heartbeat deliver the new key). That user still needs write
access to `/etc/config` and `ubus` to be useful; the installer documents the trade-off
(root = full capability, dedicated user = least privilege but limited UCI access).

The account name is deliberately **one panel-side setting**, not a per-router field: the value
that is written into the router's `authorized_keys` by the key registration is the same value the
panel dials. Two sources could disagree - the panel dialling the tunnel login's name
(`tunnelgate`, an account that only exists on the VPS) was a real bug, and every console failed
while the UI still reported "ready".

## 6. Panel authentication

* **Passwords**: scrypt `n=2^16, r=8, p=1` (64 MiB working memory, ~0.23 s per hash), 16-byte
  salt, self-describing format `scrypt$n$r$p$salt$hash`. The same helper hashes PINs. Constant-time comparison. Minimum 12 characters, no leading or
  trailing whitespace, not the username, at least two of letters/digits/symbols, and a small
  built-in list of common passwords is refused on creation and change. Existing hashes keep
  working at login regardless of the rules in force when they were set, and older `n=2^14`
  hashes still verify because the parameters travel in the hash string; a successful password
  or PIN verification replaces any hash weaker than the current policy (rehash on login).
  *Limitation*: scrypt at these parameters is costly after a DB leak but is still weaker than
  Argon2id at equal wall-clock time; the `maxmem` limit is derived from the parameters and
  bounded (`SCRYPT_MAX_N/R/P`, `SCRYPT_MAX_MEMORY` ~160 MiB per check) so a corrupted row
  cannot request unbounded memory or CPU.
* **Sessions**: opaque 256-bit token in an `HttpOnly`, `SameSite=Lax` cookie; the DB stores only
  its SHA-256. Server-side revocation is immediate (logout, password change, admin action).
  `Secure` is set when the request arrived over HTTPS from a trusted proxy (the normal case
  behind a TLS terminator), or unconditionally when `TUNNELGATE_COOKIE_SECURE=true`; and
  also when the request reached the panel over HTTPS from a trusted proxy
  (`X-Forwarded-Proto: https`, see §7) - so a panel published as `https://...` cannot quietly
  hand out a non-Secure session cookie because one setting was forgotten.
* **Per-user PIN (step-up for console and LuCI).** Opening a console or a router's LuCI
  requires a 6-digit PIN the account sets for itself (`app/services/pin.py`). It is a step-up
  on top of the panel session, not a second sign-in: the session still authenticates the
  caller, the PIN is re-asked after the configured reuse window (`TUNNELGATE_PIN_REUSE_SECONDS`,
  60 s by default, `0` asks every time, capped at 3600), and the hash is scrypt like a
  password (`user_pins.pin_hash`). **The reuse window is per panel session** (`user_pin_passes`,
  `user_id + session_id`): a second session of the same account - a stolen cookie, another
  browser - has to enter the PIN again instead of inheriting the open window, and changing the
  PIN closes every other session's window. Rows whose session is revoked or expired are pruned.
  The account must have MFA enrolled before a PIN can be
  set (`403 mfa_required`), and the three enforcement points - `GET /__tg/auth`, `GET
  /__tg/launch` and `POST /api/v1/routers/{id}/console/start` - share one rule
  (`pin_requirement`): MFA first, then PIN exists, then recent/locked. Five consecutive wrong
  PINs lock the PIN for five minutes; the verify endpoint is also rate limited to 10 attempts
  per minute per IP and per user. Every PIN step is audited (`auth.pin_*`). The gate fails
  closed with the same plain `401 not_authenticated` body for every missing factor, so it is
  not an oracle. The `tg_luci` router-cookie path only requires MFA+PIN to exist, because the
  cookie was minted after a verified PIN and LuCI subresources must not break when the reuse
  window lapses; the PIN lockout still applies where a panel session opens. Browser
  navigations that need a PIN are redirected to `/pin` with the router, target and reason.
* **Cookie scope - do not set `TUNNELGATE_COOKIE_DOMAIN`.** Unset (the default) the cookie is
  host-only: only `panel.example.com` sends it, never `<slug>.<suffix>` and never
  `console.<suffix>`. That is load-bearing, not cosmetic. A *domain* cookie
  (`Domain=.panel.example.com`) is attached by the browser to **every** router vhost, so the
  operator's live session is delivered to every router's LuCI on every page load. One compromised
  router - a device that is by definition cheap, physically reachable and internet-facing - would
  then yield the operator's **panel session**: every router, every console, every mutation. That
  is a strictly larger blast radius than a panel RCE (§10.1), which at least has to compromise
  the hardened VPS first. Every panel-generated router vhost therefore also strips the header -
  the static template, `render_nginx()` and `render_caddy_route()` all emit it - but the strip is
  defence in depth: it is one line in a generated file, whereas the host-only default is the
  structural control. Set the option only if the SPA and API really are on different hostnames.
  **`TUNNELGATE_COOKIE_DOMAIN` is not how a router gets its session.** Setting it does make the
  login page appear to work again, by delivering the operator's *panel* session to every router -
  which is the blast radius described above, paid for a convenience. The supported way is the
  hand-off below, and it is what the UI links to:
* **How a browser actually reaches a router's LuCI.** The operator is authenticated on
  `panel.example.com`; `lab.router.example.com` is a different host, so the browser has nothing
  to offer it and `auth_request` answers 401. The hand-off is a two-hop redirect - the first on
  the panel host, the second through the router vhost but answered by the panel:
  1. **`GET /__tg/launch?router=<slug>&next=<path>`** on the panel host. Requires a panel
     session (that is the `CurrentUser` dependency, so CSRF does not apply to a GET that only
     redirects) **and a per-router grant for a `viewer`** (`app.services.access`): a ticket is a
     credential for one router, so minting one asks the same question the gate asks, rather
     than handing out a credential that is born dead. It mints a 32-byte ticket, stores only its SHA-256 bound to
     `(router_id, user_id, target path)`, TTL `TUNNELGATE_LAUNCH_TICKET_TTL_SECONDS` (120 s), and
     answers `303 https://<slug>.<suffix>/__tg/enter?t=<ticket>`.
  2. **`GET /__tg/enter?t=<ticket>`** arriving through the router vhost, which proxies it to the
     panel. The ticket is consumed (single use - a replay or an expired ticket falls through to
     the login page), and the panel answers `Set-Cookie: tg_luci=...; Path=/; HttpOnly; Secure`
     **on the router host** plus a `303` to the original path. Because the response travels back
     through the router vhost, the cookie lands on exactly the host that needs it.

  `tg_luci` is `<router_id>.<user_id>.<expiry>.<HMAC-SHA256>` under a key derived from
  `TUNNELGATE_SECRET_KEY`, so no server-side state is needed to verify it, it cannot be extended
  past `TUNNELGATE_ROUTER_SESSION_TTL_MINUTES` (60), and it names the only router it opens. The
  gate (`/__tg/auth`) accepts *either* the panel session (a browser on the panel host) *or* a
  valid `tg_luci` for the `router_id` nginx injected (a browser on that router's host), and
  fails closed otherwise. Every accepted request still lands in the audit log as `luci.open`, with
  `detail.credential` saying which of the two was used.

  Consequences worth stating plainly: the token a router can steal is a **grant to itself**,
  expiring in an hour, revocable only by rotating `TUNNELGATE_SECRET_KEY` (it is stateless -
  signing out of the panel does not clear it, and the browser drops it when the cookie expires);
  and because it is scoped to the host, it is not sent to the panel or to any other router.

  **Path mode (`TUNNELGATE_ROUTE_MODE=path`) keeps the same two hops but scopes differently.**
  Every router lives on one gateway host, so "a different host" is no longer what separates them:
  the cookie is narrowed with `Path=/<slug>/` (`proxy_cookie_path / /<slug>/;`) and nginx takes
  the router id from the matched `location`, not from the `Host` header. Two consequences
  follow, and both are why path mode is not the default:
  * the browser now sends `tg_luci` to the gateway host on every request under that prefix, and
    same-site JavaScript served by *that* LuCI could read it if the cookie were not `HttpOnly` -
    it is, and LuCI's own session cookie is the one it uses for its own authorisation;
  * `tg_session` is still host-only on the panel, and the panel does strip `Cookie` on the
    router hop in both modes, so LuCI never *receives* the panel session. Whether the surrounding
    origin keeps the two apart depends on the layout - see below.

### 6.1 Path mode on the panel's own host

Path mode has two layouts and the panel picks one from the configuration: **separate** when
`TUNNELGATE_GATEWAY_HOST` differs from `TUNNELGATE_PANEL_HOST`, **merged** when they are the same
name. The separate layout is what this section has described so far, and it keeps the property
that matters: router content is a different origin from the panel. The merged layout does not, and
that is a security decision, not a cosmetic one.

**Why the origin, and not the cookie, is the boundary here.** An origin is scheme + host + port;
a *path* is not part of it. In the merged layout a browser loading `https://gate.example.com/alpha/`
and `https://gate.example.com/` sees one origin. Everything a router serves - its LuCI HTML, its
JavaScript, anything a compromised or merely hostile device chooses to return - therefore runs
with the panel's origin privileges:

* it can issue same-origin `fetch` requests to `/api/...` and the browser attaches the operator's
  `tg_session` cookie automatically;
* it can read the CSRF cookie and echo it, so the double-submit check stops nothing here either.
  `tg_csrf` is deliberately not `HttpOnly` (the SPA has to read it to build the header), so a
  script running in the panel's origin reads it exactly as it used to read the token out of the
  `/api/auth/me` body. What the change does buy is that the token is in **no** response body any
  more: it cannot be lifted from a cached response, a proxy capture, a HAR export, a browser
  response pane or a bug report, and an attacker who can only make the browser issue a request
  (without executing script in the origin) no longer gets it - previously one `fetch` of
  `/api/auth/me` was enough. Against a router page that does run script there, it changes
  nothing: this is why the merged layout itself, not the token, is the thing to avoid;
* so it can perform **any** authenticated action the operator can, from the operator's browser:
  add or delete routers, start consoles, mint launch tickets, change settings.

That is the whole trade. A compromised router is a cheap, physically reachable, internet-facing
device; in the merged layout it converts into a working session against the panel.

What still holds in merged mode, and why it is not a free pass for the router:

* `tg_session` is `HttpOnly`, so script cannot read the cookie value itself - it does not need to,
  the browser sends it;
* the panel vhost rebuilds the browser `Cookie` header before proxying to a router from the
  gate's `X-Tg-Luci-Cookies` response (or the browser's `sysauth`, `sysauth_http`,
  `sysauth_https` cookies), so the router's *server* never receives `tg_session`; a
  compromised router can act through the victim's browser but cannot lift the session out and
  reuse it elsewhere. The narrowing is a *replacement* of the header, not a deletion of it:
  LuCI sets its own session cookie and must be able to send it back, and erasing the header is
  what made every router page load as an anonymous visitor;
* router access is still gated by `auth_request` and the single-use launch ticket, so an
  unauthenticated visitor cannot reach router content either way;
* `TUNNELGATE_COOKIE_DOMAIN` must stay unset in every layout (§6).

None of that restores isolation: "the router cannot read the cookie" is not "the router cannot
use it". Treat merged mode as *the panel trusts whatever the routers serve*, and only adopt it
when the routers are at least as trusted as the panel host itself.

The panel's CSP does not close the gap either, and it is worth being precise about why: the
shipped policy in `deploy/nginx/tunnelgate.conf` is written in terms of `'self'`
(`default-src 'self'; script-src 'self'`), and in the merged layout the router *is* `'self'`.
Router content does inherit those headers - the generated router locations declare no
`add_header` of their own, and nginx passes the server-level ones down to a location that adds
none - so a router page still cannot be framed, still gets HSTS and still cannot load a
third-party script. None of that is a control against the router itself, which needs no
third-party origin to call `/api/`.

**Recommendation.** Keep the gateway on its own name whenever DNS and certificates allow it - a
second certificate, or a wildcard, makes it free, and `app.cli doctor` warns rather than fails on
merged precisely so the choice is visible. Use merged only when one public name is genuinely all
you have: a free dynamic-DNS name with no wildcard, a single-certificate install, or a panel
published on a bare IP. Note that the naming is the whole switch - there is no separate "merged"
flag. Setting `TUNNELGATE_GATEWAY_HOST` equal to `TUNNELGATE_PANEL_HOST` selects the merged
layout, and the include in nginx has to move with it (docs/ARCHITECTURE.md, "Path mode: separate
and merged layouts"): `routes.conf` then holds only `location` blocks and belongs **inside** the
panel `server` block. Put it in the http context instead and nginx refuses to load
(`"location" directive is not allowed here`) rather than serving anything wrong - a loud
misconfiguration, not a silent widening.

* **CSRF**: double submit - the session row owns a random `csrf_token`, which is delivered to the
  browser in its own cookie (`TUNNELGATE_CSRF_COOKIE_NAME`, default `tg_csrf`) rather than in a
  JSON body, and the SPA reads that cookie and echoes it back in `X-CSRF-Token` on every mutating
  request. The server requires the header and the cookie to agree `and` the cookie to match the
  session row, comparing in constant time (`hmac.compare_digest` via `app/security.py:tokens_equal`);
  a missing header, a missing cookie or any mismatch is `403 csrf_failed`. A cross-site form post
  can set neither, and a cross-origin `fetch` may not read the cookie to build the header.
  Neither `POST /api/auth/login` nor `GET /api/auth/me` returns the token any more, so it is in no
  response body - not in a cache entry, a proxy trace, a HAR export or a bug report. That is all
  the cookie is for: the double-submit contract is unchanged, and a script that can run in the
  panel's origin still reads a non-`HttpOnly` cookie (see §6.1), so this narrows the merged-layout
  exposure described there without closing it.
* **Rate limiting**: sliding window, per IP and per IP+username, on `/api/auth/login`
  (`429` + `Retry-After`). Bootstrap `/install` and `/bootstrap/exchange`: 60/min per IP
  (`EXCHANGE_LIMIT`, 60-second window, one counter per endpoint); `/install` additionally
  caps at 5 renders per 15 minutes **per token** (`SCRIPT_LIMIT`), because each render echoes
  the live credential into the body and rotating source addresses must not extend that. Console
  start: 10/min per user.
* **XSS**: React escapes by default, no `dangerouslySetInnerHTML` outside a single reviewed
  helper, and the app sends `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`
  (the SPA is not embeddable). Set a CSP at the nginx layer - the shipped config does.
* **Authorization**: every endpoint declares its dependency (`CurrentUser`, `OperatorUser`,
  `AdminUser`), and every router-scoped endpoint additionally calls
  `app.services.access.require_router_access`. `admin` and `operator` reach every router; a
  `viewer` reaches only routers granted to them (`RouterGrant`), which is what makes "a viewer
  cannot open a router console they were not given" true at the proxy gate as well as in the API.
  Groups stay labels, not boundaries, and there is no cross-tenant mode by design (single team
  deployment).

### 6.2 Router-to-router visibility (merged layout)

§6.1 is about one router reaching the **panel**. There is a second, quieter consequence of the
merged layout worth stating on its own: one router reaches every **other** router.

In merged mode every router is a path on the panel's one origin, and the nginx gate
(`auth_request /__tg/auth`) answers "may this caller read this router" from the request's
**session**, not from anything the requesting router controls. A script served by router A is
therefore same-origin with `/beta/`, and the browser attaches the operator's `tg_session` to a
`fetch("/beta/")` exactly as it does to `fetch("/api/v1/routers")`. Measured against a
reproduction of the shipped configuration, a hostile page served by one router read a second
router's LuCI - including the credentials written in its HTML - while the same page was confined
to its own prefix in the separate layout.

Two properties make this worse than it sounds, and neither is a bug in the gate:

* **The prefix is not a boundary.** `proxy_cookie_path` and the per-router `tg_luci` cookie do
  keep one device's LuCI *session* out of its neighbour's, and the router hop strips the browser
  `Cookie` header so no router's server ever receives `tg_session`. None of that applies to a
  **browser-side** same-origin read driven by the operator's own session, which is the case here.
* **Every router is equally reachable.** Routers are the least-trusted hosts in the deployment by
  construction - cheap, physically accessible, internet-facing devices - and in merged mode the
  weakest one holds a path to all the others. That is precisely the lateral movement the
  "Explicitly out of scope" note below rules out for a *root* router attacker at the SSH layer,
  arriving through a different door.

`docs/SECURITY.md` A11 covers the panel takeover and limitation 11 repeats it; this subsection is
the router-to-router half, because "my routers can read each other's admin pages" is a different
decision from "my router can become a panel admin" and an operator may accept one and not the
other.

**What reduces it.** Only the origin boundary does, in practice:

* the **separate layout** (gateway host != panel host, §6.1) - this is the whole fix, and it needs
  one DNS name and one certificate for that name, not a wildcard;
* **per-router grants** (`RouterGrant`, see limitation 4) do *not* fix the merged layout, because
  the operator legitimately holds a grant for each router they can see - they narrow who may open
  what, not what a same-origin script may ask for with the operator's session;
* a **narrower operator population** helps in proportion: a viewer granted two of twenty routers
  exposes those two, not twenty, if a router is compromised under that viewer's session.

**What does not reduce it.** The CSP, the `Cookie` strip, `tg_luci` scoping, and the CSRF token
change (§6) all leave this intact for the reason given above: the request is same-origin, uses the
browser's own session, and needs no third-party origin. Moving the CSRF token out of the JSON body
into a cookie does not reduce it at all for a script already running in the origin - it can read a
non-`HttpOnly` cookie as easily as it read the response body. It only removes the case where the
attacker can make the browser fetch but not execute.

## 7. Transport and host hardening

* TLS 1.2+ only, HSTS in `deploy/nginx/tunnelgate.conf`, modern cipher list.
* The panel binds to loopback behind nginx by default; only 80/443 are public, plus SSH. Setting
  `TUNNELGATE_PANEL_BIND_ADDRESS` to a LAN address is a deliberate choice for a proxy on another
  host, and then the firewall must limit the panel port to that proxy.
* The tunnel listener range is **never** opened in the firewall **while the tunnel address is
  loopback** - the shipped default (`GatewayPorts no` + `permitlisten="127.0.0.1:..."`). Point
  `TUNNELGATE_TUNNEL_BIND_ADDRESS` at another interface and the range becomes reachable there and
  the rule becomes required, together with `GatewayPorts clientspecified` - see
  [When the tunnel address is not loopback](#when-the-tunnel-address-is-not-loopback).
* `systemd` unit runs unprivileged with `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, and
  `ReadWritePaths` limited to the data directory.
* Docker image: non-root user, no build tools in the runtime layer, healthcheck on
  `/api/v1/health`.
* **Agent updates are signed, not just checksummed.** `desired.agent_update` carries `sha256`
  *and* `signature` (base64 usign Ed25519 signature over the exact bundle bytes), and
  `X-TunnelGate-Agent-Signature` repeats it on the download. The signing key is generated on
  first use in `<data_dir>/agent-signing.key` (0600, Ed25519, usign key format); its public
  half is injected into every install script as `TG_AGENT_PUBKEY` and written to
  `tunnelgate.main.agent_pubkey`. The heartbeat refuses the update unless `usign -V` accepts
  the signature against that pinned key, and logs `bundle signature does not match the pinned
  agent key`, `the panel did not sign the bundle`, `no agent_pubkey pinned in UCI` or `usign is
  not installed` otherwise. A checksum alone proved only that the bytes matched what the panel
  *said* it shipped - a compromised panel could sign nothing, so the pin breaks the
  panel-to-router trust link. The installer installs `usign` best effort and records it in
  `tunnelgate.main.installer_usign` so the uninstaller's `--purge` can remove it.
* **Installer integrity is pinned on the router.** Every install command carries `H`, the
  SHA-256 of the exact rendered installer the panel serves for that token (computed from the
  same bytes: token, OS, agent endpoint, agent version). Before `sh "$F"` runs, the router
  verifies `sha256sum "$F"` against it and deletes the file on mismatch; if the image has no
  `sha256sum` the command refuses to run rather than skip the check. The sentinel grep stays as
  a cheaper first refusal. This is what catches a truncated body, a proxy that rewrote the
  download, or a command issued before the panel's agent endpoint changed; it does not replace
  TLS certificate verification, which is what prevents an impostor from serving that body at all
  (see [When to turn certificate verification off](#when-to-turn-certificate-verification-off)).
* **The release check is one pinned outbound request.** `GET /api/v1/update` (shown as a
  dismissible notice and a read-only card in Settings) asks the GitHub releases API for the
  latest tag and reads only `tag_name`, `html_url` and `published_at`. It follows no redirect,
  sends no credentials and no panel data beyond a `User-Agent` naming the running version, times
  out after 5 s and caches for six hours. A result is advisory: the notice links to the release
  page, and installing anything is still a deliberate `scripts/update.sh` run by an operator.
  `TUNNELGATE_CHECK_FOR_UPDATES=0` turns the lookup off (air-gapped panels), and
  `TUNNELGATE_UPDATE_CHECK_URL` points it at a mirror; neither is a `Settings` field.
* **WebSocket compression is off.** The console WebSocket carries keystrokes, including the
  characters typed at a password or PIN prompt, and a compressed stream is an oracle for the
  plaintext it carries (the CRIME/BREACH shape of attack). Every shipped launcher
  (`deploy/systemd/tunnelgate.service`, `deploy/docker/entrypoint.sh`, `scripts/dev.sh`) passes
  `--ws-per-message-deflate False` to uvicorn, which is how uvicorn's websockets stack
  advertises `permessage-deflate`; with compression off the server never offers the extension
  and the browser cannot negotiate it. This is deliberately a launcher flag rather than an app
  setting: the extension is negotiated in uvicorn's protocol handshake, below the app. A
  launcher of your own has to pass the same flag; `app.cli doctor` does not inspect it. nginx
  `gzip on` stays enabled - it applies to HTTP responses (HTML/JSON), not to WebSocket frames.

* **The heartbeat can move the router's SSH endpoint (agent 1.3+, panel 1.8.0).**
  `desired.ssh` carries `host`, `port`, `username`, `host_key_fingerprint` and `host_key_type`;
  the agent adopts the new endpoint only after `ssh-keyscan` returns a host key whose SHA-256
  fingerprint equals the one named in the payload, then rewrites `tunnelgate.main.ssh_host`,
  `ssh_port`, `ssh_user` and the pinned `known_hosts` line and restarts the tunnel. A payload
  with no fingerprint, a malformed one, or a key that does not match is refused and the stored
  endpoint is kept (`ssh_host_key_pin`); an unchanged endpoint is a no-op. This is how a panel
  whose SSH address changes re-points the fleet without re-installing routers, and it means
  the API token's holder can nominate where the tunnel connects - but only to a host whose key
  it already possesses or can present, because the fingerprint pin is what makes the redirect
  fail closed. It does not let the panel change the TLS flag (see below) or push an unsigned
  agent bundle.

### When to turn certificate verification off

The agent endpoint has one explicit escape hatch: **Settings → Agent endpoint → Ignore SSL
self-signed certificates** (`verify_tls: false` on `PUT /api/v1/settings/agent-endpoint`). It is
off by default, and turning it on does exactly one thing: the installer fetches without verifying
the panel's certificate (`curl -k`, `wget --no-check-certificate`) and the agent accepts the same
certificate on every heartbeat afterwards.

Understand what that gives away. Certificate verification is the only thing that lets a router tell
**your panel** apart from anything else that can answer for its address. With it off, a rogue AP,
a spoofed DNS answer or an on-path box that answers on the panel's name is believed, and what it
receives is not just a heartbeat: during the bootstrap exchange the router posts its **bootstrap
token**, and it then stores and sends the **long-lived API token** on every heartbeat for the life
of the install. Both are credentials for this panel. A router that accepted an impostor is not a
router that "looks fine, just with a warning" - it is a spent credential and a key rotation.

So the honest framing:

* **Acceptable** - a panel on a LAN you control, with a self-signed certificate you generated
  yourself, where the transport is a cable or your own Wi-Fi and the alternative would be no
  encryption at all. This is the home-lab panel the flag exists for.
* **Not acceptable** - anything a router reaches across the internet, across a network you do not
  administer, or by a name you do not control. The certificate is not the hard part: Let's Encrypt
  or any ACME client issues one for free, and `docs/INSTALL_SERVER.md` §6 wires up certbot with a
  DNS-01 wildcard. Turning verification off is a stopgap, not a deployment.

Costs are visible on purpose: the setting adds a comment line to every install command it
changes, the installer logs a warning, and the heartbeat logs one warning per boot
(`TG_TLS_VERIFY=0` / `tunnelgate.main.tls_verify=0`). Silence is not the expected state here.

The agent's runtime policy is its own UCI option, written once by the installer:

```sh
uci set tunnelgate.main.tls_verify=1
uci commit tunnelgate
/etc/init.d/tunnelgate restart
```

Changing the panel setting does **not** reach a router that is already installed - the heartbeat's
`desired` payload carries the heartbeat address, the SSH endpoint and agent update metadata, never the TLS flag - so the two sides must be moved together
when you tighten this back up: fix the certificate, flip each installed router with the commands
above, then clear the checkbox so future installs verify again. Only the exact value `0` disables
verification; a missing option, `1`, or anything the agent does not understand means verify, so a
damaged config fails closed rather than open.
### Who is the client? (reverse-proxy trust model)

The panel decides "who did this" from the request's **peer address**, and every security control
that depends on an address hangs off that one decision: login rate limiting, bootstrap throttle
counters, `luci.open` throttling, the `ip` column of the audit log, the source address recorded
against a router, and the console ticket binding. Getting it wrong is not cosmetic - it either
lets an attacker mint unlimited rate-limit buckets, or it attributes one operator's actions to
another.

Three settings define it, and **the default is closed**:

| Setting | Default | Meaning |
|---|---|---|
| `TUNNELGATE_TRUST_PROXY_HEADERS` | `true` | Whether forwarded headers are considered at all. With `false`, the peer address is always the answer and the rest of this section does not apply |
| `TUNNELGATE_TRUSTED_PROXIES` | `["127.0.0.1", "::1"]` | The addresses (or CIDR networks) whose forwarded headers are believed. Anything not in this list is an untrusted peer |
| `TUNNELGATE_FORWARDED_ALLOW_HOPS` | `1` | How many proxies append to `X-Forwarded-For` in front of the panel |

Rules, in order:

1. **Untrusted peer → the peer address wins.** `X-Forwarded-For`, `X-Real-IP` and
   `X-Forwarded-Proto` from a peer that is not in `TUNNELGATE_TRUSTED_PROXIES` are ignored
   entirely. A client cannot talk its way into a different identity by sending headers, which is
   what stops an attacker from rotating a forged `X-Forwarded-For` to get a fresh rate-limit
   bucket per attempt.
2. **Trusted peer → walk `X-Forwarded-For` from the right.** The chain is a comma-separated list,
   and everything to the *left* of the last proxy was written by the client and is untrusted. The
   panel takes the entry `len(chain) - hops` from the right. With the default of one hop,
   `"1.2.3.4, 5.6.7.8"` resolves to **`5.6.7.8`** - the address the proxy appended - and not to
   the `1.2.3.4` the client typed.
3. **Too few entries fails closed.** If the chain holds *fewer* entries than the configured hop
   count, the panel does not walk further left to make do: it falls back to the socket peer. A
   chain that short means some of the proxies this deployment trusts did not contribute, so its
   leftmost entry is whatever the client typed - reading it would hand the identity straight back
   to the attacker this rule exists to stop. The socket peer can be wrong (it names the proxy),
   but it can never be forged. Setting the hop count too *high* therefore degrades to "everything
   is attributed to the proxy" instead of "everything is attributed to whoever asked"; setting it
   too low names the wrong proxy hop. The setting moves the answer left, never right, so lower it
   rather than raise it when in doubt.
4. **CIDR entries are accepted** (`10.0.0.0/8`), and malformed entries are ignored with a log
   line rather than silently widening or narrowing the list. IPv4 and IPv6 are matched
   separately: a `127.0.0.0/8` entry does not trust an `::1` peer, and `::ffff:127.0.0.1` is
   normalised to `127.0.0.1` so a dual-stack listener behaves the same either way.

The shipped systemd unit and Docker entrypoint both resolve the panel address in the documented
order (`TUNNELGATE_PANEL_BIND_ADDRESS`, then the deprecated `TUNNELGATE_BIND_ADDRESS`, then
`127.0.0.1`) and pass `--proxy-headers --forwarded-allow-ips 127.0.0.1` to uvicorn, so loopback is
what you get unless you ask for something else. A launcher of your own has to resolve that chain
too: an empty `--host` is uvicorn's wildcard, not loopback. **uvicorn has its own trust list** -
`--forwarded-allow-ips` - which is a separate knob from `TUNNELGATE_TRUSTED_PROXIES`, and both
matter: uvicorn rewrites the ASGI
scope's `client` and `scheme` for its trusted peers, while the app resolves the client address
from the raw header for its own trusted peers. The authoritative one for every control in this
document is the app's, which is why a narrow `--forwarded-allow-ips` does not by itself break
rate limiting or the audit log. Widen both anyway: leaving one narrow means `request.client` and
the request scheme disagree with the identity the app is using, and nothing warns you when some
future code reads the wrong one.

#### Two trust layers: nginx realip and the app's loopback list

A deployment where **another** proxy sits in front of this host's nginx (for example NPMplus or
nginx-proxy-manager; see `docs/INSTALL_SERVER.md` §7, "Edge proxy in front of this host's
nginx") has two trust boundaries, and they are deliberately separate:

1. **nginx's realip module trusts `X-Forwarded-For` only from the configured edge.**
   `set_real_ip_from <edge address>` (written by `quick-install.sh --edge-proxy ADDR`, or
   added by hand to the panel/gateway vhost) tells nginx which peers may rewrite
   `$remote_addr` from `X-Forwarded-For`. `real_ip_header X-Forwarded-For` and
   `real_ip_recursive on` then walk the header from right to left, stopping at the first
   address that is not a trusted edge, and make that address `$remote_addr`. A client cannot
   forge the header unless it can reach the panel host's nginx directly **from an address in
   `set_real_ip_from`** - which is why that list must name the edge (or its proxy network),
   never `0.0.0.0/0`.
2. **The app trusts forwarded headers only from loopback (its own nginx).**
   `TUNNELGATE_TRUSTED_PROXIES` stays `["127.0.0.1", "::1"]` and
   `TUNNELGATE_FORWARDED_ALLOW_HOPS` stays `1`. This host's nginx is the panel's only peer;
   it appends the address it resolved (the real client) to `X-Forwarded-For`, and the app
   consumes that one appended hop.

**Do not widen `TUNNELGATE_TRUSTED_PROXIES` to the edge proxy.** The edge never talks to the
panel; nginx does. Adding the edge to the app's list does not fix the recorded address (the app
still sees nginx's append of `$remote_addr`, which is the edge until realip is configured) and
weakens the trust model by telling the app to believe headers from a network it need not trust.
nginx's realip is the mechanism for the hop in front of nginx; the app's loopback pair is the
mechanism for the hop in front of uvicorn.

Without realip configured, the address the panel records is the **edge proxy's** address. That
address is unforgeable (it is a real network peer) but **shared** by every client the edge
forwards: one rate-limit bucket for the whole fleet, and an audit log that attributes every
operator action to the same IP. That is a telemetry and throttling defect, not a spoofing hole -
and it is fixed with `--edge-proxy` / the `set_real_ip_from` block, not by widening
`TUNNELGATE_TRUSTED_PROXIES`.

Moving the panel behind a proxy on another host, or behind a cloud load balancer, is covered in
`docs/INSTALL_SERVER.md`, "Behind a reverse proxy or load balancer"; the failure modes of both
mistakes are listed there. Note the two syntaxes differ:
`TUNNELGATE_TRUSTED_PROXIES` is parsed as a JSON list
(`["127.0.0.1", "10.0.0.5"]`) and the comma form stops the panel from starting, while
`--forwarded-allow-ips` takes a plain comma-separated list.

`TUNNELGATE_TRUST_FORWARDED_PROTO` (default `true`) controls one thing: whether
`X-Forwarded-Proto: https` from a **trusted** peer makes the panel treat the request as HTTPS.
When it does, the session cookie gets the `Secure` flag even if `TUNNELGATE_COOKIE_SECURE` was
left at its default (`app/api/auth.py` resolves this through
`app/forwarded.py::request_scheme`). That is the safety net for the common deployment where TLS
is terminated by a proxy and the operator never touched the cookie setting - without it the
panel would happily publish a non-Secure session cookie over HTTPS, which no browser will warn
about. From an **untrusted** peer the header is ignored, so a client cannot upgrade its own
request. `TUNNELGATE_COOKIE_SECURE=true` still forces the flag unconditionally and remains the
right explicit setting for an HTTPS deployment; with `trust_forwarded_proto` off, the cookie
follows only that setting, which is what you want if uvicorn's `--proxy-headers` already
rewrites the scope scheme (uvicorn consumes the same header for the same purpose).

One consequence of a wrong trust configuration that is easy to miss: the console ticket is bound
to the client address it was minted from (`app/api/console_ws.py` resolves it through the same
`app.forwarded.client_ip`), so that path inherits whatever identity the trust list resolves. It
is consistent by construction - one function, both call sites - which is why the setting can be
wrong without breaking the console, and why a trusting-too-much mistake widens the ticket
binding's "same client" test along with everything else.

## 8. Audit

Every mutation and every access to a router UI or shell is recorded:

| Event | Written when |
|---|---|
| `auth.login` / `auth.login_failed` / `auth.logout` / `auth.password` / `auth.remember` | login attempts and session lifecycle (including the "keep this device signed in" extension) |
| `auth.pin_set` / `auth.pin_changed` / `auth.pin_verified` / `auth.pin_failed` | per-user PIN setup, change, successful verify and refused entry/lockout/rate-limit |
| `router.create` / `update` / `delete` / `rotate` / `script` | inventory changes |
| `router.exchange` | a router consumed its bootstrap token (includes the IP) |
| `luci.open` | an authenticated user hit a router vhost (throttled to 1/min/user/router) |
| `console.start` / `console.open` / `console.close` | shell lifecycle |
| `user.*` | user administration |
| `settings.agent_endpoint.save` / `.reset` / `.test` | the agent endpoint was changed, dropped, or probed from the panel. All three carry `verify_tls` in `detail`, so a downgrade of the TLS policy is a row in this table, not a change nobody saw |

The audit table is append-only in the application (there is no update or delete path) and each
row carries actor, role-derived username, router, IP and optional detail. Recommended retention:
ship to a log store you cannot rewrite (`journald` + off-host forwarding); the shipped
`systemd` unit keeps stdout in the journal.

**Audit is global by decision.** Any authenticated role, `viewer` included, may read
`GET /api/v1/audit` in full: the log names every router and every user, including routers a
viewer has no grant for. Per-router filtering of the audit stream is deliberately not
implemented - the audit log is treated as an operator-visible record of what happened to the
fleet, not as a per-router resource, and a viewer's isolation is enforced on the router and
console APIs, not here. Nothing in the API promises per-router audit scoping; do not grant
`viewer` to someone who must not learn that other routers exist, and do not treat audit as
sensitive per-tenant data in a multi-team deployment (see the §10 limitation on single-team
assumption).

## 9. Operational security checklist

- [ ] `TUNNELGATE_SECRET_KEY` set, backed up somewhere safe, **not** in the repo
- [ ] `TUNNELGATE_COOKIE_SECURE=true` and the panel served over HTTPS only
- [ ] `TUNNELGATE_COOKIE_DOMAIN` is **unset** (host-only cookie); if it is set, the §6 blast-radius
      trade-off has been accepted in writing. It is not needed to open a router: that is the
      `/__tg/launch` hand-off, and `python -m app.cli doctor` warns when the domain cookie is
      set anyway
- [ ] After upgrading, `python -m app.cli doctor` reports `launch config: /__tg/enter is served
      and the gate sees the router cookie`; if it reports FAIL, the generated nginx config is
      stale - run `python -m app.cli render-proxy` (the `tunnelgate-nginx-reload.path` unit
      reloads nginx for you)
- [ ] Admin password is not the one from the docs; rotate after install
- [ ] `sshd -t` passes after installing the drop-in; a second root shell stays open while testing
- [ ] Firewall exposes only 22/tcp (or your SSH port) and 80/443
- [ ] `TUNNELGATE_TRUSTED_PROXIES` names **only** your proxy, and
      `--forwarded-allow-ips` names the same set; if there is no proxy in front, leave both at
      `127.0.0.1` and confirm that a request with a forged `X-Forwarded-For` from another host
      still audits the real peer address
- [ ] Port ranges 20000-30000 bound to the address you configured, not a wildcard (verify with
      `ss -ltn`). Loopback is the default and needs no firewall rule; any other address needs
      `GatewayPorts clientspecified` in the sshd drop-in **and** a firewall rule for the range
      (see [When the tunnel address is not loopback](#when-the-tunnel-address-is-not-loopback))
- [ ] The agent endpoint verifies certificates: `GET /api/v1/settings/agent-endpoint` reports
      `verify_tls: true`, and no router has `tunnelgate.main.tls_verify=0` unless the §7
      trade-off was accepted deliberately
- [ ] Wildcard DNS `*.<domain>` points at the VPS; the certificate covers it
- [ ] Backups include the SQLite file **and** `authorized_keys` (they must stay consistent)
- [ ] Backups include `agent-signing.key` (0600) and `.pub`; `scripts/update.sh` copies them
- [ ] Rotate every router key at least once after the initial rollout to prove the flow
- [ ] Check `/api/v1/audit` for unexpected `router.exchange` rows
- [ ] Back up `<data_dir>/agent-signing.key` **with** the database: without it the panel cannot
      sign agent updates (`503 agent_signing_unavailable`), and restoring a different key means
      installed routers reject every bundle until the installer is re-run on them
- [ ] Remove the demo data (`app.cli seed-demo`) if it was ever loaded

## 10. Known limitations (security-relevant)

1. **A panel RCE can decrypt console keys** - they must be unsealed to be used. Tunnel keys are
   not affected (never stored).
2. **scrypt parameters** are tuned for a login form, not for offline resistance (§6).
3. **MFA is mandatory for panel sign-in as well as for protected opens.** Every account must
   verify a second factor before it gets a panel session: an account with TOTP, passkeys or
   recovery codes (§6) is answered with a challenge, and an account with none is walked through
   TOTP enrolment inside the login flow (no session is written until a code is verified).
   Passkey-only sign-in is available without a password. There is no admin switch to require
   MFA for a role or to re-open password-only sign-in. Opening a console or LuCI additionally
   requires a per-user PIN (§6). WebAuthn depends on the browser (secure context required) and
   on `TUNNELGATE_PUBLIC_URL` naming the public origin.
4. **Per-router ACL is grant-based, not group-based.** `admin` and `operator` reach every
   router; a `viewer` reaches only the routers an admin has granted them (`router_grants`,
   `GET/PUT /api/v1/users/{user_id}/routers`). Groups remain labels, not authorisation
   boundaries, and there is no cross-tenant mode by design - a single-team deployment is the
   assumption, so every `operator` is trusted with the whole fleet. In the merged path layout a
   grant does not limit what a same-origin router script can read with that operator's session
   (§6.2).
5. **The console runs as the installer's chosen user** (root unless a dedicated user could be
   created), so LuCI's own user accounts are bypassed - the panel becomes the router's root
   credential holder. This is inherent to "give me a shell".
6. **Audit is application-level.** A VPS root attacker can edit the DB. Forward the journal.
7. **`luci.open` audit is throttled** - bursty access shows one row per minute per user/router,
   not every request.
8. **The cookie narrowing only covers panel-generated vhosts.** Both drivers do it now:
   the auth subrequest returns `X-Tg-Luci-Cookies`, nginx captures it with `auth_request_set`
   and sends `proxy_set_header Cookie $tg_luci_cookie;`, and `render_caddy_route()` does the
   same through a `vars` handler and `{http.vars.tg_luci_cookie}` - so a
   `PROXY_DRIVER=caddy` deployment is no longer weaker than nginx on this point. It is a
   narrowing, not a strip: the gate injects an agent-minted LuCI session for `admin`/`operator`
   when the router reported one, and otherwise rebuilds the header from LuCI's own session names,
   so the router's UI keeps working while `tg_session` is withheld by omission. What remains
   true: a hand-written vhost, a second proxy added in front of the routers, or anything that
   bypasses the renderer inherits no narrowing. The host-only default (§6) is the control that
   survives all of that; the narrowing is a second layer. Do not enable
   `TUNNELGATE_COOKIE_DOMAIN` and rely on it.
9. **`tg_luci` is a per-router grant, not per-request authorisation.** It is a stateless signed
   cookie (§6) with a 60-minute lifetime: it cannot be revoked individually, it is re-checked
   against the account only (a disabled user is refused), and it keeps working for its full
   lifetime even if the router is deleted - the gate then denies because the router row is gone,
   which is the only revocation path. Rotating `TUNNELGATE_SECRET_KEY` invalidates every one of
   them at once, at the cost of invalidating every console session too. Lower
   `TUNNELGATE_ROUTER_SESSION_TTL_MINUTES` if an hour is too generous for your devices.
10. **The launch ticket store is in-process memory.** Tickets live in a dict with a TTL, like the
    console tickets, so a panel restart drops any hand-off in flight (the operator clicks again)
    and two panel processes behind one address do not share them - the same constraint the
    console already has, and the shipped unit runs one process.
11. **The merged path layout has no origin isolation** (§6.1) **and no router-to-router
    isolation** (§6.2). When `TUNNELGATE_GATEWAY_HOST` equals `TUNNELGATE_PANEL_HOST` the router
    pages are served from the panel's origin, so a hostile or compromised router runs script that
    can use the operator's session - the panel session cookie, the CSRF cookie and every API call
    are reachable same-origin - **and it can read every other router under `/<slug>/` with that
    same session**. The cookie is `HttpOnly` and the router hop strips the `Cookie` header, so the
    router's *server* never holds `tg_session`; that limits exfiltration, not abuse. Per-router
    grants narrow who may open what but do not help here: the operator legitimately holds the
    grants. If any router is less trusted than the panel host - and a cheap internet-facing device
    usually is - use the separate layout.
12. **Passwordless LuCI is full LuCI admin.** When a router agent reports an rpcd session,
    `admin` and `operator` accounts get its `sysauth*` cookies injected by the gate, so they
    reach that router's LuCI with the ACLs the agent granted (every top-level
    `/usr/share/rpcd/acl.d/*.json` group, read+write) without the router's own LuCI password.
    The panel gate and `can_access_router` are then the only access check; `viewer` accounts
    and routers without a reported session keep the browser-cookie fallback and the normal
    LuCI prompt. The session lives in rpcd memory (re-minted after an rpcd restart or reboot),
    and a panel RCE or DB reader can obtain the stored session id, so treat the panel as
    holding router LuCI admin. Revoking/rotating a router's tunnel key deletes the stored
    session id.
13. **Audit is global, not per-router.** Any authenticated account, including `viewer`,
    can read the full audit stream via `GET /api/v1/audit`; rows name routers the account has
    no grant for. This is a deliberate product decision (the audit log is a fleet-wide record,
    not a per-router resource), documented in §8. If a deployment needs per-router audit
    visibility, that is a new feature, not a configuration. Per-router grants still control
    router access, LuCI and the console.
