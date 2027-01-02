# Changelog

All notable changes to TunnelGate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Panel and router are versioned separately: `agent/install.sh` carries its own
`CLIENT_VERSION` (the bootstrap protocol the panel records per router), so a panel patch release
  does not require reinstalling every router.

## [1.12.1] - 2027-01-02

### Fixed

- **Router agent 1.7 reports the console host key on OpenWrt 19.07 and 21.02.** Those releases
  ship dropbear older than 2022.82, so `dropbearkey -y` prints only an MD5 fingerprint line and
  agent 1.6 sent no `console_host_key_fingerprint`; every console open was refused with
  `409 console_host_key_unverified`. The agent now computes the SHA-256 fingerprint from the
  public key line itself (`base64 -d` of the blob, `sha256sum`, raw hex to bytes through
  `awk printf "%c"` under the C locale) and keeps the dropbearkey and ssh-keygen paths as
  fallbacks.

### Changed

- **The router agent is at `CLIENT_VERSION` 1.7.** Agents 1.1 and newer pick it up on their
  next heartbeat; no reinstall is needed. Routers on 1.6 that run OpenWrt 22.03 or newer are
  unaffected.

## [1.12.0] - 2027-01-02

Security release for the findings left after 1.11.5-r1, including a critical fix to the router
agent 1.6 host-key reporting.

### Security

- **Console host keys are reported by the router, not learned by trust on first use.** Agent 1.6
  sends the SHA-256 fingerprint of its own dropbear host key as `console_host_key_fingerprint`
  on the authenticated heartbeat; the panel pins the first well-formed value on the router
  (`Router.console_host_key_fingerprint` / `console_host_key_seen_at`). A console open is
  refused with `409 console_host_key_unverified` (state `host_key_unverified`) while no key has
  been reported, so the dial never runs before the key is known; a later handshake with a
  different key still fails with `console_auth_failed` / `502`. A heartbeat that reports a
  different or malformed key never replaces the pin: the mismatch is logged and an admin clears
  it with `DELETE /api/v1/routers/{id}/console/host-key`, after which the next heartbeat re-pins
  the key the router reports. The old first-open pinning (`record_host_key_pin`) is gone.
- **`scripts/update.sh` backs up `agent-signing.key` (0600) and `.pub`.** They live in the
  data directory, not the database; a restore without them made the panel mint a fresh
  signing key and every router with the old key pinned refuse agent updates until the
  installer was re-run on each one.
- **Weak stored password and PIN hashes are upgraded on a successful check.** After a successful
  password or PIN verification the stored hash is replaced with a fresh one at the current scrypt
  cost (`n=2**16`, 64 MiB) while the plaintext is in hand; a hash already at or above the
  policy is left alone. Applied at panel sign-in, the MFA password re-check, `/api/auth/pin/setup`
  and `/api/auth/pin/change`, and `/api/auth/pin/verify`.
- **Stored scrypt parameters are bounded tighter.** `SCRYPT_MAX_N` is `2**17`, `SCRYPT_MAX_R`
  is 16, `SCRYPT_MAX_P` is 4 and the derived memory ceiling is `SCRYPT_MAX_MEMORY` (160 MiB),
  so a corrupt row that asks for more is treated as invalid rather than honoured.

### Fixed

- **The router agent could not report its dropbear console host key on OpenWrt.** OpenWrt's
  dropbear host-key files are not OpenSSH files and `ssh-keygen -lf` rejects them ("is not a
  public key file"), so agent 1.6 sent an empty fingerprint and a console open would have been
  refused with `console_host_key_unverified` until the key was pinned by hand.
  `dropbear_host_key_fingerprint` now reads the key with `dropbearkey -y -f` (falling back to
  `ssh-keygen -lf` where dropbearkey is absent).

### Changed

- **The router agent is at `CLIENT_VERSION` 1.6.** It verifies bundle signatures with `usign`
  and reports its dropbear console host-key fingerprint on the heartbeat.
  Agents 1.1 and newer pick it up through the normal self-update once the router has
  `agent_pubkey` pinned; **an installed 1.4 router has no pinned key yet, so re-run the
  installer (or rotate the key from the panel) once** to pin it - until then the new agent
  refuses the update (`no agent_pubkey pinned in UCI`). Agent 1.4 ignores the new fields.

### Upgrade notes

- **Routers still on agent 1.5 (or older) cannot open a console until they self-update to
  agent 1.6**, because they do not report their console host key; the panel answers
  `409 console_host_key_unverified`. An agent with `tunnelgate.main.agent_pubkey` pinned picks
  up 1.6 on its next heartbeat.
- Routers whose console host key was pinned by the old first-use TOFU keep that pin: agent 1.6
  reports the same fingerprint, so no action is needed. A router that never had a console
  opened has no pin and reports its key on the next heartbeat.
- The panel's signing key stays in `<data_dir>/agent-signing.key`; the updater now copies it
  into its backup (without it a router's pinned key will not match after a panel rebuild until
  the installer is re-run with the new key).
- Panel-only change otherwise: rebuild the SPA on upgrade as usual.

## [1.11.5-r1] - 2027-01-02

Beta build of 1.11.5 that closes the remaining findings of the security review (items 1-6).

### Security

- **PIN reuse is per panel session.** `user_pin_passes` (new table, one row per user + session)
  replaces the single `last_verified_at` on `user_pins`. A second session of the same account -
  a stolen or shared cookie, another browser - must enter the PIN again instead of inheriting
  the owner's open reuse window, and changing the PIN closes every other session's window.
  Rows for revoked or expired sessions are pruned on write. `PinStatusOut.recently_verified`
  now reports the calling session's window.
- **scrypt cost raised to `n=2**16` (64 MiB working memory).** New and changed passwords and
  PINs are hashed at the new cost; existing `n=2**14` hashes still verify (the parameters
  travel in the stored string). The `maxmem` limit is derived from the hash parameters and
  bounded (`SCRYPT_MAX_N/R/P`) so a corrupted row cannot request unbounded memory.
- **Agent bundle updates are signed, not just checksummed.** A new usign-format Ed25519 key
  (`<data_dir>/agent-signing.key`, 0600, generated on first use) signs every agent bundle; its
  public half is injected into the install script as `TG_AGENT_PUBKEY` and pinned on the router
  as `tunnelgate.main.agent_pubkey`. `desired.agent_update` now carries `signature`
  (base64 usign signature over the bundle bytes) and the download repeats it in
  `X-TunnelGate-Agent-Signature`. Agent 1.5 verifies it with `usign -V` against the pinned
  key and refuses an unsigned bundle, a missing usign, a missing pin or a wrong key. The
  installer installs `usign` best effort and records `tunnelgate.main.installer_usign` so
  `--purge` can remove it. The panel answers `503 agent_signing_unavailable` when its key is
  unusable and logs `agent signing key is unavailable; not advertising an update`.
- **WebSocket compression is off.** Every shipped launcher (`deploy/systemd/tunnelgate.service`,
  `deploy/docker/entrypoint.sh`, `scripts/dev.sh`) passes `--ws-per-message-deflate False` to
  uvicorn, so the console WebSocket no longer negotiates `permessage-deflate` (the CRIME/BREACH
  oracle over keystrokes). nginx `gzip on` for HTTP responses is unchanged.
- **`POST /api/auth/remember` rotates the session bearer and CSRF token.** Both cookies get new
  values on every call (and both old ones stop working); the audit detail gains `"rotated": true`.
- **`POST /api/auth/pin/change` accepts the current PIN as well as the account password.**
  `{pin, password}` or `{pin, old_pin}`; a wrong `old_pin` goes through the same limiter and
  5-failure lockout as `/verify`, and the password path does not consume the PIN attempt budget.
- **`docs/SECURITY.md`** documents the agent-bundle signing key, the per-session PIN window,
  the new scrypt cost, WebSocket compression and the heartbeat SSH-endpoint move (agent 1.3+, panel 1.8.0).

### Added

- **Session inventory and remote sign-out.** `GET /api/auth/sessions` lists the caller's live
  panel sessions (current one marked, with IP, user agent, created/last used/expires);
  `DELETE /api/auth/sessions/{id}` and `POST /api/auth/sessions/revoke-others` revoke them.
  Settings -> Account shows the list with a Sign out button per row and "Sign out other devices".
  `PanelSession.last_used_at` now moves at most once per second on any request, and the audit
  log records `auth.session_revoked` / `auth.sessions_revoked`.
- **Tests** for the new rules: `/pin/change` old-PIN path (`tests/test_pin.py`), an enrolment
  token is not a panel session (`tests/test_mfa.py`), sessions (`tests/test_sessions.py`),
  agent signing (`tests/test_agent_signing.py`, `tests/test_installer.py`), WebSocket
  compression (`tests/test_ws_compression.py`) and agent-update signature headers
  (`tests/test_agent_update.py`).

### Changed

- **The router agent is at `CLIENT_VERSION` 1.5.** It verifies bundle signatures with `usign`.
  Agents 1.1 and newer pick it up through the normal self-update once the router has
  `agent_pubkey` pinned; **an installed 1.4 router has no pinned key yet, so re-run the
  installer (or rotate the key from the panel) once** to pin it - until then the new agent
  refuses the update (`no agent_pubkey pinned in UCI`). Agent 1.4 ignores the new fields.
- Version strings may now carry a `-rN` beta suffix (`1.11.5-r1`); the version tests parse it,
  order `-rN` above its base version in the changelog and accept it in every documented pin.

### Upgrade notes

- New table `user_pin_passes` is created by `init-db` / startup `create_all`; no `ALTER TABLE`
  is required.
- Re-run the router installer once per router to pin the agent-signing public key before
  agent 1.5 can self-update. The panel's signing key stays in `<data_dir>/agent-signing.key`
  (back it up with the database; without it a router's pinned key will not match after a
  panel rebuild until the installer is re-run with the new key).
- Panel-only change otherwise: rebuild the SPA on upgrade as usual.

## [1.11.5] - 2026-12-31

### Changed

- **A second factor is now mandatory for every panel sign-in.** A password alone never yields
  a session: `POST /api/auth/login` answers with an MFA challenge for an account that has a
  factor, and with a new enrolment challenge (`mfa_enrolment_required`, no cookies) for an
  account that has none. The challenge token is single-use, lives 5 minutes, is burned after
  5 failures and is bound to its purpose: an enrolment challenge is only accepted by the
  enrolment routes, a login challenge only by the verify routes.
- **Enrolment during sign-in.** `POST /api/auth/mfa/enrol/totp/setup` (the challenge token
  plus the account password re-checked) returns the TOTP secret and QR code, and
  `POST /api/auth/mfa/enrol/totp/enable` (the first code) enables the factor, issues ten
  recovery codes once and completes the sign-in by writing the session cookies. No session
  exists until that last step. The SPA login card walks an account through the same three
  steps: password, "Two-factor authentication is required", then the QR/secret/code form
  and the one-time recovery-code modal.
- **Session cookies are written only after a second factor is verified** - for TOTP,
  recovery codes, passkeys and the enrolment routes alike. The audit log records
  `auth.mfa_enrolment_required` when a password-only account is sent to enrolment.

### Upgrade notes

- Panel-only release: no database changes, no agent changes (`CLIENT_VERSION` stays 1.4),
  no new settings. Rebuild the SPA on upgrade as usual.
- Existing sessions keep working until they expire; the rule applies to every new sign-in.
- An account that signs in without a factor is now taken to TOTP enrolment instead of
  reaching the panel. Operators who set up an authenticator app from Settings keep the
  normal "enter your code" step.

## [1.11.4] - 2026-12-31

### Fixed

- **Account menu clipped by the sidebar.** The menu now renders in a portal positioned
  against the account button instead of inside the scrolling rail, so it is not cut off
  at the sidebar edge; the rail no longer shows a horizontal scrollbar and the account
  button shows the display name, username and its initials.

### Changed

- **Graphite and teal palette.** Replaced the violet-navy theme with a graphite and teal
  palette and removed every gradient: the accent logo tile is a solid fill, the mesh
  background and the decorative login glow are gone, the xterm ANSI palette uses the
  theme tokens (no purple), and the favicon/theme-color follow the new accent. Both the
  dark and light themes keep WCAG AA contrast.

### Upgrade notes

- Panel-only release: no database changes, no agent changes (`CLIENT_VERSION` stays 1.4),
  no new settings. Rebuild the SPA on upgrade as usual.

## [1.11.3] - 2026-12-31

### Added

- **In-panel update notice.** `GET /api/v1/update` asks the GitHub releases API for the latest
  TunnelGate tag, caches the answer for six hours (five minutes after a failure), times out
  after 5 s and follows no redirect. While a newer version exists the SPA shows a dismissible
  notice below the top bar with a link to the release notes, and Settings -> Panel gains a
  read-only Updates card with the running version, the last check time and its result.
  `TUNNELGATE_CHECK_FOR_UPDATES=0` disables the outbound lookup for air-gapped panels and
  `TUNNELGATE_UPDATE_CHECK_URL` points it at a mirror; both are plain environment variables
  rather than `Settings` fields, so the settings inventory stays at 68. Installing anything
  remains a deliberate `scripts/update.sh` run by an operator.

### Changed

- **Refreshed panel design.** The web UI uses a new dark violet-navy palette with a light
  variant, a faint mesh background, grouped navigation in a labelled sidebar (icon-only on
  small screens) and a glass top bar with pill fleet counters. Solid accent and danger fills
  moved to dedicated `--tg-accent-fill` / `--tg-danger-fill` tokens so white button text
  keeps WCAG AA contrast; radii were tightened to 6/8/10/14 px. No route, API or behaviour
  changes.

### Upgrade notes

- Panel-only release: no database changes, no agent changes (`CLIENT_VERSION` stays 1.4),
  no new settings. Rebuild the SPA on upgrade as usual.

## [1.11.1] - 2026-12-30

### Added

- **Failed sign-in summary on the Audit page.** `GET /api/v1/audit/failed-logins` (any
  authenticated role, same access rule as the audit stream) aggregates refused password, MFA
  and PIN attempts over `window_hours` (default 24, 1-168) from the existing
  `auth.login_failed`, `auth.mfa_failed` and `auth.pin_failed` rows: counts per kind, refusal
  reasons, the ten busiest source IPs with how many usernames each tried and the ten newest
  attempts. Passwords are never included. The Audit page shows the same data in a **Failed
  sign-ins** card with a 1 hour / 24 hours / 7 days window selector.
- **Installer integrity is pinned on the router.** The install command returned on router
  creation, key rotation and `GET /api/v1/routers/{id}/script` now carries the SHA-256 of the
  exact rendered installer (`H='...'`). Before running it, the router checks `sha256sum` is
  available and that the downloaded file matches, deleting the file and exiting on mismatch or
  when `sha256sum` is missing. A truncated or substituted download no longer runs.

### Fixed

- **The checksum test no longer trips the gitleaks secret scan.** The fake high-entropy token
  literal assigned to `token` in `tests/test_routers.py` was reported as a generic API key by
  the GitHub Actions `secret scan (gitleaks)` job; the test now reads the token back from the
  command it checks instead of repeating the literal, without widening the allowlist.

### Upgrade notes

- Panel-only release: no database changes, no agent changes (`CLIENT_VERSION` stays 1.4),
  no new settings.

## [1.11.0] - 2026-12-29

### Added

- **Per-user PIN step-up for console and LuCI.** Opening a console or a router's LuCI now
  requires the account to have MFA enrolled and a per-user 6-digit PIN, entered within the
  reuse window. The PIN is a step-up on top of the panel session (the session still signs the
  caller in; the panel sign-in flow is unchanged), hashed with scrypt in the new `user_pins`
  table. New routes `GET /api/auth/pin`, `POST /api/auth/pin/setup`, `POST /api/auth/pin/verify`
  and `POST /api/auth/pin/change`; setup and change re-check the account password, and an
  account without MFA gets `403 mfa_required`. Five consecutive wrong PINs lock it for five
  minutes (`423 pin_locked`), and verify is limited to 10 attempts per minute per IP and per
  user. Every step is audited as `auth.pin_set`, `auth.pin_changed`, `auth.pin_verified` or
  `auth.pin_failed`.
- **Configurable PIN reuse window.** `TUNNELGATE_PIN_REUSE_SECONDS` (default 60, `0` asks on
  every open, capped at 3600 by a validator) controls how long a verified PIN unlocks the next
  console/LuCI open. The effective value is exposed as `pin_reuse_seconds` in
  `GET /api/v1/config` and `PinStatusOut.reuse_seconds`.
- **PIN card in Settings → Account and the `/pin` step-up page.** The account card shows
  whether a PIN exists, whether the reuse window is open, and offers Set PIN / Change PIN.
  Opening a console or LuCI with a missing, stale or locked PIN (or without MFA) sends the
  browser to `/pin` with the router and return path, which runs setup or verification and
  returns to the open that was asked for.

### Fixed

- **LuCI `cgi-download`/`cgi-exec` calls now authorize and do not 502 through the gateway.**
  LuCI's graph downloads and the package manager (`/cgi-bin/cgi-download`, `cgi-exec`) failed
  because the agent's rpcd session had no `cgi-io` scope, and uhttpd's `Content-Length` plus
  `Transfer-Encoding: chunked` reply was rejected by nginx 1.23+ as a 502. The agent now grants
  only the four `cgi-io` tuples LuCI needs (`download:read`, `exec:read`, `upload:write`,
  `backup:read`) on new sessions and completes a live stored session in place; nginx asks
  `/cgi-bin/cgi-*` over HTTP/1.0 in both subdomain and path mode; LuCI's CSP allows `blob:` for
  graph images. `docs/INSTALL_ROUTER.md` now names agent 1.4.
- **The row action menu is no longer clipped inside scrolling cards.** `ActionMenu` renders
  in a portal with fixed positioning and flips/clamps to stay inside the viewport, so the last
  row's menu in Settings → Users is reachable.

### Changed

- The router agent is at `CLIENT_VERSION` 1.4. Agents 1.1 and newer pick it up through the
  normal self-update on the next heartbeat; older agents still need the installer re-run.
- `GET /__tg/auth` also requires MFA+PIN for the panel-session credential; the `tg_luci`
  router-cookie path only requires MFA and a configured PIN, because that cookie was minted
  after a verified PIN and must not break when the reuse window lapses.

### Upgrade notes

- New table `user_pins` is created by `init-db` / startup `create_all`; no `ALTER TABLE` is
  required.
- Existing accounts must enrol MFA and set a 6-digit PIN under Settings → Account before they
  can open a console or a router's LuCI. Panel sign-in itself does not change.
- Router agents 1.1–1.3 self-update to 1.4 on the next heartbeat; no installer re-run is
  needed for the cgi-io and graph fixes.

## [1.10.0] - 2026-12-25

### Added

- **The web console is usable on a phone.** A touch keyboard has no Ctrl, Alt, Esc, Tab
  or arrow keys, so an open shell now gets an on-screen **phone key bar** under the
  terminal: sticky **Ctrl** / **Alt** (toggle, apply to the next key and reset),
  **Esc**, **Tab**, the four arrows, **Home/End**, **PgUp/PgDn**, **Shift+Tab**,
  **Enter**, **Backspace**, one-tap **^C / ^D / ^Z / ^L**, and a symbol row
  (`| ~ / - $ & > \`). The keys send the same bytes xterm sends, including the
  application-cursor-keys form when a full-screen program enables it, and tapping a
  key keeps focus in the terminal so the soft keyboard stays open. Implemented in
  `web/src/lib/consoleKeys.ts` (pure, tested) and `web/src/components/ConsoleKeyBar.tsx`.

### Changed

- **Mobile layout.** Below 768 px the primary navigation becomes a fixed 56 px bottom
  bar, the app root uses `100dvh` so the terminal fills the phone screen, toasts move
  clear of the bottom bar, and the console's page/session list tighten up (shorter
  horizontally scrolling session table, hidden idle-limit hint, 12 px terminal with
  1.3 line height). The xterm textarea is 16 px so iOS Safari does not zoom the page
  when the terminal takes focus. Desktop layout is unchanged; the key bar collapses to
  a single row above the terminal footer.
- `docs/UI.md` (§5.5) and `docs/README.md` describe the key bar and the small-screen
  layout; the version pins in the install documents now name v1.10.0.

### Upgrade notes

Frontend-only; no database, setting or router change. Existing agents keep working
unchanged. Rebuild `web/dist` or re-run the updater as usual.

## [1.9.0] - 2026-12-25

### Added

- **"Keep this device signed in" prompt after sign-in.** After any successful sign-in
  (password, second factor or passkey) the login screen now asks whether to keep this device
  signed in for `TUNNELGATE_REMEMBER_SESSION_TTL_MINUTES` (default `14400`, ten days). Answering
  yes calls the new `POST /api/auth/remember` with `{"remember": true}`, which moves the
  session row's expiry and **both** cookie `Max-Age` values to that period and answers
  `SessionOut`; answering no leaves the normal `TUNNELGATE_SESSION_TTL_MINUTES` (720, twelve
  hours) session in place. The endpoint is session- and CSRF-protected, records an
  `auth.remember` audit row (`{"remember": bool, "minutes": int}`), and with
  `{"remember": false}` puts an extended session back on the default TTL. `SessionOut` now
  carries `remember_ttl_minutes` so the SPA names the exact period instead of hardcoding it.
  New setting: `TUNNELGATE_REMEMBER_SESSION_TTL_MINUTES` (default `14400`).

### Changed

- `docs/API.md` documents `POST /api/auth/remember` and `remember_ttl_minutes`;
  `docs/CONFIGURATION.md`, `docs/INSTALL_SERVER.md` and `deploy/env/tunnelgate.env.example`
  document the new setting (67 settings now); `docs/UI.md` describes the prompt and
  `docs/SECURITY.md` lists `auth.remember` in the audit table.

### Upgrade notes

No database change and no router change. Existing sessions keep their current expiry until the
prompt is answered. Set `TUNNELGATE_REMEMBER_SESSION_TTL_MINUTES` to a value above
`TUNNELGATE_SESSION_TTL_MINUTES`; the default is ten days.

## [1.8.0] - 2026-12-24

### Added

- **The panel can move its SSH endpoint without reinstalling routers.** A router installed
  before the panel moved kept dialling the old ssh address: its heartbeat still reached the new
  panel (the heartbeat URL is adopted from `desired.heartbeat_url`), but the reverse tunnel never
  came up, so LuCI and the console stayed unreachable while the router showed as connected. The
  heartbeat response's `desired` payload now also carries `ssh`
  (`host`, `port`, `username`, `host_key_fingerprint`, `host_key_type`), the same endpoint the
  bootstrap exchange hands out, and the agent (`CLIENT_VERSION` `1.2` -> `1.3`, agents from 1.1
  self-update) adopts it. Before writing anything it fetches the new host's keys with
  `ssh-keyscan` and checks them against `host_key_fingerprint`; a wrong key, an unreachable
  host, a missing fingerprint or a malformed value leaves the stored UCI endpoint untouched and
  logs the reason. On a match it rewrites `tunnelgate.main.ssh_host`, `ssh_port` and `ssh_user`,
  replaces that host's line in `known_hosts` with the verified key, and signals the running
  `ssh-loop` so procd respawns it and dials the new endpoint at once. The unchanged endpoint is
  a no-op (no keyscan, no write, no reconnect). `desired.ssh` follows `TUNNELGATE_SSH_HOST` /
  `TUNNELGATE_SSH_PORT` / `TUNNELGATE_SSH_USER` and `TUNNELGATE_SSH_HOST_KEY_PATH` (the
  fingerprint is `None` when the configured public key cannot be read, in which case the router
  refuses to move).
- **`ssh-loop` handles `SIGTERM` while connected.** It now runs `ssh` in the background and
  waits on it, and the signal handler stops the child before exiting. Under dash/busybox ash a
  trap only fires once the foreground child exits, so a connected loop used to ignore `SIGTERM`
  and kept its old reverse forwards alive; that is what makes the panel-driven endpoint change
  (and procd's restart) take effect immediately rather than after the next drop.

### Changed

- `docs/API.md` documents `desired.ssh` in the heartbeat response; `docs/INSTALL_SERVER.md`
  "Moving the panel without re-installing routers" covers the SSH endpoint alongside
  `heartbeat_url`; `docs/INSTALL_ROUTER.md` and `agent/README.md` describe agent 1.3
  (`CLIENT_VERSION`), the fingerprint check and the reconnect; `docs/ARCHITECTURE.md`,
  `docs/OPERATIONS.md` and `docs/SECURITY.md` note that `desired` also carries the SSH endpoint
  (never `verify_tls`).

**Upgrade note:** no database change. Existing 1.2 agents self-update to 1.3 on their next
heartbeat; a router whose panel moved adopts the new SSH endpoint from the first heartbeat that
answers with it, provided its old config can still reach the panel's API (heartbeat) and the
new sshd's host key matches `TUNNELGATE_SSH_HOST_KEY_PATH`, and the panel's `TUNNELGATE_SSH_HOST`
and `TUNNELGATE_SSH_PORT` name the endpoint routers should dial.

## [1.7.4] - 2026-12-19

### Added

- **Real client IP behind an edge proxy.** When TunnelGate's own nginx sits behind another
  proxy (for example NPMplus at `192.0.2.10`) that appends the client address to
  `X-Forwarded-For`, TunnelGate nginx used to append its own peer (the edge) and the panel
  recorded the edge address in `client_ip`, the audit log and rate limits. `scripts/quick-install.sh`
  takes a repeatable `--edge-proxy ADDR` (also a comma-separated list; a bare IP or CIDR
  network, no scheme/port/hostname). With it, the rendered panel vhost
  (`deploy/nginx/tunnelgate-behind-proxy.conf`) and, in the separate gateway layout, the
  gateway vhost (`deploy/nginx/tunnelgate-gateway-behind-proxy.conf`) receive
  `set_real_ip_from <ADDR>;` (one line per address), `real_ip_header X-Forwarded-For;` and
  `real_ip_recursive on;` after `server_name`. nginx's `http_realip_module` makes
  `$remote_addr` the real client before TunnelGate nginx appends it to `X-Forwarded-For` and
  passes it to uvicorn; the app defaults (`TUNNELGATE_TRUSTED_PROXIES=['127.0.0.1','::1']`,
  `TUNNELGATE_FORWARDED_ALLOW_HOPS=1`) stay unchanged. Without `--edge-proxy` the marker line
  in the vhost renders as a comment explaining that the audit log records the edge proxy's
  address, not the client's, and how to fix it (the template keeps a commented example, and
  `TUNNELGATE_TRUSTED_PROXIES` still lists only loopback because nginx itself is the panel's
  only peer). Requires nginx built with `--with-http_realip_module` (Debian/Ubuntu nginx does).
- **Router-reported LAN IP.** `RouterOut` (and therefore `GET /api/v1/routers`,
  `GET /api/v1/routers/{id}` and the bootstrap exchange response where applicable) gains a
  nullable string field `lan_ip` - the router's own LAN address (for example `br-lan`
  `192.168.50.150`) reported by the agent. The agent reports `lan_ip` in both the bootstrap
  exchange request (`BootstrapReport`) and every heartbeat (`HeartbeatIn`), and its
  `CLIENT_VERSION` is bumped `1.1` -> `1.2`; agents from 1.1 onward self-update
  automatically, so a 1.1 agent pulls 1.2 on its next heartbeat and starts reporting `lan_ip`.
  `client_ip` keeps its meaning - the observed source address of the request, now the real
  client after the nginx realip fix. The web UI shows the LAN IP as `LAN IP` before `Reported IP`
  in the router detail's Host facts, shows `lan_ip` and `client_ip` under the hostname in the
  router list, and the API `q` filter also matches `lan_ip`. LAN IP is purely informational
  and is not used for routing or security decisions (the router can report anything; same trust
  level as hostname/model).

### Changed

- `docs/INSTALL_SERVER.md` §7 covers a proxy in front of this host's nginx (realip), the new
  `--edge-proxy` option and its failure mode; `docs/SECURITY.md` §7 describes the two trust
  layers (nginx realip and the app's loopback `TRUSTED_PROXIES`); `docs/API.md`,
  `docs/INSTALL_ROUTER.md`, `docs/UI.md` and `docs/OPERATIONS.md` document `lan_ip`,
  agent 1.2 and edge-proxy troubleshooting.

**Upgrade note:** existing installs should re-run `scripts/quick-install.sh` (or add the
realip block to their panel vhost by hand / pass `--edge-proxy`). The database needs a new
nullable column `routers.lan_ip`: `ALTER TABLE routers ADD COLUMN lan_ip VARCHAR(64);`
(`python -m app.cli check-schema` prints it). Router agents 1.1 self-update to 1.2
automatically on their next heartbeat.

## [1.7.3] - 2026-12-19

### Added

- **The panel can run as a custom unprivileged account.** `scripts/quick-install.sh` and
  `scripts/setup-server.sh` take `--run-as NAME` (for example `--run-as tgpanel`): the account is
  created passwordless and shell-less if missing, owns the data directory (default
  `/var/lib/NAME/data`), the generated routes and the database, and the systemd unit is rendered
  with `User=`/`Group=NAME`. The account the **routers** log in as stays the unprivileged
  `tunnelgate` account in every mode. Because the panel's `0700` data directory is not
  traversable by `tunnelgate`, both installers add
  `/etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf` with `AuthorizedKeysFile none`,
  `AuthorizedKeysCommand /bin/cat <authorized_keys>` and `AuthorizedKeysCommandUser NAME` for
  the same `Match User tunnelgate` block; the shipped `deploy/sshd/tunnelgate.conf` is unchanged.
  `--data-dir DIR` picks the data directory explicitly; a path under `/tmp` or `/var/tmp` is
  refused because the shipped unit sets `PrivateTmp=yes`.
- **The panel follows the reader account.** `app/services/keys.py` learns the account sshd reads
  `authorized_keys` as from the installed drop-in(s) (`AuthorizedKeysCommandUser`, else
  `TUNNELGATE_SSH_USER`) and keeps the file and `.ssh` owned by that account; `app.cli doctor`
  judges readability as that account instead of reporting a false failure for a custom panel
  user.

## [1.7.2] - 2026-12-18

### Added

- **SSH on a public port other than 22.** `scripts/quick-install.sh` and `scripts/setup-server.sh`
  take `--ssh-port N`: sshd keeps 22 listed (a `Port 22` + `Port N` drop-in, plus an
  `ssh.socket` drop-in on socket-activated hosts) so the operator's own session survives, and
  `TUNNELGATE_SSH_PORT=N` is written to the environment file. Neither script opens the port in
  ufw or configures an edge proxy - a forwarded port or stream passthrough stays the operator's
  job, and the help/install summary says so.
- **Accidental key reissue is refused.** `POST /api/v1/routers/{id}/rotate-key` now requires
  `?confirm=true` for a router that already has a key and answers `409
  rotate_confirmation_required` (with `details.requires_confirmation`) otherwise, leaving the
  key, status and listeners untouched. A router that never exchanged a key still rotates on a
  plain request. The audit row records whether the rotation was confirmed. In the UI, rotating
  an installed router asks for the router's name to be typed first - the same pattern as delete.

### Changed

- `docs/CONFIGURATION.md` Trap 13 now covers the SSH **port**: only the host falls back to the
  public origin, a TLS-terminating 443 proxy is not an SSH listener, and a panel behind one
  needs a forwarded port (or stream passthrough) with `TUNNELGATE_SSH_HOST` and
  `TUNNELGATE_SSH_PORT` naming that endpoint.

## [1.7.1] - 2026-12-18

### Fixed

- **New routers now receive their console SSH key without a manual step.** The console key pair
  was created lazily only when `POST /routers/{id}/console/start` ran, but the UI offered the
  Console entry only after `console_ready` was true - so a newly added router could never reach
  the endpoint that created its key (`console_key_serial` stayed 0, `console_installed_at` NULL,
  and the heartbeat delivered no `console` registration). The panel now issues the console key
  at bootstrap exchange, and a heartbeat backfills it for routers added before this release (or
  after a `TUNNELGATE_SECRET_KEY` rotation) in the same response that delivers the registration.
  The Console page and menu are reachable while a router is online, even when the key is still
  missing, and the gate explains what happens next; `console_not_installed` and `console_no_key`
  now have explicit messages.

## [1.7.0] - 2026-12-15

### Added

- **Automatic agent self-update.** The panel ships a deterministic, checksummed tar.gz bundle
  of the router agent (`POST /api/v1/routers/{id}/agent-update`, authenticated with the same
  router API token as the heartbeat) and advertises it in the heartbeat response's
  `desired.agent_update` (`version`, `url`, `sha256`) while a router reports an older
  `client_version`. The agent verifies the archive checksum, the member list and every
  per-file checksum (busybox `tar`, `gzip` and `sha256sum`, no `base64`), replaces its own
  scripts atomically and bumps `tunnelgate.main.client_version`; the ssh loop keeps running and
  the procd heartbeat loop re-reads the heartbeat script on its next 60 s iteration, so an
  upgrade does not drop the tunnel or any console session. Existing agents older than 1.1 do
  not understand `desired.agent_update` and still need one installer re-run or key rotation.
- `RouterOut` reports `agent_version` (the version this panel ships) and
  `agent_update_available`; the router page's Agent card shows when an update is pending.
- Router agent 1.1 (`CLIENT_VERSION` in `agent/install.sh`).

### Changed

- The heartbeat `desired` payload now carries `agent_update` in addition to `heartbeat_url`.
  `verify_tls` is still not part of it.
- A deployment without the `agent/` tree (e.g. a container image built without it) serves no
  update: the panel omits `desired.agent_update` and the endpoint answers `503
  agent_bundle_unavailable`.

## [1.6.0] - 2026-12-15

### Added

- **Passwordless LuCI access, with the SSH tunnel key as the trust anchor.** Routers no longer
  have to share or type their own LuCI passwords. The router agent mints an rpcd/ubus session
  locally (`session create {"timeout":0}`, a random `token`, `username=root`, grants for the
  `ubus`, `uci` and `file` scopes plus every top-level group from
  `/usr/share/rpcd/acl.d/*.json`), stores its id in UCI as `tunnelgate.main.luci_sid`, reuses
  it while `session get` still returns its token (re-mints after an rpcd restart or reboot) and
  reports it in the heartbeat body as `luci_session` (32 lowercase hex). The panel stores it
  in a new `router_luci_sessions` table; revoking or rotating the router's tunnel key deletes
  the row, as does an empty `luci_session`.
- The gate's `GET /__tg/auth` response now carries `X-Tg-Luci-Cookies`, the complete
  `Cookie` header to send to the router's LuCI. For `admin` and `operator` on a router with a
  stored rpcd session it injects `sysauth=<sid>; sysauth_http=<sid>; sysauth_https=<sid>`, so
  opening LuCI goes straight in without a LuCI password. Otherwise - `viewer` accounts, a
  router without a reported session, or a failed rpcd mint - it rebuilds the header from the
  browser's own `sysauth*` cookies (cookie-safe values only), so the normal LuCI login still
  works. `tg_session` never reaches the router.
- The nginx renderer (subdomain and path modes, plus the reference template) captures the header
  with `auth_request_set $tg_luci_cookie $upstream_http_x_tg_luci_cookies;` and sends
  `proxy_set_header Cookie $tg_luci_cookie;`; the Caddy renderer uses a `vars` handler in the
  auth 2xx branch and `{http.vars.tg_luci_cookie}`. `doctor` gained a `luci auto-login` check
  that warns when older generated routes lack the capture.
- Heartbeat docs, API docs, architecture diagrams/data model, security model, router install
  guide, agent README and the CLI table list now cover the rpcd session; the README lists
  passwordless LuCI as a known limitation (full LuCI admin is granted to admin/operator).

### Changed

- **Existing routers need a reinstall (or key rotation) to use passwordless LuCI.** The agent is
  embedded in the panel and served by `agent/install.sh`; a panel upgrade alone does not update
  a router already installed. Re-run the install command for the router after upgrading.
- Version 1.6.0.

## [1.5.1] - 2026-12-15

### Fixed

- **Adding a second passkey from a phone no longer fails silently.** Passkey registration
  options carried the account's existing credentials in `excludeCredentials`. A synced
  passkey (Google Password Manager, iCloud Keychain) is present on every device signed in to
  the same account, so Android Chrome rejected the next registration with `InvalidStateError`
  before the approval prompt and no credential ever reached the server. New passkeys are
  created normally; uniqueness by credential id is still enforced when the response is
  verified. The UI now also names `InvalidStateError`, `NotSupportedError` and `SecurityError`
  instead of a generic failure.

## [1.5.0] - 2026-12-15

### Added

- **Multi-factor authentication: TOTP, passkeys (WebAuthn) and recovery codes.** Accounts can
  enrol an authenticator app and/or one or more passkeys under Settings → Account. When a factor
  is enrolled, `POST /api/auth/login` returns an MFA challenge instead of a session; the second
  step accepts a 6-digit TOTP code, a single-use recovery code or a passkey assertion. Enabling
  TOTP issues ten recovery codes once; they can be regenerated. Deleting a passkey, disabling
  TOTP and regenerating recovery codes all re-check the current password. Challenges live five
  minutes, are bound to the password step and are burned after five failed attempts.
- **Passwordless sign-in with a passkey.** The login page has a "Sign in with a passkey" mode:
  the username is enough, no password is verified. Unknown accounts, disabled accounts and
  accounts with no passkey all get the same 400 answer, so the flow is not a username oracle.
- New dependency: `webauthn>=3.0,<4.0` (py_webauthn) and `segno>=1.6,<2.0` for the TOTP QR.
  Four new tables (`user_totp`, `webauthn_credentials`, `recovery_codes`, `mfa_challenges`)
  are created by `init-db` / startup `create_all`; no ALTER TABLE is required.

## [1.4.1] - 2026-12-15

### Fixed

- **`doctor` no longer blames the routes include when `nginx -t` cannot read the TLS key.**
  `update.sh` runs `doctor` as the panel's service account; `nginx -t` then stops at
  `ssl_certificate_key` (the private key is 0600 root:root) before printing "syntax is ok",
  and the routes-include check reported FAIL with an include-placement fix for a correct
  config. It now reports a WARN naming the unreadable file and sends the operator to root.
  Observed on the live host while deploying 1.4.0.

## [1.4.0] - 2026-12-15

Security hardening from the December 2026 penetration test of a live deployment.
Every item below is either a code change or a documented operational requirement.

### Security

- **Password policy raised from 8 to 12 characters, plus composition checks (WP-3).**
  `password_problem()` now rejects passwords shorter than 12 characters, leading or trailing
  whitespace, the password equal to the username, fewer than two of letters/digits/symbols, and
  a built-in list of 54 common passwords. Applied to user creation/update, self-service
  password change and `seed-admin`. Login is unaffected, so existing accounts keep working.
  Both installers now guarantee a digit in the generated admin password (base64 could otherwise
  draw an all-letter string, which the new rule would reject).
- **Version moved out of the health response body (WP-6).** `GET /api/v1/health` now returns
  only `{"status": "ok", "time": ...}` and reports the version in the
  `X-TunnelGate-Version` response header (a `HEAD` route is served too). `update.sh` reads
  the header first and falls back to the old body field for older panels.
- **Duplicate security headers removed from nginx (WP-7).** The shipped vhosts hide the
  application's copy of `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and
  `Permissions-Policy` and emit each exactly once at server level; the `/assets/` location
  emits exactly one `Cache-Control` (the nginx rule previously emitted two). Guarded by
  `tests/test_proxy.py`, including a real-nginx header count.
- **Agent-endpoint probe is SSRF-guarded (WP-8).** By default every address the target
  resolves to must be globally routable; loopback, RFC 1918/ULA, link-local, CGNAT and reserved
  ranges are refused before any HTTP request. `TUNNELGATE_AGENT_PROBE_ALLOW_PRIVATE=true`
  opts in for a panel that lives on a private network (LAN deployments must set it to probe a
  LAN endpoint).
- **Reload commands no longer run through a shell.** `shell=True` was removed from the sshd
  reload and the proxy manager; commands are split with `shlex.split` and executed as an argv
  (`create_subprocess_exec`). Shell pipes, redirection, `&&` and variable expansion no longer
  work in `TUNNELGATE_PROXY_RELOAD_COMMAND`/`TUNNELGATE_SSHD_RELOAD_COMMAND`; external reload
  scripts should be an executable file. `doctor` warns when a command contains shell syntax.

### Documentation

- **LAN perimeter (WP-1).** `docs/INSTALL_SERVER.md` §2 documents restricting the
  plain-HTTP listener (`:80`, and the behind-proxy `:8089` fallback) to the reverse proxy's
  address with nftables or ufw, with a verification step.
- **Audit log scope (WP-5).** The audit stream is global by design: every authenticated role,
  `viewer` included, reads all rows, including routers without a grant. Documented in
  `docs/SECURITY.md` §8 and §10 item 12, `docs/API.md` Audit, and `docs/OPERATIONS.md` §7.
- **External services (WP-2).** `docs/OPERATIONS.md` §7 notes that a third-party proxy's
  `external-controller` API on a router is outside TunnelGate and must be hardened or accepted
  on the router.
- **Edge TLS flake (WP-9).** Already documented in `docs/OPERATIONS.md` (alert 112 /
  unrecognized name).
- **Operator docs** cover the 66 settings count, the new probe flag, argv-only reload commands,
  password policy, and keeping install tokens out of argv/logs on the router.

## [1.3.2] - 2026-12-13

A patch release for the two things that make a router's own web interface unusable through the
panel, plus the console that never opened. All three were found by driving the real stack against
an OpenWrt 25.x device running dropbear, and none of them could be seen by
reading the code: each one degrades into a page that renders *almost* correctly, which is
why they survived 1.3.0 and 1.3.1.

### Fixed

- **The router console never authenticated.** The `authorized_keys` line the heartbeat installs for
  the panel's console key carried `from="127.0.0.1"`. That is valid OpenSSH; dropbear does not
  implement the option at all, and it answers an option it does not know by **discarding the whole
  line** (`Bad public key options`), not just the option. The router therefore rejected the panel's
  key while the panel had already recorded it as installed, so the Console button failed with
  `console_auth_failed` and nothing on either side said why. Measured on the device: the same line
  with `from=` fails public-key auth, the same line without it opens a shell. Nothing is lost by
  dropping it - the panel dials the router's console listener on the router's own loopback, so the
  peer address is already `127.0.0.1` and cannot be spoofed from off the device. Same failure
  class as the `permitopen="none"` option fixed in 1.3.1: an option the target does not parse
  silences the key rather than narrowing it.
- **LuCI answered 403 to a browser that had just signed in.** The generated router location sent
  `proxy_set_header Cookie "";`, deleting every cookie on the way to the device. LuCI identifies a
  signed-in session by `sysauth_http` (plain HTTP) or `sysauth_https` (TLS), so the operator got
  the login form back on every page. The header is now rebuilt from those three names only: the
  panel's session cookie is withheld by **omission**, not by erasure. Both drivers had the bug -
  the Caddy route now sets the same narrowed value through Caddy's own placeholder syntax
  (`{http.request.cookie.*}`, confirmed against the upstream replacer source).
- **LuCI kept its URL builder at the gateway root.** The path-prefix rewriting matched only the
  JSON spelling without a space (`"scriptname":"\/...`), while the device measured here emits
  `"scriptname": "\/cgi-bin\/luci"` **with** one. Nothing was rewritten, `luci.js` kept calling
  `/cgi-bin/luci/admin/ubus` and `/ubus/` at the gateway root, and every page rendered its shell
  and menu but no view - "No related RPC reply" in the browser and `405` rows in the access log.
  Both spellings are emitted now; a second space cannot occur because LuCI builds that JSON with a
  fixed separator.
- **A router's Status page had an empty body.** LuCI builds one path twice: `luci.js` derives URLs
  from `L.env.resource` (where the prefix is correct and must stay), but the status views list
  their include files **from disk** with `fs.list('/www' + L.resource('view/status/include'))`.
  With the prefix that becomes `/www/<slug>/luci-static/resources/view/status/include`, which does
  not exist on the router; rpcd answers `NotFoundError`, no include is rendered, and the page stays
  blank while the shell, the menu and every asset load correctly. Stripping the prefix from
  `L.resource` would fix the include list and break all 15 icons, so the generated location
  splices a small script in at `</head>` that rewrites exactly `/www<prefix>/` to `/www/` inside
  `XMLHttpRequest` bodies - `sub_filter` only sees responses, and this is a request. Measured
  result: 19.5 kB of Status page with hostname, model, firmware and 15 icons, while
  `/admin/system/system` (42 kB), `/admin/network/network` (31 kB) and
  `/admin/status/routes` (7 kB) stay byte-identical, because they never call `fs.list` on a
  resource path.
- **A router's LuCI pages carried the panel's Content-Security-Policy.** Declaring any
  `add_header` inside a `location` discards every one the enclosing `server` block declared, so a
  generated router location inherited nothing - except that the panel's CSP was the one thing it
  did inherit when it declared nothing at all. LuCI needs both `'unsafe-inline'` (two inline
  `<script>` blocks in the page it serves) and `'unsafe-eval'` (`luci.js` builds every class with
  `eval`), and it silently stayed on "Loading view…" without them. Router locations now declare
  their own header set, with a CSP written for LuCI.
- **`agent/install.sh` and the heartbeat library had drifted apart.** The installer embeds a
  verbatim copy of `agent/lib/heartbeat.sh`, and the console-key fix landed in one and not the
  other. A guard test now compares the two bodies.

### Changed

- **`app/security.py::console_authorized_key_line` no longer takes an address.** The
  `from_address` parameter was dead - no caller passed it - and its default was the very option
  that broke the console. The docstring now records dropbear's actual recognised option set and
  what it does with everything else.
- **Documentation corrected where it still promised a `from=` restriction:** `docs/INSTALL_ROUTER.md`
  described the console key as pinned to the panel's address and repeated the claim in the
  non-root account section, and `agent/README.md` said so too. `docs/ARCHITECTURE.md` now explains
  both halves of the prefix problem, including why removing it wholesale is not an option.

**Upgrade note:** no schema change, no configuration change - `init-db` has nothing to create and
there is no `ALTER TABLE` to run. Existing routers pick the console fix up through the heartbeat
(which rewrites the key line on the next rotation) and the LuCI fixes through `render-proxy`, so
after upgrading run `tunnelgate render-proxy` (or let the panel do it on the next change) and
reload nginx. A router whose console key was installed by 1.3.1 keeps the unusable line until its
key is rotated: open the router, press **Rotate key**, and the console key follows.

## [1.3.1] - 2026-12-11

A patch release that answers the one deployment question 1.3.0 could not, and takes the
documentation defect seriously: since the README split the front page had been doing the tour's
job. The theme is again one sentence, but about sockets rather than origins - **the panel and the
tunnels are two different addresses**, and treating them as one meant moving either moved both.

### Added

- **The panel and the SSH tunnel listeners bind separately.** `TUNNELGATE_BIND_ADDRESS` named one
  address for two sockets with opposite requirements: the panel wants to be reachable from the
  reverse proxy and from nowhere else, while the tunnel listeners are opened by sshd on behalf of
  every router and are the only reason that port range is exposed at all.
  `TUNNELGATE_PANEL_BIND_ADDRESS` and `TUNNELGATE_TUNNEL_BIND_ADDRESS` now name each one. The old
  variable is still read as the fallback for both, so an existing env file behaves exactly as
  before; `quick-install.sh` gained `--panel-bind` / `--tunnel-bind`, and both resolved addresses
  are shown read-only on the Settings page.
- **`quick-install.sh` rejects a malformed bind address instead of installing it.** A scheme, a path,
  a `host:port` and leading whitespace each fail with the flag that is actually meant; the four
  silent outcomes they used to produce were a vhost pointing at a URL, a listener on the wrong
  port, and an sshd option it would discard.
- **A warning when the tunnel pool is not loopback.** A non-loopback `--tunnel-bind` makes the
  installer say, at the end of the run, that it added **no** firewall rule and that the sshd
  drop-in must become `GatewayPorts clientspecified` - because the shipped
  `GatewayPorts no` makes sshd ignore a non-loopback `permitlisten` address and bind
  `127.0.0.1` instead. Nothing else reports that: the router authenticates, the listener exists,
  and it is on the wrong interface.
- **`tests/test_listen_addresses.py`** (82 tests) - address resolution, the derived trust list,
  the four doctor verdicts, sshd drop-in parsing and the health-check dial address, each asserted
  rather than promised. **`tests/test_quick_install.py`** gained 329 lines that *run* the systemd
  unit's and the docker entrypoint's shell bodies and compare the derived
  `--forwarded-allow-ips` for six addresses, instead of matching a string that a comment could
  satisfy.
- **`docs/README.md`** - the guided tour, with six real screenshots in `docs/screenshots/`, which
  is what the front page had become. `tests/test_readme.py` keeps every embedded image on disk,
  keeps the ASCII diagram's borders aligned, and keeps the two pages linked from both ends.

### Fixed

- **A non-loopback panel address silently disabled the `X-Forwarded-For` trust.** A proxy on the
  same host dialling a non-loopback panel address presents *that* address as its socket peer -
  the kernel sources a local connection from the address it dials - so a loopback-only trust list
  made the panel ignore every forwarded header. Measured on a live uvicorn: a login carrying
  `X-Forwarded-For: 203.0.113.9` wrote `192.168.50.109` to the audit log before, and the real
  client address after. The consequence was not cosmetic: every client collapsed into one login
  rate-limit bucket. `Settings.proxy_trust_entries` now widens the app's list with the panel's own
  address, and both launchers derive uvicorn's separate `--forwarded-allow-ips` from the same
  value.
- **`port_free_in_os` probed the panel address, not the tunnel address,** so the port pool could
  hand out a port sshd cannot bind there. It also opened `AF_INET` unconditionally: a v6 tunnel
  address raised `EAFNOSUPPORT`, which the function reports as "port taken", so
  `allocate_port` refused every new router with `503 no_free_port` while the pool was empty. The
  socket family now follows the address.
- **An unbracketed IPv6 `permitlisten` makes sshd reject the whole key line** - the fleet then
  answers `Permission denied (publickey)`, the same failure class as the 1.0.0
  `permitopen="none"` defect. Bracketing now happens in exactly one place,
  `config.bracket_address()`, used by `security.py`, `services/keys.py` and the router agent.
- **`doctor` required the literal `GatewayPorts no`** in the sshd drop-in, so a drop-in correctly
  rewritten to `clientspecified` - the value a non-loopback tunnel address needs - failed the
  check meant to catch problems, while the next check said the address was fine. It now parses
  the file, accepts `no` and `clientspecified`, fails on `yes` (a wildcard bind that no
  `permitlisten` address matches) and fails on a missing line rather than guessing the mode.
- **The router row's `bind_address` was read as configuration** although its column default is
  `127.0.0.1` and no exchange ever rewrote it, so every database upgraded from an older release
  pinned its routers to an address their key line never granted. The column is a record now, not
  an input: the renderer reads the setting. The `local_target` sent to the agent was filled from the
  panel address too, advertising a target that only exists on the panel host.
- **The health check dialled the panel address** instead of the tunnel one, so a panel moved to a
  private interface would have marked every live router unhealthy. It dials
  `tunnel_dial_address`, which also folds a wildcard bind back to loopback - `0.0.0.0` is
  something to bind, not something to dial.
- **The Hosts page rendered a "filtered" badge on its default view.** The Total Routers card
  clears the status filter rather than selecting a value, so marking it "active" whenever the
  filter was `all` labelled the unfiltered state as a selection.
- **The console's recent-sessions panel stayed empty while a shell was open.** The
  `['console-sessions']` query was never invalidated when the WebSocket came up and only polled
  every 15 seconds, so the row for the session the operator was typing into appeared after the
  fact, or not before it closed.
- **`tests/test_routers.py` could fail on a correct install command about 1% of the time.** The
  command carries a fresh 43-character base64url token whose alphabet includes `-`, so a search
  for `-k` across the whole string matched inside the token: measured over 20 000 random tokens,
  1.185% false failures before and 0 after. The assertion now reads only the fetcher lines, where
  the flag it is about actually lives.
- **Documentation corrected where it had drifted from the code:** the OpenSSH version the
  key-option behaviour was measured against was given as 10.2 in three places while every other
  document, and this host, says 10.0p2; `docs/INSTALL_SERVER.md` still told the operator that
  `doctor` requires the literal `GatewayPorts no`, which stopped being true in this release;
  `docs/CLI.md` described the drop-in check as accepting only that one value; and several
  sections still pointed at the README for content the tour now owns.

### Changed

- **`README.md` is a front page again** (145 lines, was 257): badges, one screenshot, what it is,
  a two-box diagram, the quick start and a table of documents. The long version - the guided tour
  with six screenshots, the feature tables, the repository layout, the assumptions and the twelve
  known limitations - moved to `docs/README.md` and is linked from both ends.
- **`deploy/systemd/tunnelgate.service` no longer passes a literal `--forwarded-allow-ips`.**
  Its `ExecStart` is a compound `/bin/sh` body that resolves the panel address, notes whether it
  is loopback or a wildcard, and appends it to the trust list only when it has to. The shell has to
  do it: `EnvironmentFile` always beats `Environment=`, and systemd does not expand `:-` inside
  `ExecStart`. `deploy/docker/entrypoint.sh` derives the same list, because uvicorn reads
  `FORWARDED_ALLOW_IPS` from the environment when the flag is absent.
- **`scripts/update.sh` reads the ExecStart path even when it is `/bin/sh`,** re-extracting the
  `.venv/bin` binary from the argv, so the guarded restart still finds the right process instead of
  reporting that it cannot.
- **`agent/install.sh` and `agent/lib/ssh-loop.sh` bracket an IPv6 bind address** before writing
  it into `ssh -R`, and read the address from the panel's exchange rather than assuming loopback.

**Upgrade note:** no schema change. Every addition here is configuration, behaviour or
documentation, so `init-db` has nothing to create and there is no `ALTER TABLE` to run. An
existing env file that only sets `TUNNELGATE_BIND_ADDRESS` keeps that address for both sockets,
exactly as before; set the new pair only when you want them to differ. A router installed before
this release keeps asking for the bind address it was given, and `doctor` lists those routers
under "installed routers" once the tunnel address has moved - rotate their keys and reinstall
them, or move the setting at install time.

## [1.3.0] - 2026-11-27

A security release. Two of the three findings below were not theorised: they were reproduced in a
real browser against a copy of the shipped configuration before anything was changed, and the
browser transcript - a router page creating a second admin account, then reading a *neighbour*
router's LuCI - is why this is a minor bump with a breaking edge for API clients rather than a
patch.

The theme is one sentence: **a path is not an origin boundary**. The panel's merged path layout
(router pages served on the panel's own hostname) turned a compromised router into a working
panel session, and turned each router into a reader of every other router. It remains supported -
one public name is all some deployments have - but it is no longer what the installer chooses for
you silently, and the docs now say exactly what it costs.

### Security

- **Per-router authorization (`RouterGrant`).** The proxy gate authenticated callers and stopped
  there: any signed-in account, a `viewer` included, could open every router's LuCI and read every
  router row, because nothing answered "may *this* user reach *this* router". A new
  `router_grants` table and one predicate (`app/services/access.py`) now answer that question for
  the gate, the router API, the launch hand-off and the console. `admin` and `operator` reach
  every router - they can rotate a key and take one anyway, so a grant would be theatre - and a
  `viewer` reaches only what an admin granted. Admin routes: `GET`/`PUT
  `/api/v1/users/{id}/routers` (PUT replaces the whole set; an unknown id is a 400 naming it) and
  `DELETE /api/v1/users/{id}/routers/{router_id}`. **Upgrade note:** this is a new *table*, which
  `init-db` creates automatically, so no `ALTER TABLE` is needed. Existing `viewer` accounts start
  with no grants and therefore see no routers until an admin grants them - by design, but say so
  before upgrading if anyone signs in as a viewer today.
- **The console verifies the router's SSH host key.** `ConsoleHostKeyPolicy` was supposed to pin
  it and never could: `_pinned_host_key_fingerprint()` probed attribute names the model did not
  have, so the pin was always `None`, every handshake logged "unpinned" and accepted anything.
  A router - or anything that had taken one - could terminate the panel's SSH session with a host
  key of its choosing and read the operator's keystrokes. The key is now pinned on first use
  (`Router.console_host_key_fingerprint`, `console_host_key_seen_at`) and every later handshake
  must match it or the console refuses with `console_auth_failed` and a message naming the
  remedy. `GET /api/v1/routers/{id}/console` reports the pin; `DELETE .../console/host-key`
  clears it for a device an admin has verified out of band. **Upgrade note:** two new *columns* on
  `routers`; `init-db` will not add them, so run `python -m app.cli check-schema` and apply the
  printed `ALTER TABLE routers ADD COLUMN ...` statements with a backup taken first. Until you do,
  the console cannot persist a pin - it still refuses a changed key within one session, but
  relearns on the next open, and `doctor` shows the drift.
- **The CSRF token is no longer in any response body.** It lived in the JSON of
  `POST /api/auth/login` and `GET /api/auth/me`, which was safe exactly while `/api/` was a
  different origin from anything able to run script - untrue in the merged layout, where one
  `fetch` of `/api/auth/me` was enough to lift it. It is now delivered in its own cookie
  (`TUNNELGATE_CSRF_COOKIE_NAME`, default `tg_csrf`) and every mutating request must present the
  header *and* the cookie, agreeing with each other and with the session row
  (`app/deps.py:csrf_protect`, constant-time). **Breaking for hand-written API clients** that read
  `csrf_token` from the JSON: read the cookie instead. The SPA does so automatically, so a browser
  user needs only a reload. Be clear about the limit: a script that already runs in the panel
  origin can read a non-`HttpOnly` cookie just as it read the body, so this narrows the
  merged-layout exposure rather than closing it.

### Added

- **`scripts/quick-install.sh` stops choosing the shared origin for you.** It now asks, and with
  no terminal it refuses: the refusal names both ways forward instead of installing the risky
  layout silently. `--gateway-host NAME` publishes routers on their own name over the same plain
  HTTP listener (new `deploy/nginx/tunnelgate-gateway-behind-proxy.conf`, and the panel vhost's
  `routes.conf` include is *removed* in that layout so router paths do not exist on the panel
  origin at all), and `--allow-shared-origin` is the explicit consent for the one-name case. The
  new setting `TUNNELGATE_PROXY_PLAIN_HTTP` (default `false`, so every existing rendering is
  byte-identical) tells the renderer that nginx serves plain HTTP and TLS terminates in front.
- **Router grants in the UI.** Settings -> Users gains a "Routers" action for `viewer` rows: a
  dialog listing every router as a checkbox, the current grants pre-checked, one Save sending the
  complete set. The action is hidden for `admin`/`operator`, and the row explains which of the two
  rules applies rather than offering checkboxes that would imply a restriction that does not
  exist.
- **`docs/SECURITY.md` §6.2, "Router-to-router visibility".** The merged layout's second
  consequence had no home: A11 covered "a router can become the panel", not "a router can read its
  neighbours". §6.2 states it, names what does and does not reduce it, and limitation 11 now
  carries both halves.

### Fixed

- `GET /api/v1/stats` and `GET /__tg/launch` enforced less than the routes around them: the
  counters counted every router for every role (telling a `viewer` the fleet's size and health for
  devices they cannot open), and the launch hand-off minted a router credential for a `viewer`
  with no grant - a ticket born dead, plus a misleading `luci.launch` audit row. Both now use the
  same per-router predicate as everything else.

### Changed

- `docs/SECURITY.md` limitation 4 is no longer "no per-router ACL" but the grant rule that exists,
  with the merged-layout caveat attached; `README.md` carries the same correction.
- `docs/API.md`, `docs/CLI.md`, `docs/CONFIGURATION.md`, `docs/INSTALL_SERVER.md`, `docs/INDEX.md`
  and `deploy/env/tunnelgate.env.example` follow the new routes, the two new settings and the
  revised contracts.

## [1.1.2] - 2026-11-19

The release that makes the router install work on a stock router, and makes the panel reachable
from one that does not trust its certificate. Both were measured on real OpenWrt images of every
generation rather than reasoned about, and both changed the design.

Numbered as a patch release at the maintainer's request. It carries two feature-level changes
(the fetcher-probing installer and the TLS-trust toggle), which would normally be a minor bump,
and it supersedes the never-published 1.2.0: that tag was cut, found to contain the defects
listed under Security below, and withdrawn before anyone could install from it. There is no
1.2.0 to upgrade from and no 1.1.1.

### Added

- **An install command that works with no curl.** No official OpenWrt image ships curl, and
  `/usr/bin/wget` there is a symlink to `uclient-fetch` — which only gained `--header` in 24.10
  and does not retry a POST after a 401, so the old `curl -fsSL -H 'X-Bootstrap-Token' …` one-liner
  could not work on the devices it was written for. The panel now emits one command that probes
  for curl or wget itself, fetches the installer to `/tmp/tg-install.$$.sh`, greps it for the
  installer's sentinel and only then runs it — because a 401 answers an empty body, and `| sh` on
  an empty body is a silent success. The token rides as the **basic-auth username** with a
  placeholder password: measured through a logging proxy, `uclient-fetch` sends
  `base64(TOKEN:x)` and the panel answers 200, while an empty password sends `base64(TOKEN)` with
  no colon and the panel answers 401. URL userinfo is gone: GNU wget 1.25 rejects it outright.
- **Three token channels, and a challenge.** `X-Bootstrap-Token`, the HTTP Basic username, and a
  `bootstrap_token` body field authenticate the exchange; `X-Api-Token`, the Basic username and an
  `api_token` body field authenticate the heartbeat. Every 401 now carries
  `WWW-Authenticate: Basic realm="tunnelgate"`, which is what makes a challenge-response client
  retry at all. Bodies are parsed by hand rather than declared as pydantic models, because
  `uclient-fetch` always posts `application/x-www-form-urlencoded` and a declared model answered
  422 before the handler ran.
- **"Ignore SSL self-signed certificates"** on the Agent endpoint card (Settings → Panel), stored
  as `verify_tls` next to the endpoint. Off, the install command gains `curl -k` /
  `wget --no-check-certificate` and one comment line saying so, the installer injects
  `TG_TLS_VERIFY=0`, the agent writes `tunnelgate.main.tls_verify` and the heartbeat stops
  verifying. On, every command is byte-identical to what it was. The setting is normalised rather
  than rejected: `http` forces it true (there is no certificate to check), and an unreadable
  stored value falls back to verifying — never the other way round.
- **`tests/test_install_contract.py`** — the rendered installer, which nothing had ever tested.
  It renders through `bootstrap.render_install_script`, runs the result, and asserts it gets past
  its own self-check; it also proves a damaged body is still refused. Two of its tests failed when
  first written, and the reason was a real defect (see Fixed).
- **`tests/test_docs_config.py`**, **`tests/test_security.py`**, **`tests/test_heartbeat.py`** —
  the documented setting count, the documented install command, the basic-auth parser, and the
  heartbeat's TLS policy, each asserted instead of promised.
- **`docs/CLI.md`**, **`docs/CONFIGURATION.md`** (all 61 settings, their defaults and the failure
  each one prevents), **`docs/INDEX.md`** (a routed map of every document) and
  **`CONTRIBUTING.md`**.
- The router agent installs the OpenSSH client itself when the router has only dropbear, including
  on images that use `apk`.
- **The installer refuses to hand a private key over an unverifiable channel.** On a 19.07-generation
  image the fetcher accepts a self-signed certificate (measured), so a warning in `logread` is not
  consent - and the host key fingerprint arrives in the *same response* as the private key, so a
  machine on the path can substitute the key, the fingerprint and the pin together;
  `pin_host_key` cannot detect that, because its input is attacker-controlled from the start. When
  the panel URL is https and `tls_verify=1`, the install now stops **before the POST**. The two
  ways forward are an upgrade to 21.02 or newer, or turning the check off in the panel - which puts
  the acknowledgement in an audited setting rather than an environment variable. There is
  deliberately no `TG_FORCE` bypass: mixing "not OpenWrt" and "I accept an unauthenticated panel"
  into one switch is how both get used by accident. The same capability warning now also appears in
  the heartbeat (once per boot, on `tmpfs`, so it cannot accumulate) and in `--status`, so an
  operator who never re-reads the install log still sees it.

### Fixed

- **The installer never installed OpenSSH.** `ensure_openssh()` began with `command -v ssh`, which
  on every stock image is a symlink to `/usr/sbin/dropbear` — so it logged "openssh-client
  present" and installed nothing, the exact state its own comment said it could not tolerate
  (`permitlisten` cannot be enforced per key by dropbear). Detection is now functional: `ssh -V`
  must mention `OpenSSH_`, `ssh-keygen` must *generate* an OpenSSH-format key and read it back
  (dropbear's cannot, and prints `Exited: String too long` while exiting 0), and `ssh-keyscan`
  must exist. Each failed probe names the package that fixes it: `openssh-client` alone is not
  enough, since `ssh-keygen` lives in `openssh-keygen` and `ssh-keyscan` in
  `openssh-client-utils`.
- **The served script was not executable.** The panel prepended its header *above* the installer's
  `#!/bin/sh`, so line 1 was a comment: running the file directly got it interpreted by whatever
  shell was current, silently, and `sh -n` passed. The served file is now shebang first, sentinel
  second, injected assignments third.
- **The installer's self-check rejected every real install.** It looked for its sentinel in the
  first two lines, which the injected header had pushed to line 8 — so a correct download failed
  with "does not look like the TunnelGate installer". The window is now 40 lines from the top
  (not "anywhere in the file", which would let a captive-portal page vouch for itself).
- **19.07 could not fetch the installer at all.** Its `uclient-fetch` is built without a TLS
  library, so the first https request dies with `wget: SSL support not available`. The installer
  detects a missing `libustream` and installs it for the requests it makes — but it cannot rescue
  the download that fetches it, so the docs now say to install `libustream-wolfssl` first.
- **`--purge` left two of the three OpenSSH packages behind**, and on 24.10 a leftover
  `openssh-keygen` shadows dropbear's. The uninstaller removes exactly what the installer adds.
- The development mock server emitted a six-month-old install command; it now emits the real one.
- `doctor` no longer reports a warning as a failure when it cannot open nginx's pid file as an
  unprivileged user.

### Security

The router agent writes credentials to disk and runs as root on every boot, so its temporary
files and command lines were audited the way the panel's were. Every item below was reproduced
before it was fixed, and has a regression test that fails on the old code.

- **`write_heartbeat_bin` was never closed.** The heredoc that embeds the heartbeat ended without
  a closing brace, so `write_uninstall_bin` was defined *inside* it: a `--dry-run` printed
  `write_uninstall_bin: not found` and then carried on, because the script does not set `-e`. A
  nested function is invisible until the outer one runs, which is why no test noticed.
- **Credentials in world-readable `/tmp`.** The exchange body, the heartbeat body and the
  fetchers' error files were fixed, pid-derived names (`/tmp/tunnelgate-report.$$`), created 0644
  and containing the bootstrap token and the API token. A local user could pre-create the name as
  a symlink and have root write through it. Each of the three processes (installer, heartbeat,
  reconnect loop) now creates a private `mktemp -d` directory under `umask 077` with mode 0700,
  lazily on first use, and removes it on `EXIT` and on `INT`/`TERM` - a trap handler that only
  cleans up *returns* to the interrupted code, so the signal handler exits explicitly.
- **The token was on every command line.** The exchange and the heartbeat passed the credential
  as `-H "X-Api-Token: ..."` and as basic auth, which puts it in `/proc/PID/cmdline` for anyone
  to read - every 60 seconds, forever. Both are gone; the JSON body carries the token and the
  panel accepts it there, which is also the only channel a pre-24.10 `uclient-fetch` has.
- **`--dry-run` wrote the real token to disk** before checking that it was a dry run, then tried
  to redact it with `sed "s/$TOKEN/***/g"` - which dies with `unknown option to 's'` whenever the
  base64 token contains a `/`, so the preview vanished and the file stayed. The report is now
  built with the marker already in place; the token is never written on that path at all.
- **`pin_host_key` pinned every key of the matching type.** If the panel host published two
  ed25519 keys, both were pinned, and the second kept being accepted after the first was revoked.
  Each candidate is now fingerprinted in isolation and only the one the panel named is pinned.
  "The host answered with different keys" and "`ssh-keyscan` got no answer" are also now
  different errors: the second is a firewall, not a MITM.
- **A console account that cannot log in, silently.** `adduser -D -H` creates a non-root account
  with no home, and the console key was then written to root's `/etc/dropbear/authorized_keys`,
  which dropbear does not read for non-root users. When `adduser` failed the log said "the console
  will connect as root" while the config still named the missing user. The installer now decides
  the effective account and key path once, writes both to UCI so panel and router cannot disagree,
  puts a non-root key in `$HOME/.ssh/authorized_keys`, records `console_user_created` so
  `--purge` deletes only an account it created, and falls back to root *in the config* when the
  account cannot be created.
- **`cfg_set`'s fallback injected into a `sed` replacement.** A value containing `&` (any URL
  with a query string), `|` or a backslash corrupted the config - on the one path that exists for
  hosts where nothing else works. Replaced with an `awk` rewrite that takes the value as data.
- **The TLS capability gate failed open.** `[0-9]*` matches `19x`, then the numeric comparison
  returned 2, which read as "safe". A release string that is not all digits now counts as
  unverifiable, which is the conservative direction.
- **`--status` on the installer itself was broken.** `cfg_get` existed only inside the embedded
  heredocs, so `--status` printed `cfg_get: not found` and then reported every option at its
  default - a https panel shown as plain http.
- Heredoc writes now fail loudly (`|| err cannot write ...`) instead of silently producing a
  truncated agent on a full filesystem, and the dead `tunnel_pid` option (written by nobody,
  read by two scripts) is gone.

### Documentation

- docs/INSTALL_ROUTER.md gains the sentinel check, the three-package OpenSSH table, the 19.07
  libustream trap, "TLS verification, and how to turn it off for one panel", and a troubleshooting
  row for the fetch that fails before any TunnelGate code runs.
- docs/SECURITY.md, docs/API.md, docs/OPERATIONS.md, docs/ARCHITECTURE.md, docs/UI.md, README.md
  and CONTRACT.md are brought in step with the token channels, `verify_tls` and the new command
  shape. Every document that shows an install command now shows the real one, enforced by a test.

### Testing

879 tests. `ruff check` and `ruff format --check` clean, shellcheck plus `busybox sh -n` on the
installer, uninstaller, heartbeat and both server scripts, and the five embedded heredocs asserted
byte-identical to their standalone sources. Every security fix above has a test that was shown to
fail on the old code before the fix was accepted.

The whole path was exercised against real stock images of **19.07.10, 22.03.7, 23.05.5 and
24.10.1** in containers, against a disposable panel with a real sshd — including a bare 23.05.5
with no curl, no `ssh-keygen` and no `ssh-keyscan`, which now installs itself and finishes with
`OpenSSH 9.8`. The heartbeat's TLS policy was proven both ways in a 24.10.1 container, and the
endpoint API's normalisation matrix was verified against the live panel.

### Known limits

- On **19.07** with `libustream`, `uclient-fetch` accepts a self-signed certificate outright, so
  `tls_verify=1` there records a promise the fetcher cannot keep (a hostname mismatch is still
  caught). The installer detects this and says so; 21.02 is the floor for real chain verification.
- The token is visible on the router: as an argument in the shell history of the shell that ran
  the install command, and in `ps` for the few milliseconds that command runs. It is single-use
  and expires in 15 minutes. The agent itself never puts a credential on a command line; only the
  one-liner the operator pastes does.
- `apk` package resolution (the SNAPSHOT/SDK images) is verified with `apk add --simulate`, not
  with a full install; the `opkg` path is exercised end to end on 19.07.10, 22.03.7, 23.05.5 and
  24.10.1.
- A non-root console account is created, pointed at its own key file and recorded for `--purge`,
  but no test creates a real Unix account: the tests stub `id`/`adduser` and assert the
  decision. The account creation and dropbear's read of that file are the operator's step.

## [1.1.0] - 2026-11-18

The release that makes the documented install command work. 1.0.0's quick-install URL pointed at
its own tag, where `scripts/quick-install.sh` did not exist, so the command in the install docs
returned 404 for the whole life of that release. A test now pins the documentation to the version
in the tree, and the tag is built by CI rather than trusted.

### Added

- **`scripts/quick-install.sh`** — one-command install for the shape most small fleets actually
  have: TLS terminated on somebody else's reverse proxy, one ordinary public name, no certificate
  and no DNS record on this host. Renders `deploy/nginx/tunnelgate-behind-proxy.conf` (plain HTTP,
  path routing, merged layout) and tells you which `proxy_set_header` lines your edge has to
  replicate. Runs from the network (`curl -fsSL …/quick-install.sh | sudo sh -s -- --host
  panel.example.com`): it detects the pipe, fetches its own sources into a temporary directory and
  removes them on exit. Asks which account the service should run as, and reads every answer from
  `/dev/tty` so a piped answer cannot be swallowed and a run redirected to a log never blocks on
  an invisible question. `--dry-run` changes nothing and does not require root.
- **`scripts/update.sh`** — in-place upgrade with a real safety order: backup first (database via
  `sqlite3 .backup`, env file, `authorized_keys`, routes files, `pip freeze`, `code.tar.gz`),
  then dependencies, then `check-schema` run with the **new** code against a **snapshot** of the
  database, then the SPA build, then the swap, then a restart verified over `/api/v1/health`;
  it rolls the code and the freeze back if the new build never answers. Discovers the installation
  from systemd, so it covers the quick-install, setup-server and manual layouts, and never rewrites
  a unit file an operator may have hardened.
- **Console termination** — `DELETE /api/v1/console/sessions/{id}` closes a live shell, audited as
  `console.terminate`, and the console screen grows a Kill action on open rows. Deleting a router
  now ends its shells with `router_disconnected` instead of leaving a root prompt on a device the
  panel no longer knows about.
- `deploy/nginx/tunnelgate-behind-proxy.conf` — plain-HTTP, path-routing vhost for the
  behind-someone-else's-proxy layout, mutually exclusive with the TLS vhost.
- `tests/test_api_docs.py` — docs/API.md and the served routes are compared in both directions, so
  a route can be neither undocumented nor documented-but-absent. It immediately found
  `GET /api/v1/routers/{id}/console/sessions`, which the UI calls and no document mentioned.
- `tests/test_version.py` — the four version strings, the changelog and every tag pinned in the
  docs must agree.
- CI builds release tags (`v*`), so the run a release links to is the one that tested the bytes it
  ships.

### Fixed

- **sshd does not open `authorized_keys` as root.** It switches to the target account first, so a
  root-owned `0700 .ssh` or `0600` key file makes every router fail with
  `Permission denied (publickey)` while the panel looks perfectly healthy. The panel now chooses
  the file's owner from what sshd needs rather than from who is writing — a file it can read keeps
  its owner, one it cannot read (including a root-owned leftover from an older release) is handed to
  the SSH account, along with the directory when that is what blocks the traversal. `doctor` grows
  the matching check, judged from mode bits because doctor usually runs as root and root passes
  everything. The installer leaves `.ssh` and `authorized_keys` with the tunnel account in both
  `--run-as` modes.
- **An empty router fleet** produced a `routes.conf` that nginx refused with
  `unknown "tg_router" variable`, so the first install of a fresh panel could not reload nginx at
  all. Both variables are now declared in an internal location nobody calls. (A server-level `set`
  also parses but resets them on the internal redirect to `@tg_login`, losing the slug from the
  login bounce; a `map` is illegal inside a server block. Measured against nginx 1.26.3.)
- **Router and launch URLs were hardcoded `https`**, so a plain-HTTP install advertised links
  nothing listened on. The scheme now follows an explicitly `http` `TUNNELGATE_PUBLIC_URL` and
  stays `https` when it is unset, so a TLS-terminating deployment that forgot the variable cannot
  downgrade itself. `Settings.router_url` delegates instead of duplicating the decision.
- **Routers were told to dial the loopback `PANEL_URL`** — an install command that cannot work off
  the panel host. The agent endpoint now falls through to `TUNNELGATE_PUBLIC_URL` while
  `PANEL_URL` is loopback, and `doctor` warns when the result is still loopback.
- **`doctor` failed every fresh install** with "the router vhosts have no /__tg/enter, so Public
  route loops via /login" — the hand-off is rendered once per router, so an empty fleet
  legitimately has none. It now distinguishes an empty fleet from a stale config.
- **The installer claimed success while the panel was dying** on a port already in use, because
  `systemctl restart` returns before the bind fails. It now polls `/api/v1/health` and stops with
  the unit's journal. The sshd step proves `:22` still listens after the reload and only escalates
  to a restart when the listener is gone.
- Tests and the dry run work as an ordinary user, as CI runs them: `nginx -t` keeps its pid and
  logs inside the test's temp prefix and rebinds the privileged listeners, and three
  `authorized_keys` ownership tests no longer reach for "any account that is not mine" (which on a
  developer box is root and passes every check, so they asserted the opposite of their names).

### Documentation

- **The router that dials its own WAN address.** The panel's name resolves to an address the
  device itself owns, the kernel delivers the packet to local port 443, and uhttpd answers with its
  self-signed `CN=OpenWrt` certificate — so mbedTLS reports a CN mismatch *and* an untrusted
  certificate in the same breath, and `curl -k` would hide the wrong thing. NAT loopback cannot
  help: a packet addressed to the device's own IP never enters the nat tables. The three fixes that
  do work (dnsmasq domain override, install from another LAN host, LAN-reachable agent endpoint)
  and the two probes that identify the case are written down.
- docs/INSTALL_SERVER.md §9 Upgrades rewritten around `scripts/update.sh`, keeping the manual
  recipe for hosts where it cannot be used; docs/OPERATIONS.md points at it too.
- docs/API.md, docs/UI.md, README.md and CONTRACT.md brought in step with the console, upgrade and
  proxy changes; the repository layout lists the new scripts.

### Testing

690 tests, `ruff check` and `ruff format --check` clean, shellcheck on the router installer,
quick-install and updater, and the CI jobs for the SPA typecheck/build/test, `docker compose
config`, `nginx -t` in a container and `systemd-analyze verify` on the shipped units.

The quick-install and update scripts were also run for real: against a live panel, a real sshd and
a real router agent, and the updater against four systemd instances (source, git and archive
modes), including a release that fails on import and rolls itself back.

## [1.0.0] - 2026-11-18

First release. Panel (FastAPI + SQLite/PostgreSQL, Argon2id, CSRF, login rate limiting, audit log),
nginx `auth_request` gateway with per-router hostname or path prefix, one-line router installer
(POSIX shell, procd, Ed25519 keys minted and revoked by the panel, private half never stored),
in-browser console over WebSocket and xterm.js, React SPA, Docker and systemd deployment.

Three defects found by running the whole stack before release, each of which a green test suite had
missed:

- **`permitopen="none"` silently disarmed every router.** `none` is valid as an `sshd_config`
  directive but invalid as an `authorized_keys` key option, and sshd discards the **entire line**:
  every router fails with `Permission denied (publickey)` and the panel logs say nothing. Now
  `permitopen="127.0.0.1:1"`, with regression tests that drive a real sshd. Recorded in
  docs/SECURITY.md.
- **The console dialled the wrong account** — `Router.ssh_user` is the panel-side tunnel login,
  which does not exist on OpenWrt — while `console_state()` still reported `ready`. Every real
  deployment failed with `console_auth_failed`. Now one source of truth, configurable through
  `TUNNELGATE_CONSOLE_SSH_USER`.
- **Phantom console sessions**: a panel restart stranded rows with `closed_at IS NULL` forever and
  `/api/v1/stats` counted them as live shells. Now swept at startup with an audit row.

Plus, before shipping: the container image had no `ss` (every router would have stayed offline
while health said `ok`), `web/dist` was claimed but gitignored (a fresh clone broke the image
`COPY`), and `doctor` tracebacked on any uid mismatch.
