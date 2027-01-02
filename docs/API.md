# TunnelGate HTTP API

Base URL: `https://panel.example.com`. Everything is JSON (`application/json`) except
`GET /api/v1/routers/install`, which returns `text/x-shellscript`.

Interactive documentation (`/api/docs`, `/api/openapi.json`) is **disabled in production** -
both return `404`, because an unauthenticated schema dump is free reconnaissance. The switch is
`TUNNELGATE_DOCS_ENABLED`; unset, it is on for every `TUNNELGATE_ENV` except `prod`/`production`.
Both the shipped env file and `scripts/setup-server.sh` set `TUNNELGATE_ENV=production`, so a
normal install has no `/api/docs`. This document is the field list you have in production, plus
the contract and the reasoning behind it.

## Conventions

### Authentication

Two completely separate mechanisms:

| Caller | Credential | Where |
|---|---|---|
| Operator (browser) | `tg_session` cookie (HttpOnly, SameSite=Lax, Secure in production) | `POST /api/auth/login` |
| Router, during onboarding | `X-Bootstrap-Token` header | single-use, 15 min |
| Router, afterwards | `X-Api-Token` header | derived from its public key, see below |

State-changing operator requests **must** carry `X-CSRF-Token`, and the value must match the
`tg_csrf` cookie that login sets beside the session cookie (name from
`TUNNELGATE_CSRF_COOKIE_NAME`, default `tg_csrf`). The client reads that cookie and echoes it in
the header; the server then checks three things - the header is present, it equals the cookie,
and the cookie equals the server-side `PanelSession.csrf_token`. Sending only one of the two, or
sending two different values, is `403 csrf_failed`.

Neither `POST /api/auth/login` nor `GET /api/auth/me` puts the token in the response body any
more. That was the bug: in the merged path layout a router page is same-origin with the panel,
so a compromised router could fetch `/api/auth/me` with the operator's cookie and read the token
straight out of the JSON. No response body carries it now; see docs/SECURITY.md.

The `X-Api-Token` a router sends on heartbeats is `"tg_" + sha256(public_key)[:40]`, the same
value handed to it at exchange time. It is deliberately **not** a stored secret: it can be
recomputed from the router's public key, so it needs no column and no rotation ceremony, and by
itself it can do only one thing - report that router's own metadata.

### Errors

Every error, including install-script errors, uses one envelope:

```json
{"error": {"code": "invalid_token", "message": "Bootstrap token is invalid or expired", "details": null}}
```

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `validation_error` | Pydantic rejected the body (`details` lists the fields) |
| 401 | `unauthorized` | No/expired session cookie, or a disabled account |
| 401 | `invalid_credentials` | Wrong username or password |
| 401 | `invalid_token` | Bootstrap token unknown, used, or expired (**all three share one code**) |
| 401 | `invalid_api_token` | Heartbeat token does not match the router |
| 403 | `forbidden` | Authenticated but the role is too low |
| 403 | `csrf_failed` | Missing/incorrect `X-CSRF-Token` |
| 404 | `not_found` | Unknown router/user |
| 409 | `already_installed` | Re-issuing a script for a router that already has a key |
| 409 | `agent_endpoint_unusable` | `TUNNELGATE_PANEL_URL` does not parse as http(s) and no override is stored (settings routes) |
| 409 | `console_not_ready` | Console key not installed yet, or router offline |
| 422 | `slug_taken` | Slug collision that could not be resolved |
| 422 | `validation_error` | A field failed a business rule; `details.fields` says which (settings routes) |
| 429 | `rate_limited` | Login or exchange throttled (`Retry-After` header set) |
| 503 | `no_free_port` | Port pool exhausted |

### Timestamps

All timestamps are UTC, serialised as ISO-8601 with a trailing `Z` (`2026-11-17T21:42:34Z`).
Two timestamps in the same second are indistinguishable by design.

### Roles

| Role | May |
|---|---|
| `viewer` | read **the routers granted to them**, read audit, open **LuCI** on a granted router |
| `operator` | + **every** router, create/rotate/delete routers, read install scripts, open a **console** |
| `admin` | + manage users and grants, terminate console sessions, reissue scripts for installed routers, set the agent endpoint |

`admin` and `operator` are allowed on every router without a grant row: they rotate keys and
read install scripts, which already means a working credential for any device, so asking for a
grant on top would be theatre. `viewer` is the role grants exist for - see
[Per-router access](#per-router-access-grants).

---

## Auth

### `POST /api/auth/login`

```json
{"username": "admin", "password": "..."}
```

Password alone is never a login: every panel account must use a second factor. What `200` returns
depends on whether the account already has one.

**Account with a second factor enrolled** (an authenticator app, a passkey, or both) - a
challenge, no cookies:

```json
{
  "mfa_required": true,
  "challenge_token": "<opaque>",
  "methods": ["totp", "passkey", "recovery"],
  "expires_at": "2026-12-15T17:05:00Z"
}
```

**Account with no second factor** - an enrolment challenge, no cookies:

```json
{
  "mfa_enrolment_required": true,
  "challenge_token": "<opaque>",
  "expires_at": "2026-12-15T17:05:00Z"
}
```

The operator then sets up an authenticator app through
`POST /api/auth/mfa/enrol/totp/setup` and `POST /api/auth/mfa/enrol/totp/enable` (see
[Multi-factor authentication](#multi-factor-authentication)); enabling it writes the session
cookies and completes the sign-in.

The second step of a normal MFA challenge (`mfa_required`) completes the sign-in the same way;
`methods` lists what the account can use. `challenge_token` is single-use, lives 5 minutes and is
burned after 5 failed attempts. It is bound to the password step, so it cannot be used for a
passwordless sign-in, and an enrolment challenge is only accepted by the enrolment routes.

A session (`SessionOut`) is returned, and **two** cookies are set, only after a second factor
has been verified:

```json
{
  "user": {"id": 1, "username": "admin", "display_name": "Administrator",
           "role": "admin", "is_active": true, "created_at": "...", "last_login_at": "..."},
  "expires_at": "2026-11-18T09:42:34Z",
  "remember_ttl_minutes": 14400
}
```

Sets **two** cookies:

```
Set-Cookie: tg_session=<opaque>; HttpOnly; SameSite=Lax; Path=/; Max-Age=<session ttl>
Set-Cookie: tg_csrf=<the session row's csrf token>; SameSite=Lax; Path=/; Max-Age=<same ttl>
```

(`Secure` on both when `TUNNELGATE_COOKIE_SECURE=true`.) The second one is deliberately **not**
HttpOnly: the SPA has to read it to build the `X-CSRF-Token` header, and a token only the browser
can send is a token the browser must be able to show to script. The session cookie is the
credential; this cookie is only the second half of a same-origin proof. The response body carries
no token at all - that is what makes a fetched-and-read attack impossible.

No `Domain` attribute is emitted unless `TUNNELGATE_COOKIE_DOMAIN` is set, so the cookie is
**host-only** and a browser sends it only to the panel hostname - never to a router vhost. Setting
that variable makes the session cookie travel to every `<slug>.<suffix>`, which turns one
compromised router into a panel session; see docs/SECURITY.md §6.

Rate limited per client IP and per IP+username: `TUNNELGATE_LOGIN_RATE_LIMIT` (10) attempts per
`TUNNELGATE_LOGIN_RATE_WINDOW_SECONDS` (900). Exceeding it → `429` with `Retry-After`.

### `POST /api/auth/logout`

Revokes the session row and clears **both** cookies - `tg_session` and `tg_csrf`, each with
`Max-Age=0`. → `204`.

Leaving the CSRF cookie behind would keep a live-looking token in the browser past the session
it belongs to.

### `GET /api/auth/me`

→ `200` `SessionOut` = `{"user": UserOut, "expires_at": "...", "remember_ttl_minutes": 14400}`.
No CSRF token in the body: it lives in the `tg_csrf` cookie, which login set and logout deletes.
`remember_ttl_minutes` is `TUNNELGATE_REMEMBER_SESSION_TTL_MINUTES` (default 14400, ten days):
the SPA names that period in the post-sign-in prompt and `POST /api/auth/remember` applies it.

A reloaded SPA boots from this call and reads the cookie. The route does not set it: only login
writes `tg_csrf` and only logout deletes it, so a browser that lost the cookie has no token
until it signs in again - the next mutating request fails `403 csrf_failed` rather than
guessing.

### `POST /api/auth/remember`

Session + CSRF. Body `{"remember": true}` or `{"remember": false}`.

Login always mints a normal-length session first (`TUNNELGATE_SESSION_TTL_MINUTES`, default
720 = 12 h). After a successful sign-in the SPA asks whether to keep this device signed in;
answering yes calls this route with `remember: true`, which moves the session row's expiry and
both cookie lifetimes to `TUNNELGATE_REMEMBER_SESSION_TTL_MINUTES` (default 14400 = 10 days)
and answers `200 SessionOut`. Answering no can send `remember: false`, which puts an
extended session back on the default TTL. **Every call rotates the session bearer and the
CSRF token**: both cookies get new values, the old bearer hash stops matching (a copied cookie
cannot ride the remembered session) and the old CSRF token fails `403 csrf_failed`. The two
`Set-Cookie` headers are sent with the matching `Max-Age`, and `auth.remember` is written to
the audit log with `{"remember": bool, "minutes": int, "rotated": true}` in `detail`.

### `GET /api/auth/sessions`

Session (`CurrentUser`). → `200` list of `PanelSessionOut` for **this account only**:

```json
[{"id": "…", "current": true, "ip": "203.0.113.9", "user_agent": "Mozilla/5.0 …",
  "created_at": "…", "last_used_at": "…", "expires_at": "…"}]
```

Live sessions only (not revoked, not expired), most recently used first. `current` marks the
session that made the call. `last_used_at` moves at most once per second, on any request.
`GET /api/auth/sessions` itself requires a live panel session; a revoked one gets `401`.

### `DELETE /api/auth/sessions/{id}`

Session + CSRF. Revokes one of the caller's own sessions (`204`). `404 not_found` when the id
is missing or belongs to another account; `409 current_session` for the session making the call
(use `POST /api/auth/logout`). Audited as `auth.session_revoked`.

### `POST /api/auth/sessions/revoke-others`

Session + CSRF. Revokes every live session of the caller other than the current one → `204`.
Audited as `auth.sessions_revoked` with `{"count": n}`.

### `POST /api/auth/password`

```json
{"current_password": "...", "new_password": "..."}
```

Rehashes and revokes **every other** session of that user. → `204`.

---

### Multi-factor authentication

Accounts use an authenticator app (TOTP), one or more passkeys (WebAuthn), or both. A second
factor is **required for every account**: `POST /api/auth/login` answers with an MFA challenge
(when a factor is enrolled) or an enrolment challenge (when none is), never with a session.

**Enrolment during sign-in** (both take the `challenge_token` from the enrolment challenge; no
session exists yet, so no CSRF header):

| Route | Body | Result |
|---|---|---|
| `POST /api/auth/mfa/enrol/totp/setup` | `{challenge_token, password}` | `200` `TotpSetupOut` `{secret, otpauth_uri, qr_svg}` |
| `POST /api/auth/mfa/enrol/totp/enable` | `{challenge_token, code}` | `200` `TotpEnableOut` `{enabled, recovery_codes}` + session cookies |

`setup` re-checks the account password (`403 invalid_credentials`) and stores a pending TOTP
secret; `enable` verifies the first code, enables the factor, issues ten recovery codes once, and
completes the sign-in (same cookies as a normal login). Errors: `401 mfa_expired`, `401
mfa_failed`, `400 totp_not_setup`, `409 totp_already_enabled`, `429 rate_limited`.

**Second step for a password sign-in** (all set the session cookies on success):

| Route | Body | Result |
|---|---|---|
| `POST /api/auth/mfa/verify/totp` | `{challenge_token, code}` | `200` `SessionOut` |
| `POST /api/auth/mfa/verify/recovery` | `{challenge_token, code}` | `200` `SessionOut` |
| `POST /api/auth/mfa/passkey/options` | `{challenge_token}` | `200` `{challenge_token, options}` |
| `POST /api/auth/mfa/passkey/verify` | `{challenge_token, credential}` | `200` `SessionOut` |

`code` for TOTP is 6 digits (30 s period, one step of clock skew accepted; a step already used for
a sign-in or enrolment is refused). A recovery code is single use. `options` is the WebAuthn
`PublicKeyCredentialRequestOptions` object (top-level `challenge`, `rpId`, `allowCredentials`).
Errors: `401 mfa_failed`, `401 mfa_expired` (expired or burned challenge), `400 totp_not_setup`,
`400 passkey_not_registered`, `429 rate_limited`.

**Passwordless sign-in with a passkey** (the username alone is enough; no password is checked):

| Route | Body | Result |
|---|---|---|
| `POST /api/auth/passkey/options` | `{username}` | `200` `{challenge_token, options}` |
| `POST /api/auth/passkey/verify` | `{challenge_token, credential}` | `200` `SessionOut` |

Unknown accounts, disabled accounts and accounts without a passkey all get the same `400
passkey_not_registered` answer, so the endpoint is not a username-existence oracle. The challenge
is bound to the `passkey_login` purpose and the returned `allowCredentials` names only that
account's keys.

**Managing factors** (session + CSRF; `password` is the account's current password, checked again
before every change; wrong password → `403 invalid_credentials`):

| Route | Body | Result |
|---|---|---|
| `GET /api/auth/mfa` | — | `200` `MfaStatusOut` |
| `POST /api/auth/mfa/totp/setup` | `{password}` | `200` `{secret, otpauth_uri, qr_svg}` |
| `POST /api/auth/mfa/totp/enable` | `{code}` | `200` `{enabled, recovery_codes}` |
| `POST /api/auth/mfa/totp/disable` | `{password}` | `204` |
| `POST /api/auth/mfa/recovery/regenerate` | `{password}` | `200` `{recovery_codes}` |
| `POST /api/auth/mfa/passkeys/register/options` | `{password}` | `200` `{challenge_token, options}` |
| `POST /api/auth/mfa/passkeys/register/verify` | `{challenge_token, credential, name}` | `200` `WebAuthnCredentialOut` |
| `DELETE /api/auth/mfa/passkeys/{id}` | `{password}` | `204` |

`GET /api/auth/mfa` → `{"enabled": true, "totp_enabled": true, "passkeys": [...],
"recovery_codes_remaining": 9}` where each passkey carries `id`, `name`, `created_at`,
`last_used_at` and `transports`.

`totp/setup` returns the secret, the `otpauth://` URI and a data-URI SVG QR code; TOTP stays
disabled until `totp/enable` verifies a code, and enabling it issues 10 recovery codes exactly
once. `passkeys/register/options` returns WebAuthn `PublicKeyCredentialCreationOptions` (`rp`,
`user`, `challenge`, `pubKeyCredParams`, `authenticatorSelection`, ...). It deliberately sends no
`excludeCredentials`: a synced passkey (Google Password Manager, iCloud Keychain) exists on every
signed-in device, so excluding it makes Chrome reject the next registration before the user can
approve. Uniqueness is enforced when the response is verified. The `verify` route stores the
credential key `id` (base64url), `name`, `created_at`, `last_used_at` and `transports`.

Additional errors: `409 totp_already_enabled`, `400 totp_not_setup`, `400 mfa_not_enabled`,
`409 passkey_exists`, `401 passkey_registration_failed`, `404 not_found`.

WebAuthn's relying-party ID and expected origin come from `TUNNELGATE_PUBLIC_URL` (the public
origin the panel is served from); the browser must reach the panel over HTTPS (WebAuthn requires
a secure context, `localhost` excepted).

### Per-user PIN (console and LuCI step-up)

Opening a console or a router's LuCI requires a 6-digit PIN the signed-in account sets for itself.
The PIN is a step-up check on top of the panel session: the session still authenticates the caller,
and the PIN is asked for again after the configured reuse window (`TUNNELGATE_PIN_REUSE_SECONDS`,
60 s by default; `0` asks every time, `3600` is the maximum). The window belongs to the panel
session that entered the PIN (`user_pin_passes`, one row per user + session): a second session of
the same account must enter the PIN again, and changing the PIN closes every other session's
window. `PinStatusOut.recently_verified` reports the window of the calling session. An account
without MFA enrolled cannot
set a PIN - the second factor comes first (`403 mfa_required`). All four routes need a session, and
the mutating ones need CSRF as well (`403 csrf_failed`).

| Route | Body | Result |
|---|---|---|
| `GET /api/auth/pin` | — | `200` `PinStatusOut` |
| `POST /api/auth/pin/setup` | `{password, pin}` | `200` `PinStatusOut` |
| `POST /api/auth/pin/verify` | `{pin}` | `200` `PinStatusOut` |
| `POST /api/auth/pin/change` | `{pin, password}` or `{pin, old_pin}` | `200` `PinStatusOut` |

`PinStatusOut` = `{"configured": true, "mfa_enabled": true, "recently_verified": true,
"reuse_seconds": 60, "locked": false, "locked_until": null}` (the default `reuse_seconds`; it
mirrors the effective `TUNNELGATE_PIN_REUSE_SECONDS`). `pin` must be exactly six digits
(`422 validation_error` otherwise); `password` is the account's current password and is rechecked
before setup and before a change that uses it (`403 invalid_credentials`); `old_pin` is the
current PIN and may be supplied instead of the password on `change`.

`setup` refuses an existing PIN with `409 pin_already_set`, and refuses an account without a second
factor with `403 mfa_required`. `change` refuses an account with no PIN (`409 pin_not_set`) and
clears any lockout; it needs the current password or the current PIN (`422 validation_error` when
both are absent). A wrong `old_pin` is `403 pin_incorrect`, counts toward the same five-attempt
lockout (`423 pin_locked`) and 10-per-minute rate limit as `verify`; the password path does not
consume the PIN attempt budget. `verify` opens the reuse window; five consecutive wrong PINs lock the PIN for
five minutes (`423 pin_locked`, `Retry-After`) and the endpoint is rate limited to 10 attempts per
minute per IP and per user (`429 rate_limited`); a wrong PIN is `403 pin_incorrect`. Success audits
`auth.pin_verified`; failures audit `auth.pin_failed` with `outcome: denied`, setup audits
`auth.pin_set`, change audits `auth.pin_changed`.

The enforcement points share `app/services/pin.py::pin_requirement`:

* `GET /__tg/launch` - an opener without MFA (`403 mfa_required`), without a PIN (`403
  pin_not_set`), outside the reuse window (`403 pin_required`) or locked (`403 pin_locked`) gets
  that error; a browser navigation instead gets a `303` to `<panel>/pin?router=<slug>&next=<path>&reason=<code>`.
* `GET /__tg/auth` - the panel-session path applies the same requirement and fails closed with the
  identical `401 not_authenticated` body (no oracle); the `tg_luci` router-cookie path only checks
  that MFA and a PIN exist, because that cookie was minted after a verified PIN.
* `POST /api/v1/routers/{id}/console/start` - after the role/access checks, an opener in the same
  states gets `403 mfa_required` / `403 pin_not_set` / `403 pin_required` / `403 pin_locked`, audited
  as `console.start` with `outcome: denied` and `detail.error`.

---

---
## Per-router access (grants)

Every router endpoint, the LuCI gate and the console check the same rule, implemented once in
`app/services/access.py`:

```
admin, operator             -> every router
viewer                      -> only the routers in router_grants for that user
```

A viewer with no grant therefore sees an empty router list and a plain `401 not_authenticated`
from the gate - the same body an unauthenticated caller gets, so a viewer cannot use the panel
to find out which router ids exist. The REST endpoints answer `403 forbidden` for a router the
caller may not see, and for a router id that does not exist the answer is the same `403`: a
`404` exists only for callers who are allowed on every router (`admin`/`operator`), where
telling "missing" from "forbidden" leaks nothing.

Grants are managed by an admin (see [Users](#users-admin-only)); a viewer who creates a router is
granted it automatically, otherwise the router would appear in the create response and vanish
from their list forever.

---

## Routers

### `POST /api/v1/routers`  *(operator)*

```json
{
  "name": "Office AP",
  "slug": "office-ap",
  "group_name": "warehouse",
  "integrations": ["prometheus", "netbox"],
  "os_type": "linux",
  "notes": "second floor",
  "http_port": 80
}
```

Only `name` is required. `slug` is derived from the name (`Office AP` → `office-ap`) and
collisions get `-2`, `-3`…; the slug is the DNS label of the router's vhost, so it must be a
valid label (1-40 chars of `a-z0-9-`).

→ `201` `RouterCreatedOut` = `RouterOut` **plus**

```json
{
  "bootstrap_token": "Q1r...43-chars",
  "bootstrap_expires_at": "2026-11-17T21:57:34Z",
  "install_command": "TK='Q1r...'; U='https://panel.example.com/api/v1/routers/install?os=linux'; F=/tmp/tg-install.$$.sh; H='<sha256>'\nif command -v curl >/dev/null 2>&1; then curl -fsSL -o \"$F\" -u \"$TK:\" \"$U\"\nelif command -v wget >/dev/null 2>&1; then wget -q -O \"$F\" --user=\"$TK\" --password=x \"$U\"\nelse echo 'TunnelGate: neither curl nor wget is installed on this router' >&2; exit 1; fi\ngrep -q 'TunnelGate router agent installer' \"$F\" 2>/dev/null || { ...; rm -f \"$F\"; exit 1; }\ncommand -v sha256sum >/dev/null 2>&1 || { ...; exit 1; }\nS=$(sha256sum \"$F\" 2>/dev/null); [ \"${S%% *}\" = \"$H\" ] || { ...; rm -f \"$F\"; exit 1; }\nsh \"$F\"",
  "install_script_url": "https://panel.example.com/api/v1/routers/install?os=linux"
}
```

> This is the **only** time the plaintext token is ever returned. The database keeps
> `sha256(token)`. If the operator loses it, rotate the key.

`install_command` also pins `H`, the SHA-256 of the exact rendered installer the panel will serve for that token, so the router refuses a corrupted or substituted download before executing it.

### `GET /api/v1/routers`

Query: `status` (`pending|awaiting|online|offline|revoked`), `q` (name/slug/hostname/MAC/IP/LAN
IP substring), `limit`, `offset`.

→ `200`

```json
{"items": [RouterOut, ...], "total": 12, "online": 9, "offline": 2, "pending": 1}
```

A viewer gets only the routers granted to them, and the counters describe that filtered set:
`total` is the number of routers they can see, not the number in the panel. Returning the
unfiltered totals would turn the list into a census of devices the caller may not touch.

### `GET /api/v1/routers/{id}` → `RouterOut`

Two URL fields, and they are not interchangeable:

| field | value | use |
|---|---|---|
| `url` | `https://<slug>.<suffix>` | the router's real public address - display it, copy it, poll it |
| `launch_url` | `https://<slug>.<suffix>/__tg/enter` | what a click must follow: it installs a cookie scoped to that router host |

The scheme is `https` unless `TUNNELGATE_PUBLIC_URL` is explicitly an `http` origin, in which
case both fields use `http` - an install that only answers plain HTTP must not advertise links
nothing listens on. In path mode on the panel's own host (the merged layout) the URLs also carry
`TUNNELGATE_PUBLIC_URL`'s port. See `docs/INSTALL_SERVER.md` §7.

`null` for both while the router has no proxy route yet. Opening `url` in a browser that has
never been through the hand-off bounces through `/login`; see
[the launch hand-off](#internal-the-router-launch-hand-off).

The host facts on `RouterOut` include two addresses that are easy to confuse:

| field | value | source |
|---|---|---|
| `lan_ip` | nullable string, the router's own LAN address (e.g. `"192.168.50.150"`, `br-lan`) | reported by the router agent in the bootstrap exchange and every heartbeat; purely informational (same trust level as `hostname`/`model`), never used for routing or security decisions |
| `client_ip` | nullable string, the observed source address of the request | resolved by the panel from the peer and trusted forwarded headers; the real client once nginx realip is configured (see `docs/SECURITY.md` §7) |

```json
{"id": "9f3c...", "hostname": "OpenWrt", "model": "Xiaomi AX3200",
 "openwrt_version": "23.05.5", "mac": "aa:bb:cc:dd:ee:ff",
 "lan_ip": "192.168.50.150", "client_ip": "198.51.100.7",
 "client_version": "1.2"}
```

### `PATCH /api/v1/routers/{id}` *(operator)*

`name`, `group_name`, `notes`, `http_port`. The slug never changes after creation (it is baked
into DNS and into already-installed routers).

### `DELETE /api/v1/routers/{id}` *(operator)*

Revokes the key (rewrites `authorized_keys` + no-op if the tunnel user is absent), kills its
live console shells (each closes with `router_disconnected`; the count lands in the audit
detail), frees **both** ports, deletes the row (cascade: tokens, runtime, console sessions) and
returns `204`. The shells are signalled first because the session rows vanish with the router:
a shell left running would be a root prompt on a device with no row and no way to reach it.
The router's ssh then dies on its next reconnect attempt ("Permission denied") and procd
retries forever; run the uninstaller on the router to stop that.

### `POST /api/v1/routers/{id}/rotate-key` *(operator)*

The request carries `?confirm=true` for a router that already has an installed key. Without it
the endpoint refuses with `409 rotate_confirmation_required` and leaves the key, the status and
the listeners untouched, so a mis-click or a stale tab cannot revoke a live tunnel's credential.
The response error carries `details.requires_confirmation` so a client can tell this refusal
from a permission error. A router that has never exchanged a key has nothing live to lose and
rotates on a plain request.

→ `200` `RotateKeyOut`:

```json
{
  "bootstrap_token": "...",
  "bootstrap_expires_at": "...",
  "install_command": "...",
  "install_script_url": "...",
  "note": "The previous key is revoked immediately; the router re-registers itself."
}
```

The old key is revoked **at once** and the ports are retained, so a re-install lands on the same
vhost and listener. Status returns to `pending` until the router exchanges the new token.

The audit row `router.rotate` records `details.confirmed`, so an unexplained rotation in the
audit log is visibly distinguishable from one an operator confirmed.

### `GET /api/v1/routers/{id}/script` *(operator)*

For "Show install script" on a router that has **not** been installed yet. Returns a fresh token
+ command (the old one is invalidated). For an installed router: `409 already_installed` unless
`?reissue=true` and the caller is an admin, which is equivalent to rotate-key.

### `GET /api/v1/routers/{id}/status`

Cheap endpoint for the wizard's 2-second poll.

```json
{
  "id": "9f3c...", "status": "online", "phase": "done", "online": true,
  "tunnel_present": true, "health_ok": true,
  "last_seen_at": "2026-11-17T21:43:02Z", "last_heartbeat_at": "2026-11-17T21:42:58Z",
  "message": "LuCI responded"
}
```

`phase` is derived, not stored:

| phase | Condition | Wizard shows |
|---|---|---|
| `waiting` | no key yet | "Waiting for connection" |
| `connected` | tunnel up, no heartbeat yet | "Connected" |
| `reporting` | tunnel up + heartbeat, health not yet ok | "Receiving initial report" |
| `done` | tunnel up + heartbeat + health ok | "Done" |
| `offline` | had a key, nothing observed | "Router is offline" |

---

## Bootstrap (router-facing, unauthenticated)

### `GET /api/v1/routers/install?os=linux|freebsd|windows`

Header: `X-Bootstrap-Token`.

→ `200 text/x-shellscript`, `Cache-Control: no-store`, with `TG_PANEL_URL`,
`TG_BOOTSTRAP_TOKEN`, `TG_TLS_VERIFY` (`1` or `0`, from the agent endpoint's `verify_tls`) and
`TG_AGENT_PUBKEY` (the panel's usign-format Ed25519 agent-signing public key, generated on first
use under the data directory) substituted into the script body. The token is **never** echoed in
a URL, a log line or a response header.

The `os` parameter only selects the shell dialect of the generated script (`linux` → POSIX sh,
`freebsd` → sh with `pkg` notes, `windows` → a PowerShell equivalent that is documented but
marked experimental).

`TG_TLS_VERIFY=0` makes the body fetch with `-k` (curl) or `--no-check-certificate`
(wget/uclient-fetch) and prefixed with a comment saying so; with `1` the body is byte-for-byte what
it was before the flag existed. The installer writes the value into `tunnelgate.main.tls_verify`,
which is what the agent (and the heartbeat) read from then on.

### `POST /api/v1/routers/bootstrap/exchange`

Headers: `X-Bootstrap-Token`. Body (`BootstrapReport`, all optional):

```json
{"hostname": "OpenWrt", "model": "Xiaomi AX3200", "openwrt_version": "23.05.5",
 "mac": "aa:bb:cc:dd:ee:ff", "lan_ip": "192.168.50.150", "uptime_seconds": 84213,
 "client_version": "1.2"}
```

→ `200` `BootstrapExchangeOut`

`ssh.host` is what the installer dials from the router, so it is **never** the panel's loopback
probe address: a loopback `TUNNELGATE_SSH_HOST` falls through to the hostname of
`TUNNELGATE_PUBLIC_URL` (`Settings.ssh_dial_host`). A non-loopback `ssh_host` is returned as
configured. If neither resolves to something dialable, the loopback value comes back unchanged
and the installer refuses on the host-key pin - see `docs/CONFIGURATION.md` Trap 13.

```json
{
  "router_id": "9f3c...",
  "router_name": "Office AP",
  "slug": "office-ap",
  "ssh": {"host": "203.0.113.10", "port": 22, "username": "tunnelgate",
          "host_key_fingerprint": "SHA256:...", "host_key_type": "ssh-ed25519"},
  "tunnel": {"remote_port": 20001, "bind_address": "127.0.0.1",
             "router_http_port": 80, "local_target": "127.0.0.1:80",
             "url": "https://office-ap.panel.example.com"},
  "console": {"enabled": true, "ssh_user": "root", "allowed_from": "127.0.0.1",
              "console_port": 25001, "target_port": 22,
              "authorized_keys_path": "/etc/dropbear/authorized_keys", "shell": "/bin/ash"},
  "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n...",
  "private_key_path_hint": "/root/.ssh/tunnelgate_ed25519",
  "api_token": "tg_9f1c...",
  "heartbeat_url": "https://panel.example.com/api/v1/routers/9f3c.../heartbeat",
  "key_fingerprint": "SHA256:...",
  "server_time": "2026-11-17T21:42:34Z"
}
```

The token is consumed **before** the key is generated, inside one transaction, so two
simultaneous exchanges cannot both succeed. The private key exists only in this response body:
it is not logged, not cached, not written to a server file, and not recoverable afterwards.

`heartbeat_url` is built from the **agent endpoint**, not from `TUNNELGATE_PANEL_URL`: it is the
address this router will actually dial from its own network. If you are moving the panel later,
change the agent endpoint (`PUT /api/v1/settings/agent-endpoint`) and re-issue the script;
already installed routers are re-pointed by their heartbeat instead (see
[Heartbeat](#heartbeat-router-facing)).

Rate limits, all of which answer `429 rate_limited` with `Retry-After`:

| Limit | Value | Scope |
|---|---|---|
| `EXCHANGE_LIMIT` | 60 per 60 s | per client IP, counted **separately** for `/install` and `/bootstrap/exchange` |
| `SCRIPT_LIMIT` | 5 per 15 min | per **token**, on `/install` only - independent of the caller's address |

The per-IP window is generous because a router may retry the installer while the operator watches
its console. The per-token cap is the tighter of the two on purpose: every `/install` render
echoes the live single-use credential into the response body, so a caller who rotates source
addresses could otherwise keep pulling the same token for its whole TTL. Hitting it means
"mint a new token", not "wait" - the token is telling you it has been handled enough.

---

## Heartbeat (router-facing)

### `POST /api/v1/routers/{id}/heartbeat`

Header: `X-Api-Token`. Body: `HeartbeatIn` (hostname, model, openwrt_version, uptime_seconds,
mac, lan_ip, tunnel_pid, client_version, console_serial, console_installed, luci_session,
console_host_key_fingerprint).

`console_host_key_fingerprint` is optional: the SHA-256 fingerprint (`SHA256:...`) of the
router's own SSH (dropbear) host key, reported by the agent from its local host-key file. The
panel pins the first well-formed value on the router and refuses console opens while it has
none. A later value that differs is logged as a mismatch and does not overwrite the pin - an
admin clears the pin with `DELETE .../console/host-key` and the next heartbeat re-pins the key
the router reports. A malformed value is ignored and logged.

`luci_session` is optional and is how a router offers TunnelGate passwordless LuCI access: an
agent-minted rpcd/ubus session id, 32 lowercase hex characters. The router creates it locally
with `ubus call session create {"timeout":0}`, sets `token` and `username` in its values,
grants the `ubus`/`uci`/`file` scopes and every top-level group from
`/usr/share/rpcd/acl.d/*.json`, and repeats the id on every heartbeat. The panel stores it in
`router_luci_sessions`; clearing the field with an empty string (`""`) or revoking/rotating the
router's key deletes the stored row and the gate falls back to the browser's own LuCI cookies.
An absent field leaves the stored session alone; a malformed value is ignored and logged. The
id is never echoed in the response.

→ `200` `HeartbeatOut`

```json
{"ok": true, "status": "online", "server_time": "...", "tunnel_present": true,
 "desired": {"heartbeat_url": "https://panel.example.com/api/v1/routers/9f3c.../heartbeat",
             "ssh": {"host": "panel.example.com", "port": 22,
                     "username": "tunnelgate",
                     "host_key_fingerprint": "SHA256:...",
                     "host_key_type": "ssh-ed25519"},
             "agent_update": {"version": "1.6",
                              "url": "https://panel.example.com/api/v1/routers/9f3c.../agent-update",
                              "sha256": "<64 hex>",
                              "signature": "<base64 usign Ed25519 signature>"}},
 "console": {"serial": 1, "user": "root",
             "public_key": "ssh-ed25519 AAAA... tunnelgate-console",
             "fingerprint": "SHA256:...",
             "authorized_keys_path": "/etc/dropbear/authorized_keys", "shell": "/bin/ash"}}
```

`desired` is the **only** channel that re-points a router which is already installed. It carries
the address the router should use from now on, built from the agent endpoint (Settings →
Agent endpoint, falling back to `TUNNELGATE_PANEL_URL`; see [Settings](#settings-admin-only-csrf)),
**not** from the panel's internal address. The agent compares it with the `heartbeat_url` it has
stored, and when the two differ and the new value starts with `http://` or `https://` it rewrites
`tunnelgate.main.heartbeat_url` in UCI and logs `panel moved: heartbeat_url updated to ...`. It is
repeated on every heartbeat, so a router that missed a beat still converges, and a value that is
not an http(s) URL is ignored with a log line rather than written. See
`docs/INSTALL_SERVER.md`, "Moving the panel without re-installing routers".

`desired.ssh` repeats the SSH endpoint the bootstrap exchange handed out: `host`, `port`,
`username`, `host_key_fingerprint` (the host's ed25519 public-key fingerprint, or `null` when
the panel cannot read `TUNNELGATE_SSH_HOST_KEY_PATH`) and `host_key_type`. It is built from
`TUNNELGATE_SSH_HOST` (falling back to the public origin when that is loopback; see
`docs/INSTALL_SERVER.md`), `TUNNELGATE_SSH_PORT` and `TUNNELGATE_SSH_USER`, so moving a panel's
sshd also reaches routers that are already installed. The agent (1.3+) compares it with its UCI
`ssh_host` / `ssh_port` / `ssh_user`; when they differ it scans the new host with `ssh-keyscan`
and only accepts a key whose fingerprint matches `host_key_fingerprint`. On a match it rewrites
the three UCI options, replaces that host's line in `known_hosts` with the verified key and
signals the running `ssh-loop` so procd respawns it. A wrong key, an unreachable host, a missing
fingerprint or a malformed value leaves the stored endpoint untouched and logs the reason.

`desired.agent_update` is present while the router reports a `client_version` older than the
agent this panel ships (`version`, `url`, `sha256` and `signature` of the bundle). The
`signature` is the base64 body of a 74-byte usign Ed25519 signature struct over the exact
bundle bytes, made with the panel's agent-signing key (`<data_dir>/agent-signing.key`, mode
0600, generated on first use); the matching public key was pinned into the router as
`tunnelgate.main.agent_pubkey` at install time (`TG_AGENT_PUBKEY` in the install script). The
agent downloads the bundle from `POST /api/v1/routers/{id}/agent-update`, verifies the signature
with `usign`, verifies the archive and file checksums, replaces its scripts in place and
rewrites `tunnelgate.main.client_version`; it never restarts the tunnel. A router that never
reported a `client_version` gets no `agent_update` (agents older than the field cannot
understand it and need one installer re-run or key rotation).
`verify_tls` is still not part of `desired`: changing the flag never reaches an installed router,
whose policy is the `tunnelgate.main.tls_verify` option the installer wrote - see
`docs/SECURITY.md`, "When to turn certificate verification off".

`console` is present only while the router's stored key serial is behind the server's, so a
router rewrites its `authorized_keys` exactly once per rotation. New routers get the console
key at bootstrap exchange; a router that has no console key yet (added before that behaviour,
or after a rotation of `TUNNELGATE_SECRET_KEY`) is issued one on its next heartbeat and the
same response carries the registration. A heartbeat can refresh metadata and deliver the
console key; it can **never** mark a router online (that requires an observed tunnel - see
ARCHITECTURE.md §7). It also records the router's observed source address
in `client_ip` - the real client once nginx realip is configured (see `docs/SECURITY.md` §7)
- and the router-reported LAN address in `lan_ip` (e.g. `192.168.50.150`; untrusted,
informational only, same trust level as `hostname`). Both fields are searchable through the
router list's `q` filter.

---

### `POST /api/v1/routers/{id}/agent-update`

Router-facing. Authenticates with the router API token exactly like the heartbeat
(`X-Api-Token`, Basic username or an `api_token` JSON body field); a router can only fetch its
own bundle. Returns `application/gzip`: the deterministic tar.gz the panel ships
(`VERSION`, `SHA256SUMS`, `json.sh`, `ssh-loop`, `tunnelgate-heartbeat`, `tunnelgate-uninstall`,
`tunnelgate.init`), with `X-TunnelGate-Agent-Version`, `X-TunnelGate-Agent-Sha256` and
`X-TunnelGate-Agent-Signature` (base64 usign Ed25519 signature over the response body) headers
and `Cache-Control: no-store`. → `200`; `401 invalid_api_token`; `503 agent_bundle_unavailable`
when this deployment has no `agent/` tree; `503 agent_signing_unavailable` when the agent-signing
key cannot be loaded or created.

---

## Console (web shell)

### `GET /api/v1/routers/{id}/console`

→ `200`

```json
{"state": "ready", "console_port": 25001, "console_ssh_port": 22, "ssh_user": "root",
 "installed_at": "...", "fingerprint": "SHA256:...",
 "host_key_fingerprint": "SHA256:...", "host_key_pinned_at": "...",
 "active_sessions": 0, "idle_timeout_seconds": 900, "max_session_seconds": 7200,
 "max_sessions_per_user": 3}
```

`state`: `disabled` (feature off for this router) · `no_key` (no key issued yet; normally
only a revoked router or one added before eager provisioning) · `not_installed` (key created,
router has not picked it up yet) · `offline` · `host_key_unverified` (the router has not
reported its SSH host key over the heartbeat yet) · `ready`.

Two fingerprints, deliberately separate:

| Field | What it fingerprints |
|---|---|
| `fingerprint` | the **console key** the panel presents to the router (the panel's identity) |
| `host_key_fingerprint` | the **router's own SSH host key**, reported by the agent over the authenticated heartbeat and pinned; `null` until the router reports one |

`host_key_pinned_at` is when that key was first reported; while the pin is `null` the console
verifies nothing yet and the state is `host_key_unverified`, which the UI should say in those
words rather than showing an empty string that reads like "nothing to check". Compare
`host_key_fingerprint` with `ssh-keygen -lf` on the device; comparing the *other* one proves
nothing about the router.

Readable by every authenticated user for a router they may access - console state is per-router
data (ports, fingerprints, live session count), so a viewer without a grant gets `403` here
just as on the router row itself.

### `POST /api/v1/routers/{id}/console/start` *(operator, CSRF)*

Opens the SSH connection (this is the reachability check) and mints a one-time ticket.

→ `200` `ConsoleStartOut`

```json
{"router_id": "9f3c...", "ticket": "t_8f2...", "ws_path": "/api/v1/routers/9f3c.../console/ws?ticket=t_8f2...",
 "expires_at": "2026-11-17T21:43:04Z", "console_port": 25001}
```

Ticket: 30 s TTL, single use, bound to (router_id, user_id, client IP). Rate limited to
10 starts/minute per user. `403` for `viewer`. An operator without MFA
(`403 mfa_required`), without a PIN (`403 pin_not_set`), outside the configured PIN reuse window
(`403 pin_required`) or with a locked PIN (`403 pin_locked`) is refused here before any SSH
dial is attempted, and the refusal is audited as `console.start` with `outcome: denied`.

The dial performs the host key check, so the failures below are the ones an operator will
actually see:

| Status | `code` | Meaning |
|---|---|---|
| `502` | `console_auth_failed` | the router presented a host key that does not match its pin, or rejected the console key (see the message: it names which) |
| `502` | `console_unreachable` | the loopback listener did not answer; the router is offline or its forward is down |
| `409` | `console_no_key` | no console key, or no console port allocated (a router normally gets one at exchange or on its next heartbeat) |
| `409` | `console_host_key_unverified` | the router has not reported its SSH host key over the heartbeat yet |

The router's agent reports its SSH host key in the authenticated heartbeat and the panel
**pins** it (`host_key_fingerprint` on the read endpoint). Every console open must present that
key; while no key has been reported, the open fails with `409 console_host_key_unverified`
and the dial never starts. A different key is refused before a session exists - a reflash, a
swapped device, or an impostor inside the tunnel all look the same from here, and the recovery
is the same: verify the device out of band, then clear the pin with the
`DELETE .../console/host-key` route below and let the next heartbeat re-pin it.

### `WS /api/v1/routers/{id}/console/ws?ticket=...`

Cookie-authenticated (browsers cannot set headers on a WebSocket upgrade; the ticket is the
CSRF-equivalent proof). Frame protocol:

| Direction | Frame | Meaning |
|---|---|---|
| client → server | text | raw keystrokes typed into the terminal |
| client → server | text JSON `{"type":"resize","cols":120,"rows":32}` | terminal resized |
| client → server | text JSON `{"type":"ping"}` | keepalive |
| server → client | text | raw shell output (ANSI included) |
| server → client | text JSON `{"type":"status","state":"connected"}` | lifecycle |
| server → client | text JSON `{"type":"exit","reason":"idle_timeout"}` | session ended |

Close reasons: `idle_timeout`, `max_duration`, `client_closed`, `router_disconnected`,
`admin_terminated`, `server_shutdown`.

### `DELETE /api/v1/routers/{id}/console/host-key` *(admin, CSRF)*

Forget the router's pinned SSH host key; the next heartbeat reports and re-pins the key the
router currently presents. → `204`

The pin cannot relearn itself from a console dial: a router that has been taken over would
report its own host key and every console would silently talk to the attacker. A router that
was legitimately reflashed or physically replaced genuinely does come back with a new host
key, so an admin with out-of-band proof of the device - console cable, physical access, a
trusted second path - clears the pin here, and the next heartbeat re-pins the key the router
reports. Until that heartbeat the console stays `host_key_unverified`.

Verify the device **before** calling this. Calling it because a console opening felt wrong is
the exact move someone who took the router needs, which is why it is admin-only and audited as
`console.host_key.cleared` with the discarded fingerprint, who discarded it and from where.

| Status | `code` | Meaning |
|---|---|---|
| `204` | - | pin cleared (also when there was no pin) |
| `404` | `router_not_found` | no such router |
| `403` | `forbidden` | caller is not an admin |
| `403` | `csrf_failed` | missing or stale CSRF token |

It terminates nothing: live shells were verified when they opened and keep running.

### `DELETE /api/v1/console/sessions/{id}` *(admin, CSRF)*

Force-close one live console session. → `204`

The panel does not write `closed_at` here: it signals the handler that owns the shell and that
handler's teardown stamps the row, the byte counters and the `console.close` audit entry. One
writer per row is why a kill cannot leave a finished-looking row in front of a shell that is
still running.

| Status | `code` | Meaning |
|---|---|---|
| `404` | `console_session_not_found` | no such `ConsoleSession` row |
| `409` | `console_session_closed` | the session already ended; `details.close_reason` says how |
| `409` | `console_session_not_live` | the row is open but no handler in this process owns it (still starting, or left over from a previous run) |
| `403` | `forbidden` | caller is not an admin |
| `403` | `csrf_failed` | missing or stale CSRF token |

The kill is audited as `console.terminate` with the target username and address, and the session
itself closes with reason `admin_terminated`.

### `GET /api/v1/console/sessions`

Recent `ConsoleSession` rows. Operators see their own; admins see all. Filters: `router_id`,
`limit`, `offset`.

```json
{"items": [{"id": "...", "router_id": "...", "router_name": "Office AP", "username": "alice",
            "client_ip": "198.51.100.7", "started_at": "...", "closed_at": "...",
            "close_reason": "client_closed", "bytes_in": 8123, "bytes_out": 40211}],
 "total": 1}
```

### `GET /api/v1/routers/{id}/console/sessions`

The same rows scoped to one router, same filters and shape. It is what the router detail page
asks for; `404 router_not_found` if the router does not exist.

---

## Audit

### `GET /api/v1/audit`

Filters: `router_id`, `actor`, `action`, `outcome`, `limit` (default 100, max 1000), `offset`.

The audit stream is **global**: every authenticated role, `viewer` included, can read every
row, including rows naming routers the caller has no grant for. `router_id` and the other
filters narrow the result, they do not enforce access. Per-router audit scoping is deliberately
not implemented; see [SECURITY.md §8](SECURITY.md#8-audit).

```json
{"items": [{"id": 41, "ts": "...", "actor_username": "alice", "action": "router.create",
            "outcome": "ok", "router_id": "...", "router_name": "Office AP",
            "ip": "198.51.100.7", "detail": null}], "total": 41}
```

Actions: `auth.login`, `auth.login_failed`, `auth.mfa_enrolment_required`, `auth.logout`, `auth.password`, `auth.remember`, `router.create`,
`router.update`, `router.delete`, `router.rotate`, `router.script`, `router.exchange`,
`luci.open`, `console.start`, `console.open`, `console.close`, `console.terminate`,
`console.host_key.cleared`, `user.create`, `user.update`, `user.delete`,
`user.grants.update`, `user.grants.revoke`,
`auth.mfa_required`, `auth.mfa_failed`, `auth.mfa_setup_started`, `auth.mfa_totp_enabled`,
`auth.mfa_totp_disabled`, `auth.mfa_recovery_regenerated`, `auth.passkey_challenge`,
`auth.passkey_registered`, `auth.passkey_deleted`,
`settings.agent_endpoint.save`,
`settings.agent_endpoint.reset`, `settings.agent_endpoint.test`,
`auth.pin_set`, `auth.pin_changed`, `auth.pin_verified`, `auth.pin_failed`.

`settings.agent_endpoint.test` is written with `outcome: "error"` when the probe failed even
though the request itself was allowed (the same convention `console.start` uses when the SSH
dial fails): the row records what the panel found, not whether it was permitted to look.

`luci.open` is throttled to at most one row per (user, router, minute) so a LuCI page with 40
subresources does not create 40 rows.

### `GET /api/v1/audit/failed-logins`

Summary of **refused sign-ins** in the last `window_hours` (default 24, max 168): the three
audit actions above that record a miss - `auth.login_failed`, `auth.mfa_failed` and
`auth.pin_failed`. Same access rule as the audit stream: any authenticated role may read it,
and it only aggregates rows the caller can already read from `GET /api/v1/audit`.

```json
{"window_hours": 24, "since": "2026-12-29T15:00:00Z", "total": 6,
 "login_failed": 4, "mfa_failed": 1, "pin_failed": 1,
 "unique_ips": 2, "unique_usernames": 2,
 "reasons": {"bad_credentials": 3, "rate_limited": 1, "totp": 1, "pin_incorrect": 1},
 "top_ips": [{"ip": "198.51.100.7", "attempts": 5, "usernames": 2, "last_seen": "..."}],
 "recent": [{"id": 91, "ts": "...", "action": "auth.login_failed",
             "actor_username": "admin", "ip": "198.51.100.7", "reason": "bad_credentials"}]}
```

`reasons` maps each refusal reason (the `reason` field of the audit row's `detail`, or `method`
for a wrong TOTP/recovery/passkey code; `unknown` when the row carries neither) to its count.
`top_ips` is the ten busiest source addresses, `recent` the ten newest refused attempts
(newest first). Failed sign-ins never include the attempted password.

---

## Users *(admin only)*

`GET /api/v1/users` · `POST /api/v1/users` · `PATCH /api/v1/users/{id}` ·
`DELETE /api/v1/users/{id}`

```json
{"username": "bob", "password": "at-least-12-chars", "display_name": "Bob", "role": "operator"}
```

Passwords follow the same policy as `seed-admin`: at least 12 characters, no leading/trailing
whitespace, not the username, at least two of letters/digits/symbols, and not a common
password. A password shorter than 12 is a `422` from request validation; the other rules are
`400 validation_error` with the reason in `error.message`. Existing hashes are not re-checked at
login.

The last active admin cannot be deleted or demoted (`409 last_admin`).

The grant routes below decide which routers a `viewer` may reach; see
[Per-router access](#per-router-access-grants) for the rule they feed.

### `GET /api/v1/users/{id}/routers` *(admin)*

The routers granted to one user, in the router list shape the rest of the panel uses. Only
meaningful for a `viewer`: `admin` and `operator` are allowed on every router without a row
here, so an empty list for them is not a lack of access.

→ `200` `{"items": [RouterOut, ...], "total": 2}`

### `PUT /api/v1/users/{id}/routers` *(admin, CSRF)*

```json
{"router_ids": ["a1b2...", "c3d4..."]}
```

**Replaces** the whole set for that user - it is not a merge. A set operation is idempotent, so
a retry after a timeout cannot double-grant, and the audit row records the state that resulted
instead of a delta nobody can replay against an unknown starting point. Send
`{"router_ids": []}` to revoke everything.

→ `200` with the same envelope as `GET`, now describing the new set.

| Status | `code` | Meaning |
|---|---|---|
| `400` | `validation_error` | an id in `router_ids` does not exist; the message and `details.fields` name it |
| `403` | `forbidden` | caller is not an admin - an operator who could grant themselves routers would make the whole access check pointless |
| `403` | `csrf_failed` | missing or stale CSRF token |
| `404` | `not_found` | no such user |

An unknown id is refused rather than skipped: silently dropping it would tell the caller a grant
exists when no row was written, and nobody would find out until that person cannot open the
router. Router ids are validated by a single `SELECT ... WHERE id IN (...)`, so the whole body
is rejected or none of it is.

Grants and roles are independent on purpose. Promoting a user to `admin` or `operator` leaves
their rows in place - redundant, harmless, and the whole permission again if the role ever falls
back to `viewer`. Demoting to `viewer` does **not** create grants and does not copy anything
from the old role: until an admin grants routers, that user reaches none. Nothing deletes rows
behind the caller's back here; deleting the user or the router does, by `ON DELETE CASCADE`.

Audited as `user.grants.update` with `detail` = `{"username", "router_ids", "added",
"removed"}`.

### `DELETE /api/v1/users/{id}/routers/{router_id}` *(admin, CSRF)*

→ `204`. Removes exactly one grant and audits `user.grants.revoke` with
`detail: {"username": "...", "router_ids": ["<router_id>"]}`.

`404 not_found` when that user has no grant for that router: a delete that reports success while
doing nothing teaches the caller the router was protected when it was not.

---

## Settings *(admin only, CSRF)*

One thing is editable from the panel: the **agent endpoint**, i.e. the scheme, host and port a
router dials. It is deliberately not the same value as `TUNNELGATE_PANEL_URL`.

| Value | Answers | Used by |
|---|---|---|
| `panel_url` (`TUNNELGATE_PANEL_URL`) | where the panel listens for **its own** proxy - the `proxy_pass` target, usually `http://127.0.0.1:8080` | the nginx/Caddy route renderer, login redirects |
| agent endpoint | where a **router** dials the panel - `https://panel.example.com` | install command, script body, bootstrap exchange `heartbeat_url` and `ssh`, heartbeat `desired.heartbeat_url` and `desired.ssh` |

On a flat install they are the same string and nothing needs to be set. They must differ as soon
as a TLS terminator, a cloud load balancer or a non-default port sits in front of the panel: the
panel still binds loopback, while routers dial the public address. Pointing `panel_url` at the
public name to fix that would break the panel's own routing, which is why the override lives in
the database and not in the env file.

The endpoint also carries one bit of TLS policy, `verify_tls` (default `true`). It is
deliberately **not** part of `agent_url`: the URL stays a plain address that can be pasted into a
shell or printed in a log line, while the policy travels beside it - `false` makes the install
command fetch with `-k` / `--no-check-certificate` and makes the agent accept a certificate it
cannot verify. An `http` endpoint is always `true`, because there is no certificate to verify.

Source is reported honestly in every response: `environment` (from `TUNNELGATE_PANEL_URL`, or
from `TUNNELGATE_PUBLIC_URL` when the former is loopback and therefore unreachable from a router)
or `database` (the admin stored an override).

### `GET /api/v1/settings/agent-endpoint`

→ `200`

```json
{
  "agent_url": "https://panel.example.com",
  "agent_endpoint": {"scheme": "https", "host": "panel.example.com", "port": null,
                     "source": "environment", "verify_tls": true}
}
```

`port: null` means "the scheme default" (80/443); a port equal to that default is normalised
away, so `https` + `443` and `https` + `null` produce the same `agent_url`. IPv6 hosts are
stored unbracketed and rendered bracketed.

`verify_tls` is what the router is told to do with the panel's certificate: `true` (the default)
verifies it, `false` accepts a self-signed or otherwise unverifiable one. Rows written before this
field existed read as `true`.

→ `409 agent_endpoint_unusable` when `TUNNELGATE_PANEL_URL` cannot be parsed as an http(s) URL
and no override is stored. Nothing is broken in that state - installs and heartbeats fall back to
the raw string - but the panel cannot tell an operator what routers are dialling, so the fix is
to `PUT` an endpoint.

`403` for `viewer` and `operator`. The endpoint itself is public information (routers resolve
it), but the panel's own reachability details are not something every account needs.

### `PUT /api/v1/settings/agent-endpoint`

```json
{"scheme": "https", "host": "panel.example.com", "port": 8443, "verify_tls": false}
```

`scheme` is `http` or `https`; `host` is a hostname, an IPv4 literal or an IPv6 literal (bare or
bracketed) and must not carry a scheme, a port, a path, credentials or separators; `port` is
optional; `verify_tls` is optional and defaults to `true` - omit it and routers verify the
certificate. → `200` with the same envelope as `GET`, `source` now `database`.

One normalisation a client author should know about: `scheme: "http"` with `verify_tls: false`
comes back as `verify_tls: true`. It is not a rejection - there is no certificate on an `http`
endpoint to verify or to skip, so the flag is stored as the no-op it is. Read the response, not
the request, if you need to know what routers are being told.

Field-level validation failures are a `422` in the standard envelope, with one entry per bad
field so the SPA can highlight it:

```json
{"error": {"code": "validation_error", "message": "That endpoint is not usable",
  "details": {"fields": [
    {"loc": ["body", "host"], "msg": "Host must not contain spaces, paths, credentials or separators"},
    {"loc": ["body", "port"], "msg": "Port must be between 1 and 65535"}]}}}
```

Nothing is written when validation fails. A stored value is re-validated on every read: a row
that an older version wrote and that no longer parses is ignored with a log line and the
environment value applies again, so a bad row can never produce a URL that routers cannot parse.

Effect is immediate and needs no restart. The next `POST /api/v1/routers`, rotate-key and
`GET .../script` render the install command from the new value; the next bootstrap exchange hands
out the new `heartbeat_url`; the next heartbeat tells every already-installed router to move.
See `docs/INSTALL_SERVER.md`, "Moving the panel without re-installing routers".

The flag changes nothing about the address: the next `POST /api/v1/routers` renders a command
that fetches with `-k` / `--no-check-certificate` instead of verifying. It reaches **new**
installs only - a router that is already installed keeps the policy in its own UCI option, since
the heartbeat's `desired` payload carries the heartbeat address, the SSH endpoint and the agent update bundle metadata (never the TLS flag)
(see [Heartbeat](#heartbeat-router-facing)).

Audit: `settings.agent_endpoint.save`, `detail: {agent_url, verify_tls}`.

### `DELETE /api/v1/settings/agent-endpoint`

Drops the override so `TUNNELGATE_PANEL_URL` applies again. → `200` with the now-effective
envelope (`source: environment`). **Idempotent**: deleting when nothing is stored is not an
error, it reports what is in effect. `409` if the override came out and the environment value is
still unusable - that combination is worth seeing rather than hiding.

Audit: `settings.agent_endpoint.reset`, `detail: {removed: bool, agent_url: ..., verify_tls}`.

### `POST /api/v1/settings/agent-endpoint/test`

Probes a **candidate** endpoint from the panel and reports what came back. Body is the same
`{scheme, host, port, verify_tls}`; it is validated exactly like `PUT` and validated **before**
anything is sent.

`verify_tls: false` is honoured here too, and it has to be: if the probe verified the certificate
of an endpoint whose routers are told not to, it would answer `ok: false` for a panel that works,
and the operator would go looking for the wrong fault.

→ `200`

```json
{"ok": true, "checked_url": "https://panel.example.com/api/v1/health",
 "status_code": 200, "latency_ms": 41, "error": null}
```

A failure is still `200` with `ok: false` and a reason in `error` - "connection refused" is an
answer, not a server error:

```json
{"ok": false, "checked_url": "https://panel.example.com/api/v1/health",
 "status_code": null, "latency_ms": null, "error": "ConnectError: [Errno -2] Name or service not known"}
```

`error` is one of three shapes: `"<ExceptionType>: <message>"` (DNS, TCP, TLS - truncated to 300
characters), `"HTTP <status> from <url>"` (something answered, not with a 200), or `"Reached
something, but it is not a TunnelGate panel (no health payload)"` (200 but no
`{"status": "ok"}` body - a captive portal, a proxy error page). `ok: true` requires **both**
HTTP 200 and a JSON body whose `status` is `ok`.

The probe is exactly one unauthenticated `GET <url>/api/v1/health` with redirects **not**
followed and a 5 s timeout, verifying the certificate unless the candidate says `verify_tls: false`.
It never persists the candidate: after a successful test the effective endpoint is unchanged.

This is the only reliable way to tell "the router will reach this address" apart from "my
browser can" - the panel's network position is the one that matters. It is admin-only because it
makes the panel issue an outbound request to an operator-chosen address, and every attempt is
audited (`settings.agent_endpoint.test`, `detail: {checked_url, error, verify_tls}`).

---

## Meta

### `GET /api/v1/health` (no auth)

```json
{"status": "ok", "time": "2026-11-17T21:42:34Z"}
```

The body carries no version. The running version is returned in the `X-TunnelGate-Version`
response header on `GET` and on `HEAD` (so `curl -sI <panel>/api/v1/health` reports it), which
is what `scripts/update.sh` reads to prove which release answered after a restart. The
authenticated config endpoint below still includes `version` for the SPA. Probes that need
liveness only, such as the panel's own agent-endpoint check, rely on HTTP 200 and
`{"status": "ok"}`.

### `GET /api/v1/config`

```json
{"panel_url": "http://127.0.0.1:8080", "subdomain_suffix": "panel.example.com",
 "route_mode": "subdomain", "gateway_host": "gate.panel.example.com",
 "bootstrap_ttl_minutes": 15, "poll_interval_seconds": 2, "proxy_driver": "nginx",
"version": "1.11.5-r1",
 "agent_url": "https://panel.example.com",
 "agent_endpoint": {"scheme": "https", "host": "panel.example.com", "port": null,
                    "source": "environment", "verify_tls": true},
 "agent_endpoint_testable": true, "pin_reuse_seconds": 60}
```

The two URLs answer different questions and are deliberately not the same field:

| Field | Meaning |
|---|---|
| `panel_url` | where the panel listens for **its own** reverse proxy (`proxy_pass` target). Loopback in the shipped layout. |
| `agent_url` | the base URL a **router** dials - what the installer, bootstrap exchange and heartbeat use. |
| `agent_endpoint` | the parsed form of `agent_url` plus its `source` (`environment` or `database`) and its TLS policy `verify_tls`. `null` when `TUNNELGATE_PANEL_URL` is unparseable and no override is stored. |
| `agent_endpoint_testable` | `false` exactly when `agent_endpoint` is `null` - there is nothing well-formed to probe. |

`agent_url` is always populated: it falls back to the raw `TUNNELGATE_PANEL_URL` string even when
that string does not parse, so the SPA can show an operator what routers are being told.

When `TUNNELGATE_PANEL_URL` is loopback (the documented shape: nginx on the panel host forwards
to it) the endpoint comes from `TUNNELGATE_PUBLIC_URL` instead, because no router on a customer
network can dial `127.0.0.1` - and an install command naming loopback only works on the panel
host itself. A loopback origin in both places is still reported, so `doctor` can explain it. Setting
the override is `PUT /api/v1/settings/agent-endpoint` (see [Settings](#settings-admin-only-csrf)).

### `GET /api/v1/stats`

```json
{"routers_total": 12, "routers_online": 9, "routers_offline": 2, "routers_pending": 1,
 "ports_free": 456, "users_total": 3, "console_sessions_active": 1}
```

The router and console counters describe **the routers the caller may reach** (`admin` and
`operator`: all of them; a `viewer`: the granted set), because a fleet's size and health is
information about routers a viewer was not given. `users_total` is a panel-wide account count
and is not scoped.

### `GET /api/v1/update`

```json
{"current_version": "1.11.5-r1", "latest_version": "1.12.0", "available": true,
 "release_url": "https://github.com/Ghost-in-the-dark/tunnelgate/releases/tag/v1.12.0",
 "published_at": "2026-12-30T00:00:00Z", "checked_at": "2026-12-30T04:00:00Z",
 "error": null, "enabled": true}
```

Answers whether a newer TunnelGate release exists. It needs a session but not a particular
role: the answer is a property of the running panel, not of a router, so every signed-in account
sees the same thing and the SPA shows a notice with the release link.

The panel makes a single outbound `GET` of the repository releases API and caches the result for
six hours (five minutes after a failure). `current_version` is always the running version;
`latest_version`, `release_url` and `published_at` stay `null` until the first successful lookup;
`available` is true only when `latest_version` is strictly newer than `current_version`. A failed
lookup still returns `200` with `error` set to one of `timeout`, `network error`, `HTTP <code>`
or `invalid response`, and keeps the previous good answer beside it.

Outbound checks are skipped entirely (and `enabled` is `false`, with `checked_at` and
`latest_version` `null`) when `TUNNELGATE_CHECK_FOR_UPDATES` is set to `0`, `false`, `no` or `off`.
`TUNNELGATE_UPDATE_CHECK_URL` overrides the feed address for a mirror. Both are plain environment
variables rather than settings in `app/config.py`, so they are not part of the settings inventory
or the environment example.

---

## Internal: the router launch hand-off

Not part of the public API, but this is how a browser gets from the panel to a router's LuCI
without a domain-wide session cookie. `docs/SECURITY.md` §6 has the reasoning.

### `GET /__tg/launch?router=<slug|id>&next=<path>` *(session required)*

Runs on the panel host, where `tg_session` actually is.

```
GET /__tg/launch?router=office-ap&next=/cgi-bin/luci
-> 303 Location: https://office-ap.panel.example.com/__tg/enter?t=<ticket>
   Cache-Control: no-store
```

* The caller must hold a panel session (`401 not_authenticated` otherwise), **and** may reach
  the router: a `viewer` without a grant gets `403 forbidden` (or, when the request looks like a
  browser navigation, a `303` to the login form carrying `?router=`). A ticket is a credential
  for one router, so minting one asks the same question the gate asks.
* `next` is sanitised to a same-host absolute path (`/` on anything else - `//host`,
  `/\host`, `https://...` and a bare segment all become `/`).
* The ticket is 32 random bytes, valid for `TUNNELGATE_LAUNCH_TICKET_TTL_SECONDS` (120 s),
  **single use**, and bound to *(router, user, target path)*. Only its SHA-256 is stored, in
  memory, so a restart drops hand-offs in flight.
* `404 router_not_found` for an unknown or revoked router.
* The account needs MFA enrolled and a recently verified 6-digit PIN (see the PIN section above):
  otherwise `403 mfa_required` / `pin_not_set` / `pin_required` / `pin_locked`, and a browser
  navigation is redirected `303` to `<panel>/pin?router=<slug>&next=<path>&reason=<code>`.
* Audits `luci.launch` with `detail: {"next": "<sanitised path>"}`.

This is the URL the SPA's "Open LuCI" and "Public route" controls follow, and the one the login
page redirects to when it is given `?router=`.

### `GET /__tg/enter?t=<ticket>&next=<path>` *(reached through a router vhost)*

Arrives at the panel **through the router vhost** (`location = /__tg/enter` is proxied here with
`router=$tg_slug`), which is what makes the `Set-Cookie` land on `<slug>.<suffix>` rather than
on the panel.

With `TUNNELGATE_ROUTE_MODE=path` the same endpoint is reached on the gateway host instead, and
the router is identified by the first path segment rather than by the `Host` header: nginx passes
the original URI in `X-Original-URI` and the panel reads `/<slug>/` from it. The cookie then
carries `Path=/<slug>/` and the target defaults to `/<slug>/` rather than `/`.

* Valid ticket, or an already-valid `tg_luci` for this router → `303` to the target path and
  `Set-Cookie: tg_luci=<router_id>.<user_id>.<expiry>.<hmac>; Path=/; HttpOnly; Secure;
  SameSite=Lax`, lifetime `TUNNELGATE_ROUTER_SESSION_TTL_MINUTES` (60).
* Expired ticket, replay, ticket minted for a different router, or a `Host` that does not belong
  to the router → `302` to `<panel>/login?router=<slug>&next=<path>`. Never an error page: a
  stale link has to end up somewhere the operator can sign in and continue.
* No `auth_request` guards this location - it is the way in, and it fails closed on its own.

### `GET /__tg/enter/status` 

Diagnostic JSON: `{"authorized": bool, "router": "<slug>", "user": "<name>|null",
"cookie": "<cookie name>"}`. Read-only; useful when a deployment thinks it is authenticated and
the gate disagrees.

### `GET /__tg/auth?router_id=<id>&uri=<original-uri>`

Called by nginx `auth_request` for every request to `https://<slug>.<domain>`, and in path
mode for every request to `https://<gateway>/<slug>/...` (the router id reaches nginx from the
matched `location`, so the browser still cannot choose it).

Accepts **either** credential:

1. the panel session (`tg_session`, sent by a browser on the panel host), or
2. `tg_luci` for exactly this `router_id`, read from the `X-Tg-Luci-Cookie` header that the
   rendered auth snippet sets from `$cookie_tg_luci` - never from the whole `$http_cookie`,
   so no other cookie can influence the decision. The cookie jar is consulted as well, for a
   direct request to the panel.

```
200  + X-Tg-User, X-Tg-Role, X-Tg-Router, X-Tg-Luci-Cookies   -> nginx proxies the request
401  {"error": {"code": "not_authenticated"}} -> nginx redirects to the panel login
```

`X-Tg-Luci-Cookies` is the complete `Cookie` header to send to the router's LuCI; the rendered
nginx location captures it with `auth_request_set $tg_luci_cookie
$upstream_http_x_tg_luci_cookies;` and then sends `proxy_set_header Cookie
$tg_luci_cookie;` (Caddy uses the equivalent `vars` handler). When the router has reported a
stored rpcd session and the caller is `admin` or `operator`, the header is
`sysauth=<sid>; sysauth_http=<sid>; sysauth_https=<sid>`, so the browser is signed in to LuCI
without a LuCI password. Otherwise - `viewer`, a router that has not reported a session, or a
failed rpcd mint - it rebuilds the header from the browser's own `sysauth`, `sysauth_http`
and `sysauth_https` cookies (only cookie-safe characters pass through; anything else is
dropped), so the operator can still log in to LuCI directly. The header never carries
`tg_session` and is a subrequest-only response header - the browser never sees it.

The panel-session credential also requires MFA enrolled and a PIN verified within the last
`Settings.pin_reuse_seconds` / `TUNNELGATE_PIN_REUSE_SECONDS` (default 60, implemented in `app/services/pin.py`); the `tg_luci` router-cookie credential requires the MFA/PIN
rows to exist but not a fresh verification, because that cookie was minted after one. Either way
the refusal is the same `401 not_authenticated` body.

It fails closed: an unknown router, a disabled account, a forged signature, a cookie for a
different router, a missing or stale PIN, and a **router the caller was not granted** all produce the same `401`.
That last one matters: a viewer is refused with the identical body an unauthenticated caller
gets, so the status code and message never reveal whether a router id exists. Both responses
carry `Cache-Control: no-store`.

It audits `luci.open` (throttled) with `detail: {"uri": "...", "credential":
"panel-session"|"router-cookie"}`, so the audit log answers "who looked at which router, and
with which credential". A refusal is logged at INFO naming the router and the role, and is not
audited: the row that matters is the open that succeeded.

The decision is two questions in that order - *who* is calling (the credential above) and
*whether* that user may reach this router (`app/services/access.py`: `admin`/`operator` always,
`viewer` only with a grant). Keeping them separate is what makes the gate safe to call from
nginx on every subresource: it costs one indexed lookup on `router_grants` per request and
decides nothing else.
