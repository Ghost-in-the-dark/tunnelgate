/** Wire types. Mirrors app/schemas.py exactly - if the API adds a field, add it here. */

export type Role = 'admin' | 'operator' | 'viewer'
export type OsType = 'linux' | 'freebsd' | 'windows'
export type RouterState = 'pending' | 'awaiting' | 'online' | 'offline'
export type WizardPhase = 'waiting' | 'connected' | 'reporting' | 'done' | 'offline'

export interface User {
  id: number
  username: string
  display_name: string | null
  role: Role
  is_active: boolean
  created_at: string | null
  last_login_at: string | null
}

/**
 * What POST /api/auth/login and GET /api/auth/me answer.
 *
 * No csrf_token field: the server writes the CSRF token into the tg_csrf cookie in the same
 * response instead. It used to be in this body, and in the merged path layout - where router
 * pages are served from the panel's own origin - a compromised router page could fetch
 * /api/auth/me with the operator's cookie, read the token and then mutate anything the
 * operator could. Reading a cookie needs script in the origin; reading a JSON body needs
 * nothing but a fetch.
 */
export interface Session {
  user: User
  expires_at: string | null
  /** Minutes the session lives when the operator opts in to keep this device signed in. */
  remember_ttl_minutes?: number | null
}

/** One live panel session of the signed-in account. */
export interface PanelSession {
  id: string
  current: boolean
  ip: string | null
  user_agent: string | null
  created_at: string | null
  last_used_at: string | null
  expires_at: string | null
}

/** One second factor the server accepts for a password sign-in. */
export type MfaMethod = 'totp' | 'passkey' | 'recovery'

/**
 * 200 body of POST /api/auth/login when the account has a second factor enabled.
 *
 * No session exists yet: the session cookies stay unset until a verify endpoint answers with
 * a Session. `challenge_token` ties the follow-up code/passkey call to this sign-in.
 */
export interface MfaRequired {
  mfa_required: true
  challenge_token: string
  methods: MfaMethod[]
  expires_at: string | null
}

/**
 * 200 body of POST /api/auth/login when the account still has no second factor.
 *
 * Panel sign-in requires MFA for every account, so this does not open a session either:
 * the operator must enrol an authenticator app through the enrol endpoints before the
 * session cookies are written.
 */
export interface MfaEnrolRequired {
  mfa_enrolment_required: true
  challenge_token: string
  expires_at: string | null
}

export type LoginResult = Session | MfaRequired | MfaEnrolRequired

/** One registered passkey, as the MFA status and registration endpoints return it. */
export interface WebAuthnCredential {
  id: number
  name: string
  created_at: string | null
  last_used_at: string | null
  transports: string[] | null
}

/** 200 body of GET /api/auth/mfa. */
export interface MfaStatus {
  enabled: boolean
  totp_enabled: boolean
  passkeys: WebAuthnCredential[]
  recovery_codes_remaining: number
}

/** 200 body of GET /api/auth/pin and the setup/verify/change routes. */
export interface PinStatus {
  configured: boolean
  mfa_enabled: boolean
  recently_verified: boolean
  reuse_seconds: number
  locked: boolean
  locked_until: string | null
}

/** 200 body of POST /api/auth/mfa/totp/setup. qr_svg is a data:image/svg+xml URI. */
export interface TotpSetup {
  secret: string
  otpauth_uri: string
  qr_svg: string
}

/** 200 body of POST /api/auth/mfa/totp/enable. Recovery codes are returned once. */
export interface TotpEnableResult {
  enabled: boolean
  recovery_codes: string[]
}

/** 200 body of POST /api/auth/mfa/recovery/regenerate. Codes are returned once. */
export interface RecoveryCodesResult {
  recovery_codes: string[]
}

/** A WebAuthn challenge token plus the options JSON to feed navigator.credentials. */
export interface PasskeyOptions {
  challenge_token: string
  options: Record<string, unknown>
}

/** Serialized AuthenticatorAttestationResponse (registration). */
export interface SerializedRegistrationResponse {
  clientDataJSON: string
  attestationObject: string
  /** From AuthenticatorAttestationResponse.getTransports() when the browser exposes it. */
  transports?: string[]
}

/** Serialized PublicKeyCredential from navigator.credentials.create. */
export interface SerializedRegistrationCredential {
  id: string
  rawId: string
  type: string
  response: SerializedRegistrationResponse
  clientExtensionResults?: Record<string, unknown>
}

/** Serialized AuthenticatorAssertionResponse (authentication). */
export interface SerializedAuthenticationResponse {
  clientDataJSON: string
  authenticatorData: string
  signature: string
  /** Present for discoverable credentials; omitted when the browser returns null. */
  userHandle?: string
}

/** Serialized PublicKeyCredential from navigator.credentials.get. */
export interface SerializedAuthenticationCredential {
  id: string
  rawId: string
  type: string
  response: SerializedAuthenticationResponse
  clientExtensionResults?: Record<string, unknown>
}

export interface Router {
  id: string
  name: string
  slug: string
  group_name: string | null
  integrations: string[]
  os_type: string
  notes: string | null
  status: string
  online: boolean
  http_port: number
  remote_port: number | null
  reverse_port: number | null
  console_port: number | null
  console_ready: boolean
  bind_address: string | null
  url: string | null
  /** The clickable form of `url`: it goes through /__tg/enter, which installs a cookie scoped
   *  to that router's host. `url` alone cannot authenticate from a fresh browser. */
  launch_url: string | null
  hostname: string | null
  model: string | null
  openwrt_version: string | null
  mac: string | null
  client_ip: string | null
  /**
   * Router-reported LAN address (br-lan), distinct from client_ip which is the observed
   * heartbeat source address.
   */
  lan_ip: string | null
  client_version: string | null
  /** Agent version this panel ships. */
  agent_version?: string | null
  /** True while the router reports an older agent and will pull the update on its next heartbeat. */
  agent_update_available?: boolean
  uptime_seconds: number | null
  key_fingerprint: string | null
  has_key: boolean
  installed: boolean
  tunnel_present: boolean
  health_ok: boolean | null
  created_at: string | null
  updated_at: string | null
  last_seen_at: string | null
  last_heartbeat_at: string | null
  online_since: string | null
  bootstrap_expires_at: string | null
}

export interface RouterCreated extends Router {
  bootstrap_token: string
  bootstrap_expires_at: string
  install_command: string
  install_script_url: string
}

export interface RotateKeyResult {
  bootstrap_token: string
  bootstrap_expires_at: string
  install_command: string
  install_script_url: string
  note: string
}

export interface RouterListResponse {
  items: Router[]
  total: number
  online: number
  offline: number
  pending: number
}

export interface RouterStatus {
  id: string
  status: string
  phase: WizardPhase
  online: boolean
  tunnel_present: boolean
  health_ok: boolean | null
  last_seen_at: string | null
  last_heartbeat_at: string | null
  message: string | null
}

export interface InstallScript {
  install_command: string
  bootstrap_token: string
  bootstrap_expires_at: string
  install_script_url: string
}

export interface AuditEntry {
  id: number
  ts: string | null
  actor_username: string | null
  action: string
  outcome: string
  router_id: string | null
  router_name: string | null
  ip: string | null
  detail: string | null
}

export interface AuditListResponse {
  items: AuditEntry[]
  total: number
}

/** Refused sign-ins in one summary window, as returned by GET /api/v1/audit/failed-logins. */
export interface FailedLoginSource {
  ip: string | null
  attempts: number
  usernames: number
  last_seen: string | null
}

export interface FailedLoginRecent {
  id: number
  ts: string | null
  action: string
  actor_username: string | null
  ip: string | null
  reason: string | null
}

export interface FailedLoginsSummary {
  window_hours: number
  since: string
  total: number
  login_failed: number
  mfa_failed: number
  pin_failed: number
  unique_ips: number
  unique_usernames: number
  reasons: Record<string, number>
  top_ips: FailedLoginSource[]
  recent: FailedLoginRecent[]
}

export type AgentScheme = 'http' | 'https'

/** Where the panel lives from its own point of view, and where it came from. */
export interface AgentEndpoint {
  scheme: AgentScheme
  host: string
  /** null means "the scheme default" (80 for http, 443 for https). */
  port: number | null
  source: 'environment' | 'database'
  /**
   * True = the router verifies the panel's certificate. False = the operator accepted a
   * self-signed one, so the router cannot tell the panel from an impostor.
   *
   * The server forces this to true on an http endpoint: there is no certificate to check, and
   * a stored false there would be a claim the router could not act on. The UI therefore never
   * sends false over http - see the checkbox in Settings.
   */
  verify_tls: boolean
}

/** Body of PUT/DELETE/POST /api/v1/settings/agent-endpoint. */
export interface AgentEndpointInput {
  scheme: AgentScheme
  host: string
  port: number | null
  /** Sent on save AND on the probe: the probe must test the policy about to be saved. */
  verify_tls: boolean
}

/** 200 body of the save and the reset. */
export interface AgentEndpointResult {
  agent_url: string
  agent_endpoint: AgentEndpoint
}

/** 200 body of the reachability probe. */
export interface AgentEndpointTest {
  ok: boolean
  checked_url: string
  status_code: number | null
  latency_ms: number | null
  error: string | null
}

export interface PanelConfig {
  panel_url: string
  /** Effective base URL routers dial. May differ from panel_url when overridden. */
  agent_url: string
  /** Null when the panel has no usable endpoint at all (an unparsable panel_url, nothing stored). */
  agent_endpoint: AgentEndpoint | null
  /** False when the panel has no hostname to probe, so "Test connection" cannot work. */
  agent_endpoint_testable: boolean
  subdomain_suffix: string
  /** "subdomain" (one host per router) or "path" (one gateway host, /<slug>/ per router). */
  route_mode: string
  /** The single host routers are published under in path mode; empty otherwise. */
  gateway_host: string
  /** Address the panel's own HTTP listener binds. Read-only: it is set at launch, not here. */
  panel_listen_address: string
  /** Address the routers' reverse-tunnel listeners bind. Read-only, same reason. */
  tunnel_listen_address: string
  bootstrap_ttl_minutes: number
  poll_interval_seconds: number
  proxy_driver: string
  version: string
  /** How long a verified PIN unlocks console/LuCI opens (TUNNELGATE_PIN_REUSE_SECONDS). */
  pin_reuse_seconds: number
}

export interface Stats {
  routers_total: number
  routers_online: number
  routers_offline: number
  routers_pending: number
  ports_free: number
  users_total: number
  console_sessions_active: number
}

/** What GET /api/v1/update knows about the newest release. */
export interface UpdateStatus {
  current_version: string
  latest_version: string | null
  available: boolean
  release_url: string | null
  published_at: string | null
  checked_at: string | null
  error: string | null
  enabled: boolean
}

export type ConsoleState =
  | 'disabled'
  | 'no_key'
  | 'not_installed'
  | 'ready'
  | 'offline'
  | 'host_key_unverified'

export interface ConsoleInfo {
  state: ConsoleState
  console_port: number | null
  console_ssh_port: number | null
  ssh_user: string | null
  installed_at: string | null
  fingerprint: string | null
  host_key_fingerprint: string | null
  host_key_pinned_at: string | null
  active_sessions: number
  idle_timeout_seconds: number
  max_session_seconds: number
  max_sessions_per_user: number
}

export interface ConsoleStart {
  router_id: string
  ticket: string
  ws_path: string
  expires_at: string
  console_port: number
}

export interface ConsoleSession {
  id: string
  router_id: string
  router_name: string | null
  username: string | null
  client_ip: string | null
  started_at: string | null
  closed_at: string | null
  close_reason: string | null
  bytes_in: number
  bytes_out: number
}

export interface ConsoleSessionList {
  items: ConsoleSession[]
  total: number
}

export interface CreateRouterInput {
  name: string
  slug?: string | null
  group_name?: string | null
  integrations?: string[]
  os_type: OsType
  notes?: string | null
  http_port?: number
}

export interface CreateUserInput {
  username: string
  password: string
  display_name?: string | null
  role: Role
}

export interface UpdateUserInput {
  display_name?: string | null
  role?: Role
  is_active?: boolean
  password?: string
}

/**
 * One router a viewer is granted, as the grant API returns it.
 *
 * A brief, not a Router: the grant endpoints answer "which routers, and what are they called",
 * and an admin editing grants does not need ports, status or heartbeat data for every router in
 * the panel. `slug` is the part operators recognise - it is what the URL and the audit trail use.
 */
export interface UserRouterGrant {
  id: string
  slug: string
  name: string
}

/**
 * 200 body of GET and PUT /api/v1/users/{user_id}/routers.
 *
 * PUT answers the same shape with the whole set it just stored, so the caller can replace its
 * cache with the response instead of guessing what the server ended up with.
 */
export interface UserRouterGrantList {
  items: UserRouterGrant[]
  total: number
}
