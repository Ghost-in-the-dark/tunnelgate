import { useEffect, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, api, fieldErrors, friendlyMessage } from '../lib/api'
import type {
  AgentEndpointInput,
  AgentEndpointResult,
  AgentEndpointTest,
  AgentScheme,
  PanelConfig,
  Role,
  User,
  WebAuthnCredential,
} from '../lib/types'
import { useAuth, useLocalStorage } from '../lib/hooks'
import { cn } from '../lib/cn'
import { copyText } from '../lib/clipboard'
import { absoluteTime, relativeTime, versionTag } from '../lib/format'
import {
  PASSKEY_UNSUPPORTED_MESSAGE,
  createPasskey,
  isPasskeySupported,
} from '../lib/webauthn'
import { TopBar } from '../components/AppShell'
import { Badge } from '../components/Badge'
import { Button } from '../components/Button'
import { Icon } from '../components/Icon'
import { SelectField, TextField } from '../components/Field'
import { ActionMenu } from '../components/Menu'
import { ConfirmDialog, Modal } from '../components/Modal'
import { EmptyState, ErrorState, InlineAlert, Skeleton } from '../components/States'
import { useToast } from '../components/Toast'

const TABS = [
  { id: 'account', label: 'Account', icon: 'user' },
  { id: 'users', label: 'Users', icon: 'shield', adminOnly: true },
  { id: 'panel', label: 'Panel', icon: 'settings' },
] as const

type TabId = (typeof TABS)[number]['id']

const ROLE_HELP: Record<Role, string> = {
  admin: 'Full control: routers, users, panel settings and audit history.',
  operator: 'May create routers, rotate keys, open consoles. Cannot manage users.',
  viewer: 'Read-only. Sees only the routers granted to them, plus audit history; cannot change anything.',
}

export function SettingsPage() {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const [tab, setTab] = useState<TabId>('account')

  const visibleTabs = TABS.filter((t) => !('adminOnly' in t && t.adminOnly) || isAdmin)
  const activeTab: TabId = visibleTabs.some((t) => t.id === tab) ? tab : 'account'

  return (
    <div className="flex h-full min-h-0 flex-col">
      <TopBar placeholder="Search hosts…" />

      <header className="border-b border-border px-4 pt-4">
        <h1 className="text-base font-semibold tracking-tight text-text">Settings</h1>
        <p className="mt-0.5 text-2xs text-muted">
          Your account, the people who can reach this panel, and how it is wired.
        </p>
        <nav className="mt-3 flex gap-0.5" role="tablist" aria-label="Settings sections">
          {visibleTabs.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={activeTab === t.id}
              onClick={() => setTab(t.id)}
              className={cn(
                'relative flex items-center gap-1.5 rounded-t px-3 py-2 text-xs font-medium transition-colors',
                activeTab === t.id
                  ? 'bg-bg text-text'
                  : 'text-muted hover:bg-surface-2/60 hover:text-text',
              )}
            >
              <Icon name={t.icon} size={13} />
              {t.label}
              {activeTab === t.id ? (
                <span aria-hidden="true" className="absolute inset-x-0 -bottom-px h-0.5 bg-accent" />
              ) : null}
            </button>
          ))}
        </nav>
      </header>

        <div className="min-h-0 flex-1 overflow-y-auto">
        {activeTab === 'account' ? <AccountTab /> : null}
        {activeTab === 'users' && isAdmin ? <UsersTab currentUserId={user?.id ?? -1} /> : null}
        {activeTab === 'panel' ? <PanelTab /> : null}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------- account */
function AccountTab() {
  const toast = useToast()
  const queryClient = useQueryClient()
  const { user } = useAuth()

  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [show, setShow] = useState(false)
  const [errors, setErrors] = useState<Record<string, string>>({})

  const [theme, setTheme] = useLocalStorage<'dark' | 'light'>('tg-theme', 'dark')

  useEffect(() => {
    const root = document.documentElement
    root.classList.toggle('light', theme === 'light')
    root.classList.toggle('dark', theme === 'dark')
    root.setAttribute('data-theme', theme)
  }, [theme])

  const mutation = useMutation({
    mutationFn: () => api.changePassword(current, next),
    onSuccess: () => {
      setCurrent('')
      setNext('')
      setConfirm('')
      setErrors({})
      toast.success('Password changed. Other sessions stay signed in until they expire.')
      void queryClient.invalidateQueries({ queryKey: ['me'] })
    },
    onError: (err) => {
      const fields = fieldErrors(err)
      if (Object.keys(fields).length > 0) setErrors(fields)
      else toast.error(friendlyMessage(err))
    },
  })

  const strength = passwordStrength(next)
  const mismatch = confirm.length > 0 && confirm !== next

  return (
    <div className="max-w-2xl space-y-3 p-4">
      <section className="tg-card p-3.5">
        <h2 className="text-xs font-medium text-text">Signed in as</h2>
        <div className="mt-2 flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-full border border-border-strong bg-surface-3 text-xs font-semibold uppercase text-text">
            {(user?.display_name ?? user?.username ?? '?').slice(0, 2)}
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-xs font-medium text-text">
                {user?.display_name ?? user?.username}
              </span>
              <Badge tone={user?.role === 'admin' ? 'accent' : 'neutral'} mono>
                {user?.role}
              </Badge>
            </div>
            <div className="mt-0.5 font-mono text-3xs text-faint">{user?.username}</div>
          </div>
        </div>
        <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 border-t border-border pt-2.5">
          <div className="flex items-baseline justify-between gap-2">
            <dt className="text-3xs text-muted">Role</dt>
            <dd className="text-3xs text-text">{ROLE_HELP[(user?.role ?? 'viewer') as Role]}</dd>
          </div>
        </dl>
      </section>

      <form
        className="tg-card p-3.5"
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          const nextErrors: Record<string, string> = {}
          if (!current) nextErrors.current_password = 'Enter your current password.'
          if (next.length < 12) nextErrors.new_password = 'Use at least 12 characters.'
          if (next !== confirm) nextErrors.confirm = 'The two passwords do not match.'
          setErrors(nextErrors)
          if (Object.keys(nextErrors).length > 0) return
          mutation.mutate()
        }}
      >
        <div className="flex items-start justify-between gap-2">
          <div>
            <h2 className="text-xs font-medium text-text">Change password</h2>
            <p className="mt-0.5 text-2xs text-muted">
              You will stay signed in here; other browsers keep working until their session expires.
            </p>
          </div>
          <Button
            size="sm"
            variant="ghost"
            icon={show ? 'eye-off' : 'eye'}
            onClick={() => setShow((v) => !v)}
            type="button"
          >
            {show ? 'Hide' : 'Show'}
          </Button>
        </div>

        <div className="mt-3 space-y-3">
          <TextField
            label="Current password"
            name="current_password"
            markOptional={false}
            type={show ? 'text' : 'password'}
            autoComplete="current-password"
            value={current}
            error={errors.current_password}
            onChange={(e) => setCurrent(e.target.value)}
          />
          <div>
            <TextField
              label="New password"
              name="new_password"
              markOptional={false}
              type={show ? 'text' : 'password'}
              autoComplete="new-password"
              value={next}
              error={errors.new_password}
              onChange={(e) => setNext(e.target.value)}
            />
            {next.length > 0 ? <StrengthMeter score={strength} /> : null}
          </div>
          <TextField
            label="Repeat new password"
            name="confirm"
            markOptional={false}
            type={show ? 'text' : 'password'}
            autoComplete="new-password"
            value={confirm}
            error={errors.confirm ?? (mismatch ? 'The two passwords do not match.' : undefined)}
            onChange={(e) => setConfirm(e.target.value)}
          />
        </div>

        <div className="mt-4 flex justify-end border-t border-border pt-3">
          <Button
            type="submit"
            size="sm"
            variant="primary"
            loading={mutation.isPending}
            disabled={!current || !next || !confirm}
          >
            Update password
          </Button>
        </div>
      </form>

      <section className="tg-card p-3.5">
        <h2 className="text-xs font-medium text-text">Appearance</h2>
        <p className="mt-0.5 text-2xs text-muted">
          The panel follows the theme you pick here on this browser only.
        </p>
        <div className="mt-2.5 flex items-center gap-2">
          {(['dark', 'light'] as const).map((option) => (
            <button
              key={option}
              type="button"
              aria-pressed={theme === option}
              onClick={() => setTheme(option)}
              className={cn(
                'flex items-center gap-2 rounded border px-3 py-2 text-xs transition-colors',
                theme === option
                  ? 'border-accent bg-accent/10 text-text'
                  : 'border-border bg-surface-2 text-muted hover:border-border-strong hover:text-text',
              )}
            >
              <span
                aria-hidden="true"
                className={cn(
                  'h-3.5 w-3.5 rounded-sm border',
                  option === 'dark'
                    ? 'tg-swatch-dark border-border-strong'
                    : 'tg-swatch-light border-border',
                )}
              />
              {option === 'dark' ? 'Dark' : 'Light'}
              {theme === option ? <Icon name="check" size={12} className="text-accent" /> : null}
            </button>
          ))}
        </div>
      </section>

      <SessionsSection />

      <MfaSection />
      <PinSection />
    </div>
  )
}

/* -------------------------------------------------------- sessions */
function SessionsSection() {
  const toast = useToast()
  const queryClient = useQueryClient()
  const [confirmOthers, setConfirmOthers] = useState(false)

  const sessionsQuery = useQuery({
    queryKey: ['sessions'],
    queryFn: ({ signal }) => api.sessions(signal),
    refetchInterval: 30_000,
  })

  const revokeMutation = useMutation({
    mutationFn: (id: string) => api.revokeSession(id),
    onSuccess: () => {
      toast.success('Session signed out.')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => toast.error(friendlyMessage(err)),
  })

  const revokeOthersMutation = useMutation({
    mutationFn: () => api.revokeOtherSessions(),
    onSuccess: () => {
      setConfirmOthers(false)
      toast.success('Other sessions signed out.')
      void queryClient.invalidateQueries({ queryKey: ['sessions'] })
    },
    onError: (err) => {
      setConfirmOthers(false)
      toast.error(friendlyMessage(err))
    },
  })

  const rows = sessionsQuery.data ?? []

  return (
    <section className="tg-card p-3.5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h2 className="text-xs font-medium text-text">Active sessions</h2>
          <p className="mt-0.5 text-2xs text-muted">
            Every browser or device signed in to this account. Sign out one you do not recognise.
          </p>
        </div>
        <Button
          size="sm"
          variant="secondary"
          disabled={rows.length < 2 || revokeOthersMutation.isPending}
          onClick={() => setConfirmOthers(true)}
        >
          Sign out others
        </Button>
      </div>

      <div className="mt-3 border-t border-border pt-2">
        {sessionsQuery.isLoading ? (
          <div className="space-y-2 py-2" aria-hidden="true">
            <Skeleton className="h-8 w-full" />
            <Skeleton className="h-8 w-full" />
          </div>
        ) : sessionsQuery.isError ? (
          <ErrorState error={sessionsQuery.error} onRetry={() => void sessionsQuery.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState
            icon="server"
            title="No active sessions"
            description="You will see every signed-in device here."
          />
        ) : (
          <ul className="divide-y divide-border">
            {rows.map((row) => (
              <li key={row.id} className="flex items-center justify-between gap-3 py-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate text-xs font-medium text-text" title={row.user_agent ?? undefined}>
                      {row.user_agent ? shortAgent(row.user_agent) : 'Unknown client'}
                    </span>
                    {row.current ? <Badge tone="accent">This device</Badge> : null}
                  </div>
                  <div className="mt-0.5 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-3xs text-faint">
                    <span>{row.ip ?? 'no address'}</span>
                    <span>seen {row.last_used_at ? relativeTime(row.last_used_at) : '—'}</span>
                    <span>signed in {row.created_at ? absoluteTime(row.created_at) : '—'}</span>
                  </div>
                </div>
                {!row.current ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    icon="logout"
                    loading={revokeMutation.isPending && revokeMutation.variables === row.id}
                    onClick={() => revokeMutation.mutate(row.id)}
                  >
                    Sign out
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </div>

      <ConfirmDialog
        open={confirmOthers}
        title="Sign out other sessions?"
        description="Every other browser and device signed in to your account will be signed out at once. This session stays open."
        confirmLabel="Sign out others"
        destructive
        loading={revokeOthersMutation.isPending}
        onConfirm={() => revokeOthersMutation.mutate()}
        onClose={() => setConfirmOthers(false)}
      />
    </section>
  )
}

/** One-line label for a User-Agent string: browser family and platform, not the full header. */
function shortAgent(agent: string): string {
  const browser = /Firefox\//.test(agent)
    ? 'Firefox'
    : /Edg\//.test(agent)
      ? 'Edge'
      : /Chrome\//.test(agent)
        ? 'Chrome'
        : /Safari\//.test(agent)
          ? 'Safari'
          : /curl\//.test(agent)
            ? 'curl'
            : agent.slice(0, 40)
  const platform = /Android/.test(agent)
    ? 'Android'
    : /iPhone|iPad/.test(agent)
      ? 'iOS'
      : /Windows/.test(agent)
        ? 'Windows'
        : /Mac OS X|Macintosh/.test(agent)
          ? 'Mac'
          : /Linux/.test(agent)
            ? 'Linux'
            : ''
  return platform ? `${browser} on ${platform}` : browser
}

function passwordStrength(pw: string): 0 | 1 | 2 | 3 | 4 {
  if (pw.length === 0) return 0
  let score = 0
  if (pw.length >= 12) score += 1
  if (pw.length >= 14) score += 1
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score += 1
  if (/\d/.test(pw) && /[^A-Za-z0-9]/.test(pw)) score += 1
  return Math.min(4, score) as 0 | 1 | 2 | 3 | 4
}

function StrengthMeter({ score }: { score: 0 | 1 | 2 | 3 | 4 }) {
  const labels = ['too short', 'weak', 'fair', 'good', 'strong']
  const tones = ['bg-danger', 'bg-danger', 'bg-warning', 'bg-success', 'bg-success']
  return (
    <div className="mt-1.5 flex items-center gap-2">
      <div className="flex flex-1 gap-1" aria-hidden="true">
        {[0, 1, 2, 3].map((i) => (
          <span
            key={i}
            className={cn('h-1 flex-1 rounded-full', i < score ? tones[score] : 'bg-surface-3')}
          />
        ))}
      </div>
      <span className="w-16 text-right text-3xs text-muted" aria-live="polite">
        {labels[score]}
      </span>
    </div>
  )
}

/* ------------------------------------------------------- pin */
function PinSection() {
  const toast = useToast()
  const queryClient = useQueryClient()
  const statusQuery = useQuery({ queryKey: ['pin'], queryFn: ({ signal }) => api.pinStatus(signal) })
  const status = statusQuery.data
  const mfaQuery = useQuery({ queryKey: ['mfa'], queryFn: ({ signal }) => api.mfaStatus(signal) })
  const mfaEnabled = mfaQuery.data?.enabled ?? status?.mfa_enabled ?? false

  const [editing, setEditing] = useState(false)
  const [password, setPassword] = useState('')
  const [oldPin, setOldPin] = useState('')
  const [proof, setProof] = useState<'password' | 'oldpin'>('password')
  const [pin, setPin] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [fieldError, setFieldError] = useState<{
    password?: string
    oldPin?: string
    pin?: string
    confirm?: string
  }>({})

  const configured = status?.configured === true
  const showForm = !configured || editing

  const reset = () => {
    setPassword('')
    setOldPin('')
    setProof('password')
    setPin('')
    setConfirm('')
    setError(null)
    setFieldError({})
  }

  const mutation = useMutation({
    mutationFn: () =>
      configured
        ? api.pinChange(pin, proof === 'oldpin' ? { oldPin } : { password })
        : api.pinSetup(password, pin),
    onSuccess: () => {
      reset()
      setEditing(false)
      toast.success(configured ? 'PIN changed.' : 'PIN set. Console and LuCI opens will ask for it.')
      void queryClient.invalidateQueries({ queryKey: ['pin'] })
    },
    onError: (err) => {
      if (err instanceof ApiError && err.code === 'invalid_credentials') {
        setFieldError({ password: 'Current password is incorrect.' })
        return
      }
      if (err instanceof ApiError && err.code === 'pin_incorrect') {
        setFieldError({ oldPin: 'Current PIN is incorrect.' })
        return
      }
      setError(friendlyMessage(err))
    },
  })

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const next: typeof fieldError = {}
    if (!configured || proof === 'password') {
      if (!password) next.password = 'Enter your account password.'
    } else if (!/^\d{6}$/.test(oldPin)) {
      next.oldPin = 'Enter your current 6-digit PIN.'
    }
    if (!/^\d{6}$/.test(pin)) next.pin = 'The PIN must be exactly 6 digits.'
    if (pin !== confirm) next.confirm = 'The two PINs do not match.'
    setFieldError(next)
    setError(null)
    if (Object.keys(next).length > 0) return
    mutation.mutate()
  }

  return (
    <section className="tg-card p-3.5">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h2 className="text-xs font-medium text-text">PIN for console and LuCI</h2>
          <p className="mt-0.5 text-2xs leading-relaxed text-muted">
            A 6-digit PIN is asked for whenever you open a console or a router&apos;s LuCI. After a
            correct entry it is reused for {status?.reuse_seconds ?? 60} seconds.
          </p>
        </div>
        {configured && !editing ? (
          <Button size="sm" variant="secondary" icon="key" onClick={() => { reset(); setEditing(true) }}>
            Change PIN
          </Button>
        ) : null}
      </div>

      {statusQuery.isLoading ? (
        <p className="mt-3 text-2xs text-muted">Checking PIN status…</p>
      ) : !mfaEnabled ? (
        <InlineAlert tone="info" className="mt-3">
          Two-factor authentication must be enabled above before a PIN can be set. Once MFA is on,
          come back here to choose your PIN.
        </InlineAlert>
      ) : showForm ? (
        <form className="mt-3 space-y-3 border-t border-border pt-3" noValidate onSubmit={submit}>
          {error ? <InlineAlert tone="danger">{error}</InlineAlert> : null}
          {configured ? (
            <div>
              <p className="tg-label">Confirm it with</p>
              <div className="mt-1 flex items-center gap-2">
                {(['password', 'oldpin'] as const).map((option) => (
                  <button
                    key={option}
                    type="button"
                    aria-pressed={proof === option}
                    onClick={() => {
                      setProof(option)
                      setFieldError((prev) => ({ ...prev, password: undefined, oldPin: undefined }))
                    }}
                    className={cn(
                      'rounded border px-3 py-1.5 text-xs transition-colors',
                      proof === option
                        ? 'border-accent bg-accent/10 text-text'
                        : 'border-border bg-surface-2 text-muted hover:border-border-strong hover:text-text',
                    )}
                  >
                    {option === 'password' ? 'Account password' : 'Current PIN'}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
          {!configured || proof === 'password' ? (
            <TextField
              label="Account password"
              name="pin_password"
              markOptional={false}
              type="password"
              autoComplete="current-password"
              required
              value={password}
              error={fieldError.password}
              onChange={(e) => setPassword(e.target.value)}
            />
          ) : (
            <TextField
              label="Current PIN"
              name="pin_old"
              markOptional={false}
              inputMode="numeric"
              autoComplete="off"
              required
              placeholder="000000"
              maxLength={6}
              value={oldPin}
              error={fieldError.oldPin}
              onChange={(e) => setOldPin(e.target.value.replace(/\D/gu, '').slice(0, 6))}
            />
          )}
          <TextField
            label={configured ? 'New PIN' : 'New PIN'}
            name="pin"
            markOptional={false}
            inputMode="numeric"
            autoComplete="off"
            required
            placeholder="000000"
            maxLength={6}
            value={pin}
            error={fieldError.pin}
            onChange={(e) => setPin(e.target.value.replace(/\D/gu, '').slice(0, 6))}
            hint="Exactly 6 digits. Five wrong entries lock the PIN for five minutes."
          />
          <TextField
            label="Repeat PIN"
            name="pin_confirm"
            markOptional={false}
            inputMode="numeric"
            autoComplete="off"
            required
            placeholder="000000"
            maxLength={6}
            value={confirm}
            error={fieldError.confirm}
            onChange={(e) => setConfirm(e.target.value.replace(/\D/gu, '').slice(0, 6))}
          />
          <div className="flex justify-end gap-2">
            {configured ? (
              <Button size="sm" variant="ghost" onClick={() => { reset(); setEditing(false) }}>
                Cancel
              </Button>
            ) : null}
            <Button type="submit" size="sm" variant="primary" loading={mutation.isPending}>
              {configured ? 'Change PIN' : 'Set PIN'}
            </Button>
          </div>
        </form>
      ) : (
        <div className="mt-3 flex items-center gap-2 border-t border-border pt-3">
          <Icon name="check-circle" size={13} className="text-success" />
          <span className="text-2xs text-text">A PIN is set.</span>
          <span className="text-2xs text-muted">
            {status?.locked
              ? status.locked_until
                ? `Locked until ${absoluteTime(status.locked_until)}.`
                : 'Locked after too many wrong attempts.'
              : status?.recently_verified
                ? 'Verified recently - console and LuCI opens are unlocked for now.'
                : 'It will be requested on your next console or LuCI open.'}
          </span>
        </div>
      )}
    </section>
  )
}

/* ------------------------------------------------------- mfa */
type MfaDialog = 'totp' | 'add-passkey' | 'remove-passkey' | 'disable-totp' | 'regenerate' | null

function normalizeRecoveryCodes(value: unknown): string[] {
  if (!Array.isArray(value)) return []
  return value.filter((c): c is string => typeof c === 'string')
}

function MfaSection() {
  const toast = useToast()
  const queryClient = useQueryClient()
  const statusQuery = useQuery({ queryKey: ['mfa'], queryFn: ({ signal }) => api.mfaStatus(signal) })
  const status = statusQuery.data
  const passkeySupported = useMemo(() => isPasskeySupported(), [])

  const [dialog, setDialog] = useState<MfaDialog>(null)
  const [removing, setRemoving] = useState<WebAuthnCredential | null>(null)
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [recoveryShownFor, setRecoveryShownFor] = useState<'totp' | 'regenerate' | null>(null)
  const [formError, setFormError] = useState<string | null>(null)
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [passkeyName, setPasskeyName] = useState('')
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string; qr_svg: string } | null>(null)

  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ['mfa'] })

  const closeDialog = () => {
    setDialog(null)
    setRemoving(null)
    setFormError(null)
    setPassword('')
    setTotpCode('')
    setPasskeyName('')
    setSetup(null)
  }

  const describeErr = (err: unknown): string => {
    if (err instanceof Error && err.message === PASSKEY_UNSUPPORTED_MESSAGE) return err.message
    // In MFA management the only endpoint that answers 403 invalid_credentials is the
    // current-password re-check; saying "Wrong username or password" here would mislead.
    if (err instanceof ApiError && err.code === 'invalid_credentials') {
      return 'Current password is incorrect.'
    }
    return friendlyMessage(err)
  }

  const setupMutation = useMutation({
    mutationFn: (pw: string) => api.totpSetup(pw),
    onSuccess: (result) => {
      setSetup(result)
      setPassword('')
      setFormError(null)
      invalidate()
    },
    onError: (err) => setFormError(describeErr(err)),
  })

  const enableMutation = useMutation({
    mutationFn: (code: string) => api.totpEnable(code),
    onSuccess: (result) => {
      const codes = normalizeRecoveryCodes(result.recovery_codes)
      setRecoveryCodes(codes)
      setRecoveryShownFor('totp')
      setDialog(null)
      setSetup(null)
      setTotpCode('')
      setPassword('')
      setFormError(null)
      toast.success('Authenticator app enabled. Save your recovery codes now.')
      invalidate()
    },
    onError: (err) => setFormError(describeErr(err)),
  })

  const disableMutation = useMutation({
    mutationFn: (pw: string) => api.totpDisable(pw),
    onSuccess: () => {
      closeDialog()
      toast.success('Authenticator app disabled.')
      invalidate()
    },
    onError: (err) => setFormError(describeErr(err)),
  })

  const regenerateMutation = useMutation({
    mutationFn: (pw: string) => api.recoveryRegenerate(pw),
    onSuccess: (result) => {
      setRecoveryCodes(normalizeRecoveryCodes(result.recovery_codes))
      setRecoveryShownFor('regenerate')
      closeDialog()
      invalidate()
    },
    onError: (err) => setFormError(describeErr(err)),
  })

  const addPasskeyMutation = useMutation({
    mutationFn: async (input: { password: string; name: string }) => {
      if (!passkeySupported) throw new Error(PASSKEY_UNSUPPORTED_MESSAGE)
      const challenge = await api.registerPasskeyOptions(input.password)
      let credential
      try {
        credential = await createPasskey(challenge.options)
      } catch (err) {
        if (err instanceof Error) throw err
        throw new Error('Passkey creation was cancelled or failed. Try again.')
      }
      return api.registerPasskeyVerify(challenge.challenge_token, credential, input.name)
    },
    onSuccess: (credential) => {
      closeDialog()
      toast.success(`Passkey ${credential.name ? `"${credential.name}" ` : ''}added. You can now use it to sign in.`)
      invalidate()
    },
    onError: (err) => setFormError(describeErr(err)),
  })

  const removePasskeyMutation = useMutation({
    mutationFn: (input: { id: number; password: string }) => api.deletePasskey(input.id, input.password),
    onSuccess: () => {
      const name = removing?.name
      closeDialog()
      toast.success(name ? `Passkey "${name}" removed.` : 'Passkey removed.')
      invalidate()
    },
    onError: (err) => setFormError(describeErr(err)),
  })

  return (
    <>
      <section className="tg-card p-3.5">
        <div className="flex items-start justify-between gap-3">
          <div>
            <h2 className="text-xs font-medium text-text">Multi-factor authentication</h2>
            <p className="mt-0.5 text-2xs leading-relaxed text-muted">
              With a second factor enabled, signing in with your password needs a code or passkey
              next. Sign-in also accepts a passkey on its own, without typing your password.
            </p>
          </div>
          {status?.enabled ? (
            <Badge tone="success" icon="shield">
              Enabled
            </Badge>
          ) : (
            <Badge tone="neutral">Off</Badge>
          )}
        </div>

        {statusQuery.isLoading ? (
          <div className="mt-3 space-y-2">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-2/3" />
          </div>
        ) : statusQuery.error ? (
          <InlineAlert tone="danger" className="mt-3" title="Could not load multi-factor status">
            {friendlyMessage(statusQuery.error)}{' '}
            <button
              type="button"
              className="underline underline-offset-2 hover:text-text"
              onClick={() => void statusQuery.refetch()}
            >
              Retry
            </button>
          </InlineAlert>
        ) : status ? (
          <div className="mt-3 space-y-4">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <h3 className="text-2xs font-medium text-text">Authenticator app (TOTP)</h3>
                  {status.totp_enabled ? (
                    <Badge tone="success">On</Badge>
                  ) : (
                    <Badge tone="neutral">Off</Badge>
                  )}
                </div>
                {status.totp_enabled ? (
                  <Button size="sm" variant="ghost" icon="trash" onClick={() => setDialog('disable-totp')}>
                    Disable
                  </Button>
                ) : (
                  <Button size="sm" variant="secondary" icon="shield" onClick={() => setDialog('totp')}>
                    Set up authenticator app
                  </Button>
                )}
              </div>
              <p className="mt-1 text-2xs leading-relaxed text-muted">
                {status.totp_enabled
                  ? 'A 6-digit code from your authenticator app is required after your password.'
                  : 'Use a TOTP app (1Password, Google Authenticator, Aegis) to get a 6-digit code.'}
              </p>
            </div>

            <div className="border-t border-border pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-2xs font-medium text-text">Passkeys</h3>
                <Button
                  size="sm"
                  variant="secondary"
                  icon="key"
                  onClick={() => setDialog('add-passkey')}
                  disabled={!passkeySupported}
                >
                  Add passkey
                </Button>
              </div>
              {!passkeySupported ? (
                <InlineAlert tone="warning" className="mt-2">
                  {PASSKEY_UNSUPPORTED_MESSAGE}
                </InlineAlert>
              ) : null}
              {status.passkeys.length === 0 ? (
                <p className="mt-2 text-2xs leading-relaxed text-muted">
                  No passkeys registered. Add one to sign in with Touch ID, Windows Hello,
                  a security key or your phone.
                </p>
              ) : (
                <ul className="mt-2 divide-y divide-border rounded border border-border">
                  {status.passkeys.map((pk) => (
                    <li key={pk.id} className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-2">
                      <div className="min-w-0">
                        <div className="truncate text-2xs font-medium text-text">{pk.name}</div>
                        <div className="mt-0.5 text-3xs text-muted">
                          Added {absoluteTime(pk.created_at)}
                          {pk.last_used_at
                            ? ` · last used ${relativeTime(pk.last_used_at)}`
                            : ' · never used'}
                        </div>
                      </div>
                      <Button
                        size="sm"
                        variant="ghost"
                        icon="trash"
                        onClick={() => {
                          setRemoving(pk)
                          setDialog('remove-passkey')
                          setFormError(null)
                          setPassword('')
                        }}
                      >
                        Remove
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="border-t border-border pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-2xs font-medium text-text">Recovery codes</h3>
                  <p className="mt-0.5 text-2xs text-muted">
                    {status.recovery_codes_remaining === 0
                      ? 'No recovery codes left. Regenerate a new set.'
                      : `${status.recovery_codes_remaining} unused code${status.recovery_codes_remaining === 1 ? '' : 's'} remaining.`}
                    {' '}Each code works once to sign in when you cannot use your other factors.
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  icon="refresh"
                  onClick={() => setDialog('regenerate')}
                  disabled={!status.totp_enabled}
                >
                  Regenerate
                </Button>
              </div>
              {!status.totp_enabled ? (
                <p className="mt-1 text-2xs text-faint">
                  Recovery codes are created when you enable an authenticator app.
                </p>
              ) : null}
            </div>
          </div>
        ) : null}
      </section>

      {/* TOTP setup: password -> QR + secret -> confirm code */}
      <Modal
        open={dialog === 'totp'}
        onClose={closeDialog}
        title="Set up an authenticator app"
        description="Scan the QR code or enter the secret, then confirm with a 6-digit code."
        size="md"
        footer={
          setup ? (
            <>
              <Button
                onClick={() => {
                  closeDialog()
                  toast.info('Authenticator app setup cancelled.')
                }}
                disabled={enableMutation.isPending}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                icon="check"
                loading={enableMutation.isPending}
                disabled={!/^\d{6}$/.test(totpCode.trim())}
                onClick={() => enableMutation.mutate(totpCode.trim())}
              >
                Enable authenticator
              </Button>
            </>
          ) : (
            <>
              <Button onClick={closeDialog} disabled={setupMutation.isPending}>Cancel</Button>
              <Button
                variant="primary"
                loading={setupMutation.isPending}
                disabled={!password}
                onClick={() => setupMutation.mutate(password)}
              >
                Continue
              </Button>
            </>
          )
        }
      >
        {formError ? (
          <InlineAlert tone="danger" className="mb-3">
            {formError}
          </InlineAlert>
        ) : null}
        {!setup ? (
          <form
            noValidate
            onSubmit={(e) => {
              e.preventDefault()
              if (password) setupMutation.mutate(password)
            }}
          >
            <TextField
              label="Current password"
              name="mfa_setup_password"
              markOptional={false}
              type="password"
              autoComplete="current-password"
              required
              data-autofocus
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              hint="Confirm it is you before we show a new authenticator secret."
            />
            <p className="mt-2 text-2xs leading-relaxed text-muted">
              Enabling replaces any existing authenticator app and issues a fresh set of recovery
              codes. Keep those codes somewhere safe and offline.
            </p>
          </form>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
              {setup.qr_svg ? (
                <img
                  src={setup.qr_svg}
                  alt="QR code for the authenticator app"
                  width={168}
                  height={168}
                  className="h-40 w-40 shrink-0 rounded border border-border bg-white p-1.5"
                />
              ) : null}
              <div className="min-w-0 flex-1 space-y-2">
                <div>
                  <div className="text-2xs font-medium text-text">Secret key</div>
                  <div className="mt-1 flex items-center gap-1.5">
                    <code className="block min-w-0 flex-1 break-all rounded border border-border bg-surface-2 px-2 py-1.5 font-mono text-2xs text-text">
                      {setup.secret}
                    </code>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      icon="copy"
                      onClick={() => {
                        void copyText(setup.secret).then((ok) => {
                          if (ok) toast.success('Secret copied.')
                          else toast.error('Could not copy. Select the text and copy it manually.')
                        })
                      }}
                    >
                      Copy
                    </Button>
                  </div>
                  <p className="mt-1 text-3xs leading-relaxed text-muted">
                    Or enter the secret manually in your app if you cannot scan the code.
                  </p>
                </div>
              </div>
            </div>
            <TextField
              label="6-digit code"
              name="totp_confirm_code"
              markOptional={false}
              inputMode="numeric"
              autoComplete="one-time-code"
              required
              placeholder="000000"
              maxLength={6}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/gu, '').slice(0, 6))}
              hint="Enter the code your authenticator app shows for TunnelGate."
            />
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={dialog === 'disable-totp'}
        onClose={closeDialog}
        onConfirm={() => {
          if (!password) {
            setFormError('Enter your current password.')
            return
          }
          disableMutation.mutate(password)
        }}
        title="Disable authenticator app?"
        description="Password sign-in will no longer ask for a code. Passkeys stay registered unless you remove them."
        confirmLabel="Disable authenticator"
        destructive
        loading={disableMutation.isPending}
      >
        <div className="space-y-2">
          {formError ? <InlineAlert tone="danger">{formError}</InlineAlert> : null}
          <TextField
            label="Current password"
            name="disable_totp_password"
            markOptional={false}
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
      </ConfirmDialog>

      <ConfirmDialog
        open={dialog === 'regenerate'}
        onClose={closeDialog}
        onConfirm={() => {
          if (!password) {
            setFormError('Enter your current password.')
            return
          }
          regenerateMutation.mutate(password)
        }}
        title="Regenerate recovery codes?"
        confirmLabel="Regenerate codes"
        destructive
        loading={regenerateMutation.isPending}
      >
        <div className="space-y-2">
          <p className="text-2xs leading-relaxed text-muted">
            Old recovery codes stop working immediately. The new set is shown only once.
          </p>
          {formError ? <InlineAlert tone="danger">{formError}</InlineAlert> : null}
          <TextField
            label="Current password"
            name="regenerate_password"
            markOptional={false}
            type="password"
            autoComplete="current-password"
            required
            data-autofocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
      </ConfirmDialog>

      <Modal
        open={dialog === 'add-passkey'}
        onClose={closeDialog}
        title="Add a passkey"
        description="Your browser will ask you to approve the new passkey with this device or another one."
        size="md"
        footer={
          <>
            <Button onClick={closeDialog} disabled={addPasskeyMutation.isPending}>Cancel</Button>
            <Button
              variant="primary"
              icon="key"
              loading={addPasskeyMutation.isPending}
              disabled={!password || !passkeyName.trim() || !passkeySupported}
              onClick={() =>
                addPasskeyMutation.mutate({ password, name: passkeyName.trim() })
              }
            >
              Add passkey
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          {formError ? <InlineAlert tone="danger">{formError}</InlineAlert> : null}
          {!passkeySupported ? (
            <InlineAlert tone="warning">{PASSKEY_UNSUPPORTED_MESSAGE}</InlineAlert>
          ) : null}
          <TextField
            label="Passkey name"
            name="passkey_name"
            markOptional={false}
            required
            autoComplete="off"
            data-autofocus
            placeholder="Work laptop"
            value={passkeyName}
            onChange={(e) => setPasskeyName(e.target.value)}
            hint="A label you will recognise later, for example the device's name."
          />
          <TextField
            label="Current password"
            name="add_passkey_password"
            markOptional={false}
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            hint="Confirm it is you before registering a new passkey."
          />
        </div>
      </Modal>

      <ConfirmDialog
        open={dialog === 'remove-passkey'}
        onClose={closeDialog}
        onConfirm={() => {
          if (!password) {
            setFormError('Enter your current password.')
            return
          }
          if (removing) removePasskeyMutation.mutate({ id: removing.id, password })
        }}
        title={removing ? `Remove passkey "${removing.name}"?` : 'Remove passkey?'}
        description="It will stop working for sign-in immediately. Your other passkeys and password stay unchanged."
        confirmLabel="Remove passkey"
        destructive
        loading={removePasskeyMutation.isPending}
      >
        <div className="space-y-2">
          {formError ? <InlineAlert tone="danger">{formError}</InlineAlert> : null}
          <TextField
            label="Current password"
            name="remove_passkey_password"
            markOptional={false}
            type="password"
            autoComplete="current-password"
            required
            data-autofocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
      </ConfirmDialog>

      <Modal
        open={recoveryCodes !== null}
        onClose={() => {
          setRecoveryCodes(null)
          setRecoveryShownFor(null)
        }}
        title={recoveryShownFor === 'totp' ? 'Save your recovery codes' : 'Your new recovery codes'}
        description="These codes are shown once. Store them somewhere safe and offline - anyone with a code can sign in."
        size="md"
        dismissOnBackdrop={false}
        footer={
          <>
            <Button
              icon="copy"
              onClick={() => {
                const codes = recoveryCodes ?? []
                void copyText(codes.join('\n')).then((ok) => {
                  if (ok) toast.success('Recovery codes copied.')
                  else toast.error('Could not copy. Select the codes and copy them manually.')
                })
              }}
            >
              Copy all
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                setRecoveryCodes(null)
                setRecoveryShownFor(null)
              }}
            >
              I have saved them
            </Button>
          </>
        }
      >
        <div className="space-y-3">
          <InlineAlert tone="warning" title="Save these now">
            They will not be shown again. Each code works once.
          </InlineAlert>
          <ul className="grid grid-cols-2 gap-1.5 rounded border border-border bg-surface-2 p-2.5 font-mono text-2xs text-text">
            {(recoveryCodes ?? []).map((c, i) => (
              <li key={i} className="select-all text-center">
                {c}
              </li>
            ))}
          </ul>
        </div>
      </Modal>
    </>
  )
}

/* --------------------------------------------------------------- users */
function normalizeUsers(data: { items: User[]; total?: number } | User[] | undefined): User[] {
  if (!data) return []
  return Array.isArray(data) ? data : data.items
}

/**
 * True for the roles that already reach every router by role, so a per-router grant on them
 * would imply a restriction that does not exist.
 *
 * This mirrors app/services/access.py exactly: router_grants rows are what widen a VIEWER's
 * reach, and admin/operator are allowed on every router implicitly (they create, re-key and
 * rotate routers, and a rotated key hands them a working credential anyway). The dialog
 * therefore only opens for a viewer; for the other two roles the Users table states the rule
 * in muted text instead of offering checkboxes that could not change anything. Kept as one
 * named helper so the menu, the row note and the dialog cannot drift apart.
 */
function reachesEveryRouter(role: Role): boolean {
  return role === 'admin' || role === 'operator'
}

function UsersTab({ currentUserId }: { currentUserId: number }) {
  const toast = useToast()
  const queryClient = useQueryClient()
  const usersQuery = useQuery({ queryKey: ['users'], queryFn: ({ signal }) => api.listUsers(signal) })

  const [createOpen, setCreateOpen] = useState(false)
  const [editing, setEditing] = useState<User | null>(null)
  const [removing, setRemoving] = useState<User | null>(null)
  const [granting, setGranting] = useState<User | null>(null)

  const users = useMemo(() => normalizeUsers(usersQuery.data), [usersQuery.data])

  const removeMutation = useMutation({
    mutationFn: (id: number) => api.deleteUser(id),
    onSuccess: () => {
      toast.success('User removed. Their sessions stop working immediately.')
      setRemoving(null)
      void queryClient.invalidateQueries({ queryKey: ['users'] })
      void queryClient.invalidateQueries({ queryKey: ['stats'] })
    },
    onError: (err) => {
      setRemoving(null)
      toast.error(friendlyMessage(err))
    },
  })

  const toggleActive = useMutation({
    mutationFn: (u: User) => api.updateUser(u.id, { is_active: !u.is_active }),
    onSuccess: (u) => {
      toast.success(u.username + (u.is_active ? ' can sign in again.' : ' is disabled.'))
      void queryClient.invalidateQueries({ queryKey: ['users'] })
    },
    onError: (err) => toast.error(friendlyMessage(err)),
  })

  if (usersQuery.error) {
    return <ErrorState error={usersQuery.error} onRetry={() => void usersQuery.refetch()} />
  }

  return (
    <div className="space-y-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-xs font-medium text-text">Panel users</h2>
          <p className="mt-0.5 text-2xs text-muted">
            Roles decide what each person can do. A viewer only sees the routers granted to them.
            Disabling keeps the history but blocks sign-in.
          </p>
        </div>
        <Button size="sm" variant="primary" icon="plus" onClick={() => setCreateOpen(true)}>
          Add user
        </Button>
      </div>

      <div className="tg-card overflow-hidden">
        <table className="w-full text-left">
          <thead>
            <tr className="border-b border-border text-2xs uppercase tracking-wide text-faint">
              <th scope="col" className="px-3.5 py-2 font-medium">User</th>
              <th scope="col" className="px-3.5 py-2 font-medium">Role</th>
              <th scope="col" className="px-3.5 py-2 font-medium">Status</th>
              <th scope="col" className="px-3.5 py-2 font-medium">Last sign-in</th>
              <th scope="col" className="px-3.5 py-2 font-medium">Created</th>
              <th scope="col" className="w-10 px-3.5 py-2" />
            </tr>
          </thead>
          <tbody>
            {usersQuery.isLoading ? (
              Array.from({ length: 3 }).map((_, i) => (
                <tr key={i} className="border-b border-border/50">
                  <td colSpan={6} className="px-3.5 py-2">
                    <Skeleton className="h-5 w-full" />
                  </td>
                </tr>
              ))
            ) : users.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  <EmptyState
                    icon="shield"
                    title="No users yet"
                    description="This should not happen - the bootstrap administrator is created on first start."
                  />
                </td>
              </tr>
            ) : (
              users.map((u) => {
                const isSelf = u.id === currentUserId
                return (
                  <tr key={u.id} className="border-b border-border/50 last:border-0 hover:bg-surface-2/40">
                    <td className="px-3.5 py-2">
                      <div className="flex items-center gap-2">
                        <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-border bg-surface-2 text-3xs font-semibold uppercase text-muted">
                          {(u.display_name ?? u.username).slice(0, 2)}
                        </span>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate text-xs text-text">
                              {u.display_name ?? u.username}
                            </span>
                            {isSelf ? (
                              <span className="rounded bg-accent/15 px-1 text-3xs text-accent">you</span>
                            ) : null}
                          </div>
                          <div className="font-mono text-3xs text-faint">{u.username}</div>
                        </div>
                      </div>
                    </td>
                    <td className="px-3.5 py-2">
                      <Badge tone={u.role === 'admin' ? 'accent' : u.role === 'operator' ? 'success' : 'neutral'} mono>
                        {u.role}
                      </Badge>
                      {/* The scope sits under the role rather than in the action menu: it is the
                          answer to "can I restrict this person per router?", and for admin and
                          operator that answer is no. */}
                      <div className="mt-0.5 text-3xs text-faint">
                        {reachesEveryRouter(u.role) ? 'reaches every router' : 'granted routers only'}
                      </div>
                    </td>
                    <td className="px-3.5 py-2">
                      <span
                        className={cn(
                          'inline-flex items-center gap-1 text-2xs',
                          u.is_active ? 'text-success' : 'text-faint',
                        )}
                      >
                        <span
                          aria-hidden="true"
                          className={cn('h-1.5 w-1.5 rounded-full', u.is_active ? 'bg-success' : 'bg-faint')}
                        />
                        {u.is_active ? 'active' : 'disabled'}
                      </span>
                    </td>
                    <td className="px-3.5 py-2 text-2xs text-muted" title={absoluteTime(u.last_login_at)}>
                      {u.last_login_at ? relativeTime(u.last_login_at) : 'never'}
                    </td>
                    <td className="px-3.5 py-2 text-2xs text-muted">{absoluteTime(u.created_at)}</td>
                    <td className="px-3.5 py-2">
                      <ActionMenu
                        label={'Actions for ' + u.username}
                        items={[
                          {
                            label: 'Edit user',
                            icon: 'user',
                            onSelect: () => setEditing(u),
                          },
                          // Only a viewer is narrowed per router. Admin and operator reach every
                          // router by role (see reachesEveryRouter), so offering them checkboxes
                          // would imply a restriction the backend does not apply.
                          ...(reachesEveryRouter(u.role)
                            ? []
                            : [
                                {
                                  label: 'Routers',
                                  icon: 'hosts' as const,
                                  onSelect: () => setGranting(u),
                                },
                              ]),
                          {
                            label: u.is_active ? 'Disable sign-in' : 'Enable sign-in',
                            icon: u.is_active ? 'eye-off' : 'eye',
                            disabled: isSelf,
                            disabledReason: 'You cannot disable your own account.',
                            onSelect: () => toggleActive.mutate(u),
                          },
                          {
                            label: 'Delete user',
                            icon: 'trash',
                            danger: true,
                            disabled: isSelf,
                            disabledReason: 'You cannot delete your own account.',
                            separatorBefore: true,
                            onSelect: () => setRemoving(u),
                          },
                        ]}
                      />
                    </td>
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </div>

      <div className="rounded border border-border bg-surface-2/50 px-3 py-2.5">
        <div className="flex items-center gap-1.5 text-2xs font-medium text-text">
          <Icon name="info" size={12} className="text-faint" />
          Role reference
        </div>
        <dl className="mt-1.5 space-y-1">
          {(Object.keys(ROLE_HELP) as Role[]).map((role) => (
            <div key={role} className="flex gap-2">
              <dt className="w-16 shrink-0 font-mono text-3xs text-accent">{role}</dt>
              <dd className="text-3xs leading-relaxed text-muted">{ROLE_HELP[role]}</dd>
            </div>
          ))}
        </dl>
      </div>

      <CreateUserModal open={createOpen} onClose={() => setCreateOpen(false)} />
      <EditUserModal user={editing} onClose={() => setEditing(null)} />
      <RouterGrantsModal user={granting} onClose={() => setGranting(null)} />
      <Modal
        open={removing !== null}
        onClose={() => setRemoving(null)}
        title={'Delete ' + (removing?.username ?? 'user') + '?'}
        description="Their sessions are revoked immediately. Audit history keeps their name."
        size="sm"
        tone="danger"
        footer={
          <>
            <Button onClick={() => setRemoving(null)}>Cancel</Button>
            <Button
              variant="danger"
              icon="trash"
              loading={removeMutation.isPending}
              onClick={() => removing && removeMutation.mutate(removing.id)}
            >
              Delete user
            </Button>
          </>
        }
      >
        <p className="text-2xs leading-relaxed text-muted">
          This only removes their panel account. Tunnels, routers and keys are unaffected.
        </p>
      </Modal>
    </div>
  )
}

function CreateUserModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const toast = useToast()
  const queryClient = useQueryClient()
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('viewer')
  const [errors, setErrors] = useState<Record<string, string>>({})

  useEffect(() => {
    if (!open) {
      setUsername('')
      setDisplayName('')
      setPassword('')
      setRole('viewer')
      setErrors({})
    }
  }, [open])

  const mutation = useMutation({
    mutationFn: () =>
      api.createUser({
        username: username.trim(),
        password,
        display_name: displayName.trim() || null,
        role,
      }),
    onSuccess: () => {
      toast.success('User created.')
      void queryClient.invalidateQueries({ queryKey: ['users'] })
      void queryClient.invalidateQueries({ queryKey: ['stats'] })
      onClose()
    },
    onError: (err) => {
      const fields = fieldErrors(err)
      if (Object.keys(fields).length > 0) setErrors(fields)
      else toast.error(friendlyMessage(err))
    },
  })

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add a panel user"
      description="They sign in with the username and password you set here."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            icon="plus"
            loading={mutation.isPending}
            disabled={!username.trim() || password.length < 12}
            onClick={() => mutation.mutate()}
          >
            Create user
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <TextField
          label="Username"
          name="username"
          data-autofocus
          required
          autoComplete="off"
          value={username}
          error={errors.username}
          onChange={(e) => setUsername(e.target.value)}
          hint="Lowercase, no spaces. Used to sign in."
        />
        <TextField
          label="Display name"
          name="display_name"
          value={displayName}
          error={errors.display_name}
          onChange={(e) => setDisplayName(e.target.value)}
          hint="Optional. Shown in the panel and in audit entries."
        />
        <TextField
          label="Initial password"
          name="password"
          type="password"
          required
          autoComplete="new-password"
          value={password}
          error={errors.password}
          onChange={(e) => setPassword(e.target.value)}
          hint="At least 12 characters. Ask them to change it after the first sign-in."
        />
        <SelectField
          label="Role"
          name="role"
          value={role}
          error={errors.role}
          onChange={(e) => setRole(e.target.value as Role)}
          options={[
            { value: 'viewer', label: 'viewer - read only' },
            { value: 'operator', label: 'operator - manage routers' },
            { value: 'admin', label: 'admin - everything' },
          ]}
        />
        <p className="rounded border border-border bg-surface-2 px-2 py-1.5 text-3xs leading-relaxed text-muted">
          {ROLE_HELP[role]}
        </p>
      </div>
    </Modal>
  )
}

function EditUserModal({ user, onClose }: { user: User | null; onClose: () => void }) {
  const toast = useToast()
  const queryClient = useQueryClient()
  const [displayName, setDisplayName] = useState('')
  const [role, setRole] = useState<Role>('viewer')
  const [password, setPassword] = useState('')
  const [errors, setErrors] = useState<Record<string, string>>({})

  useEffect(() => {
    if (user) {
      setDisplayName(user.display_name ?? '')
      setRole(user.role)
      setPassword('')
      setErrors({})
    }
  }, [user])

  const mutation = useMutation({
    mutationFn: () => {
      if (!user) throw new Error('no user')
      const patch: { display_name: string | null; role: Role; password?: string } = {
        display_name: displayName.trim() || null,
        role,
      }
      if (password.length > 0) patch.password = password
      return api.updateUser(user.id, patch)
    },
    onSuccess: () => {
      toast.success('User updated.')
      void queryClient.invalidateQueries({ queryKey: ['users'] })
      onClose()
    },
    onError: (err) => {
      const fields = fieldErrors(err)
      if (Object.keys(fields).length > 0) setErrors(fields)
      else toast.error(friendlyMessage(err))
    },
  })

  return (
    <Modal
      open={user !== null}
      onClose={onClose}
      title={'Edit ' + (user?.username ?? 'user')}
      description="Changing the role takes effect on their next request."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={mutation.isPending} onClick={() => mutation.mutate()}>
            Save changes
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <TextField
          label="Display name"
          name="edit_display_name"
          value={displayName}
          error={errors.display_name}
          onChange={(e) => setDisplayName(e.target.value)}
        />
        <SelectField
          label="Role"
          name="edit_role"
          value={role}
          error={errors.role}
          onChange={(e) => setRole(e.target.value as Role)}
          options={[
            { value: 'viewer', label: 'viewer - read only' },
            { value: 'operator', label: 'operator - manage routers' },
            { value: 'admin', label: 'admin - everything' },
          ]}
        />
        <p className="rounded border border-border bg-surface-2 px-2 py-1.5 text-3xs leading-relaxed text-muted">
          {ROLE_HELP[role]}
        </p>
        <TextField
          label="Reset password"
          name="edit_password"
          type="password"
          autoComplete="new-password"
          value={password}
          error={errors.password}
          onChange={(e) => setPassword(e.target.value)}
          hint="Leave empty to keep the current password. At least 12 characters."
        />
      </div>
    </Modal>
  )
}

/* ------------------------------------------------- per-router grants */

/** Longer than this and the checkbox list needs a filter box to stay usable. */
const GRANT_FILTER_THRESHOLD = 8

/**
 * The routers one viewer may reach. PUT replaces the whole set, so Save sends every checked id.
 *
 * Only viewers appear here. Admin and operator reach every router by role - the backend's
 * app/services/access.py grants them all routers implicitly, and a router_grants row could not
 * narrow that - so the action menu hides this dialog for them and the Role cell says "reaches
 * every router" instead. Showing checkboxes there would suggest a restriction the server would
 * not apply, which is worse than no control at all.
 *
 * The dialog reads two sources: every router in the panel (api.listRouters), which is the pool
 * to choose from, and the user's current grants (api.listUserRouters), which pre-checks the
 * boxes. Both load together, and Save stays disabled until the grants arrive - saving an empty
 * set because the pre-check had not landed yet would silently revoke everything.
 */
function RouterGrantsModal({ user, onClose }: { user: User | null; onClose: () => void }) {
  const toast = useToast()
  const queryClient = useQueryClient()
  const userId = user?.id ?? -1

  const routersQuery = useQuery({
    queryKey: ['routers', 'grant-picker'],
    queryFn: ({ signal }) => api.listRouters({}, signal),
    enabled: user !== null,
  })
  const grantsQuery = useQuery({
    queryKey: ['user-routers', userId],
    queryFn: ({ signal }) => api.listUserRouters(userId, signal),
    enabled: user !== null,
  })

  const [checked, setChecked] = useState<Set<string>>(new Set())
  const [baseline, setBaseline] = useState<string[]>([])
  const [search, setSearch] = useState('')

  // Re-seeds when a different user is opened (or the server's set changes under us). Keyed on
  // user + the server's ids so a background refetch of the same set does not throw away edits
  // in progress - the same reason AgentEndpointCard keeps a seededRef.
  const seededRef = useRef<string>('')
  const grants = grantsQuery.data?.items
  const seedKey = user !== null && grants ? userId + ':' + grants.map((g) => g.id).sort().join(',') : ''
  useEffect(() => {
    if (!grants || seededRef.current === seedKey) return
    seededRef.current = seedKey
    const ids = grants.map((g) => g.id)
    setChecked(new Set(ids))
    setBaseline([...ids].sort())
  }, [grants, seedKey])

  // A fresh search per user: the filter is about the list in front of you, not a preference.
  useEffect(() => {
    setSearch('')
  }, [userId])

  // Closing without saving drops the edits. The dialog component stays mounted (it renders
  // nothing while closed) so the queries stay cached, which means without this the next open
  // would show checkboxes from a session the admin already abandoned.
  useEffect(() => {
    if (user === null) seededRef.current = ''
  }, [user])

  const routers = useMemo(() => routersQuery.data?.items ?? [], [routersQuery.data])
  const needsFilter = routers.length > GRANT_FILTER_THRESHOLD
  const needle = search.trim().toLowerCase()
  const visible = useMemo(() => {
    if (!needle) return routers
    return routers.filter(
      (r) => r.name.toLowerCase().includes(needle) || r.slug.toLowerCase().includes(needle),
    )
  }, [routers, needle])

  const currentIds = useMemo(() => Array.from(checked).sort(), [checked])
  const pristine =
    currentIds.length === baseline.length && currentIds.every((id, i) => id === baseline[i])
  const allVisibleChecked = visible.length > 0 && visible.every((r) => checked.has(r.id))
  const someVisibleChecked = visible.some((r) => checked.has(r.id))

  const toggle = (id: string) => {
    setChecked((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  const toggleVisible = () => {
    setChecked((prev) => {
      const next = new Set(prev)
      if (allVisibleChecked) for (const r of visible) next.delete(r.id)
      else for (const r of visible) next.add(r.id)
      return next
    })
  }

  const mutation = useMutation({
    mutationFn: () => api.setUserRouters(userId, currentIds),
    onSuccess: (res) => {
      toast.success(
        'Router access saved. ' + res.total + ' of ' + routers.length + ' routers granted.',
      )
      // Only this user's grant set changed: the admin's own router list is unaffected, because
      // granting a viewer routers never removes one from an admin or operator. The router pool
      // is left alone so the picker does not flicker back to skeletons behind the closing dialog.
      void queryClient.invalidateQueries({ queryKey: ['user-routers', userId] })
      onClose()
    },
    onError: (err) => toast.error(friendlyMessage(err)),
  })

  const loading = routersQuery.isLoading || grantsQuery.isLoading
  const error = routersQuery.error ?? grantsQuery.error
  const limitedRole = user ? reachesEveryRouter(user.role) : false
  const title = 'Routers for ' + (user?.display_name ?? user?.username ?? 'user')

  return (
    <Modal
      open={user !== null}
      onClose={onClose}
      title={title}
      description="A viewer only sees the routers granted here. Save replaces the whole set."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            loading={mutation.isPending}
            disabled={pristine || loading || Boolean(error) || limitedRole}
            onClick={() => mutation.mutate()}
          >
            Save access
          </Button>
        </>
      }
    >
      {limitedRole ? (
        <p className="text-2xs leading-relaxed text-muted">
          This account has a role that reaches every router, so there is nothing to grant. Change
          the role to viewer first if it should be limited to specific routers.
        </p>
      ) : error ? (
        <ErrorState
          error={error}
          onRetry={() => {
            void routersQuery.refetch()
            void grantsQuery.refetch()
          }}
        />
      ) : loading ? (
        <div className="space-y-2" aria-busy="true">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-9 w-full" />
          ))}
        </div>
      ) : routers.length === 0 ? (
        <EmptyState
          icon="hosts"
          title="No routers exist yet"
          description="Add a router on the Hosts page first, then come back to grant it to this viewer."
        />
      ) : (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-2xs text-muted" aria-live="polite">
              {checked.size} of {routers.length} granted
            </p>
            {needsFilter ? (
              <div className="relative min-w-[11rem] flex-1 sm:max-w-[14rem]">
                <Icon
                  name="search"
                  size={13}
                  className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-faint"
                />
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Name or slug…"
                  aria-label="Filter routers by name or slug"
                  className="h-8 w-full rounded border border-border bg-surface-2 pl-8 pr-2 text-xs text-text placeholder:text-faint focus:border-accent focus:outline-none focus-visible:outline-none"
                />
              </div>
            ) : null}
          </div>

          <fieldset className="min-w-0">
            <legend className="sr-only">Routers this viewer may reach</legend>
            <div className="max-h-64 overflow-y-auto rounded border border-border">
              <div className="flex items-center gap-2 border-b border-border bg-surface-2/60 px-3 py-1.5">
                <input
                  type="checkbox"
                  aria-label={allVisibleChecked ? 'Deselect all routers shown' : 'Select all routers shown'}
                  checked={allVisibleChecked}
                  ref={(el) => {
                    if (el) el.indeterminate = !allVisibleChecked && someVisibleChecked
                  }}
                  onChange={toggleVisible}
                  className="h-3.5 w-3.5 cursor-pointer rounded-sm border-border-strong bg-surface-2 accent-[rgb(var(--tg-accent))]"
                />
                <span className="text-2xs text-muted">
                  {needle ? 'Select all shown' : 'Select all'}
                </span>
              </div>
              {visible.length === 0 ? (
                <p className="px-3 py-6 text-center text-2xs text-muted">
                  No routers match “{search.trim()}”.
                </p>
              ) : (
                <ul className="divide-y divide-border/60">
                  {visible.map((r) => (
                    <li key={r.id}>
                      <label className="flex cursor-pointer items-center gap-2.5 px-3 py-2 text-xs text-text hover:bg-surface-2/60">
                        <input
                          type="checkbox"
                          checked={checked.has(r.id)}
                          onChange={() => toggle(r.id)}
                          className="h-3.5 w-3.5 shrink-0 cursor-pointer rounded-sm border-border-strong bg-surface-2 accent-[rgb(var(--tg-accent))]"
                        />
                        <span className="min-w-0 flex-1 truncate">{r.name}</span>
                        <span className="shrink-0 font-mono text-3xs text-faint">{r.slug}</span>
                      </label>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </fieldset>
        </div>
      )}
    </Modal>
  )
}

/* --------------------------------------------------------------- panel */
function PanelTab() {
  const configQuery = useQuery({ queryKey: ['config'], queryFn: ({ signal }) => api.config(signal) })
  const statsQuery = useQuery({
    queryKey: ['stats'],
    queryFn: ({ signal }) => api.stats(signal),
    refetchInterval: 15_000,
  })
  const updateQuery = useQuery({
    queryKey: ['update'],
    queryFn: ({ signal }) => api.updateStatus(signal),
    refetchInterval: 15 * 60_000,
    retry: false,
  })

  const config = configQuery.data
  const stats = statsQuery.data
  const update = updateQuery.data

  if (configQuery.error && !config) {
    return <ErrorState error={configQuery.error} onRetry={() => void configQuery.refetch()} />
  }

  return (
    <div className="max-w-2xl space-y-3 p-4">
      <AgentEndpointCard
        agentUrl={config?.agent_url ?? null}
        endpoint={config?.agent_endpoint ?? null}
        testable={config?.agent_endpoint_testable ?? true}
        loading={configQuery.isLoading}
        reloading={configQuery.isFetching}
        onReload={() => void configQuery.refetch()}
      />

      <section className="tg-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
          <h2 className="text-xs font-medium text-text">Panel configuration</h2>
          {config ? <Badge tone="neutral" mono>v{config.version}</Badge> : null}
        </div>
        {configQuery.isLoading ? (
          <div className="space-y-2 p-3.5">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-4 w-full" />
            ))}
          </div>
        ) : config ? (
          <ConfigList config={config} />
        ) : null}
      </section>

      <section className="tg-card overflow-hidden">
        <h2 className="border-b border-border px-3.5 py-2.5 text-xs font-medium text-text">Capacity</h2>
        {statsQuery.isLoading ? (
          <div className="grid grid-cols-2 gap-2 p-3.5">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-12 w-full" />
            ))}
          </div>
        ) : stats ? (
          <div className="grid grid-cols-2 gap-2 p-3.5">
            <Capacity label="Routers" value={stats.routers_total} hint={stats.routers_online + ' online'} />
            <Capacity label="Free ports" value={stats.ports_free} hint="in the allocation pool" />
            <Capacity label="Users" value={stats.users_total} hint="panel accounts" />
            <Capacity
              label="Open consoles"
              value={stats.console_sessions_active}
              hint="interactive shells right now"
            />
          </div>
        ) : null}
      </section>

      <section className="tg-card overflow-hidden">
        <div className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
          <h2 className="text-xs font-medium text-text">Updates</h2>
          {update ? (
            update.available && update.latest_version ? (
              <Badge tone="accent" mono>{versionTag(update.latest_version)} available</Badge>
            ) : update.enabled ? (
              <Badge tone="success">up to date</Badge>
            ) : (
              <Badge tone="neutral">check disabled</Badge>
            )
          ) : null}
        </div>
        {updateQuery.isLoading ? (
          <div className="space-y-2 p-3.5">
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-4 w-2/3" />
          </div>
        ) : updateQuery.error ? (
          <div className="p-3.5">
            <InlineAlert tone="warning" title="Could not read the update status">
              {friendlyMessage(updateQuery.error)}
            </InlineAlert>
          </div>
        ) : update ? (
          <div className="space-y-2 p-3.5 text-xs">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted">
              <span>
                Running <span className="font-mono text-text">{versionTag(update.current_version)}</span>
              </span>
              {update.checked_at ? (
                <span title={absoluteTime(update.checked_at)}>
                  last checked {relativeTime(update.checked_at, Date.now())}
                </span>
              ) : null}
            </div>
            {!update.enabled ? (
              <p className="leading-relaxed text-muted">
                The outbound version check is turned off on this panel
                (<span className="font-mono">TUNNELGATE_CHECK_FOR_UPDATES=0</span>). Remove the
                variable from the panel environment and restart to look for releases again.
              </p>
            ) : update.error ? (
              <InlineAlert tone="warning" title="The release feed could not be reached">
                {update.error}
                {update.latest_version ? (
                  <> Last known release: <span className="font-mono">{versionTag(update.latest_version)}</span>.</>
                ) : null}
              </InlineAlert>
            ) : update.available && update.latest_version ? (
              <p className="leading-relaxed text-muted">
                Release <span className="font-mono text-text">{versionTag(update.latest_version)}</span> is newer
                than this panel. Upgrade with <span className="font-mono">scripts/update.sh</span>
                (see <span className="font-mono">docs/OPERATIONS.md</span>).
              </p>
            ) : (
              <p className="leading-relaxed text-muted">
                This is the newest published release.
              </p>
            )}
            {update.available && update.release_url ? (
              <a
                href={update.release_url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-accent hover:underline"
              >
                <Icon name="external" size={11} />
                Release notes for {versionTag(update.latest_version)}
              </a>
            ) : null}
          </div>
        ) : null}
      </section>

      <InlineAlert tone="info" title="The rows below come from the server environment">
        Route mode, gateway host / subdomain suffix, TTL, poll interval, proxy driver and the
        internal panel URL are set with{' '}
        <span className="font-mono">TUNNELGATE_*</span> variables and stay read-only by design - a panel
        compromise must not change how the proxy reaches the panel. The agent endpoint above is the one
        exception: it is what routers dial, and an administrator can override it here.
      </InlineAlert>
    </div>
  )
}

/* ------------------------------------------------- agent endpoint (admin) */

/** Default port for a scheme; null means "the URL has no port to write". */
const DEFAULT_PORTS: Record<AgentScheme, number> = { http: 80, https: 443 }

/** Host text exactly as the server would accept it (the server stays authoritative). */
const HOST_RE = /^(?=.{1,253}$)[A-Za-z0-9._-]+$/
const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
// Deliberately permissive: the only job here is to catch typos before the round trip.
const IPV6_RE = /^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$/

function parsePort(raw: string): number | null | 'invalid' {
  const t = raw.trim()
  if (t === '') return null
  if (!/^\d{1,5}$/.test(t)) return 'invalid'
  const n = Number(t)
  return n >= 1 && n <= 65535 ? n : 'invalid'
}

function hostError(raw: string): string | null {
  const host = raw.trim()
  if (!host) return 'Enter the host routers should dial.'
  if (host.includes('://')) return 'Enter a host only, without the protocol.'
  if (/[\s/]/.test(host)) return 'A host cannot contain spaces, a path or a trailing slash.'
  if (host.includes('@')) return 'A host cannot contain credentials.'
  if (host.length > 253) return 'A host cannot be longer than 253 characters.'
  if (host.startsWith('[')) {
    if (!/^\[[^\]]+\]$/.test(host)) return 'Close the IPv6 address with a bracket.'
    return IPV6_RE.test(host.slice(1, -1)) ? null : 'That is not a valid IPv6 address.'
  }
  if (host.includes(':') && !IPV6_RE.test(host)) return 'That is not a valid IPv6 address.'
  if (/[;'"\\<>?#%]/.test(host)) return 'That is not a valid hostname.'
  if (!HOST_RE.test(host) && !IPV6_RE.test(host)) return 'Use a DNS name, an IPv4 or an IPv6 address.'
  if (/^\d/.test(host) && host.includes('.') && !IPV4_RE.test(host) && !/[A-Za-z]/.test(host)) {
    return 'That looks like an IPv4 address, but the octets are out of range.'
  }
  if (/^\.|\.$/.test(host)) return 'A host cannot start or end with a dot.'
  return null
}

/** Renders the URL the routers would dial, mirroring the server's serialisation. */
function agentUrl(scheme: AgentScheme, host: string, port: number | null): string {
  const clean = host.trim()
  const shown = clean.includes(':') && !clean.startsWith('[') ? `[${clean}]` : clean
  return `${scheme}://${shown}${port !== null && port !== DEFAULT_PORTS[scheme] ? `:${port}` : ''}`
}

/** "set in panel" vs "from environment", as a badge next to the card title. */
function SourceBadge({ source }: { source: 'environment' | 'database' }) {
  return source === 'database' ? (
    <Badge tone="accent">set in panel</Badge>
  ) : (
    <Badge tone="neutral">from environment</Badge>
  )
}

function Mono({ children, className }: { children: React.ReactNode; className?: string }) {
  return <span className={cn('break-all font-mono', className)}>{children}</span>
}

function AgentEndpointCard({
  agentUrl: currentUrl,
  endpoint,
  testable,
  loading,
  reloading,
  onReload,
}: {
  agentUrl: string | null
  endpoint: PanelConfig['agent_endpoint'] | null
  /** The server can refuse to probe (no hostname at all), in which case the button stays off. */
  testable: boolean
  loading: boolean
  reloading: boolean
  onReload: () => void
}) {
  const { user } = useAuth()
  const isAdmin = user?.role === 'admin'
  const toast = useToast()
  const queryClient = useQueryClient()

  const [scheme, setScheme] = useState<AgentScheme>(endpoint?.scheme ?? 'https')
  const [host, setHost] = useState(endpoint?.host ?? '')
  const [port, setPort] = useState(endpoint?.port === null || endpoint?.port === undefined ? '' : String(endpoint.port))
  // The checkbox is phrased as "ignore", so this holds the operator's intent; the wire field is
  // its inverse (verify_tls). Kept separate from `scheme` so switching to http and back does not
  // silently flip a decision the operator made deliberately.
  // `=== false` rather than `!verify_tls`: absent means verified (the documented default for a
  // row written by 1.0.0/1.1.0), so a missing field must not render as "verification is off".
  const [ignoreTls, setIgnoreTls] = useState(endpoint ? endpoint.verify_tls === false : false)
  const [fieldError, setFieldError] = useState<Record<string, string>>({})
  const [savedUrl, setSavedUrl] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<AgentEndpointTest | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)

  // Seeds from the server every time the effective endpoint identity changes, so a
  // save/revert elsewhere (or a reload) resets the form instead of stranding edits.
  const seededRef = useRef<string>('')
  const seedKey = endpoint
    ? `${endpoint.source}:${endpoint.scheme}:${endpoint.host}:${endpoint.port}:${endpoint.verify_tls}`
    : ''
  useEffect(() => {
    if (!endpoint || seededRef.current === seedKey) return
    seededRef.current = seedKey
    setScheme(endpoint.scheme)
    setHost(endpoint.host)
    setPort(endpoint.port === null ? '' : String(endpoint.port))
    setIgnoreTls(endpoint.verify_tls === false)
    setFieldError({})
    setSavedUrl(null)
    setTestResult(null)
  }, [endpoint, seedKey])

  const parsedPort = parsePort(port)
  const portProblem = parsedPort === 'invalid' ? 'Use a port between 1 and 65535, or leave it empty.' : null
  const hostProblem = host.trim() ? hostError(host) : null
  const invalid = Boolean(fieldError.host || fieldError.port || hostProblem || portProblem || !host.trim())
  const previewUrl =
    host.trim() && !hostProblem && !portProblem
      ? agentUrl(scheme, host, parsedPort === 'invalid' ? null : parsedPort)
      : null

  // Over plain http there is no certificate, so "ignore it" is not a setting - it is a claim the
  // router could not act on. The server normalises verify_tls back to true for http; the form
  // shows the checkbox unchecked and disabled instead of pretending otherwise.
  const tlsApplies = scheme === 'https'
  const tlsOff = tlsApplies && ignoreTls

  const pristine =
    endpoint !== null &&
    scheme === endpoint.scheme &&
    host.trim() === endpoint.host &&
    (parsedPort === 'invalid' ? null : parsedPort) === endpoint.port &&
    !tlsOff === (endpoint.verify_tls !== false)

  const payload = (): AgentEndpointInput => ({
    scheme,
    host: host.trim(),
    port: parsedPort === 'invalid' ? null : parsedPort,
    verify_tls: !tlsOff,
  })

  const applyResult = (res: AgentEndpointResult) => {
    queryClient.setQueryData<PanelConfig>(['config'], (old) =>
      old ? { ...old, agent_url: res.agent_url, agent_endpoint: res.agent_endpoint } : old,
    )
    seededRef.current = `${res.agent_endpoint.source}:${res.agent_endpoint.scheme}:${res.agent_endpoint.host}:${res.agent_endpoint.port}:${res.agent_endpoint.verify_tls}`
    setScheme(res.agent_endpoint.scheme)
    setHost(res.agent_endpoint.host)
    setPort(res.agent_endpoint.port === null ? '' : String(res.agent_endpoint.port))
    setIgnoreTls(res.agent_endpoint.verify_tls === false)
    setFieldError({})
    // Only a database override is a save; after a revert the badge would lie.
    setSavedUrl(res.agent_endpoint.source === 'database' ? res.agent_url : null)
    setTestResult(null)
    void queryClient.invalidateQueries({ queryKey: ['config'] })
  }

  const saveMutation = useMutation({
    mutationFn: () => api.agentEndpointSave(payload()),
    onSuccess: (res) => {
      applyResult(res)
      toast.success('Agent endpoint saved')
    },
    onError: (err) => {
      const fields = fieldErrors(err)
      // The server owns validation: it can report host or port, never the scheme.
      if (Object.keys(fields).length > 0) setFieldError(fields)
      else toast.error(friendlyMessage(err))
    },
  })

  const resetMutation = useMutation({
    mutationFn: () => api.agentEndpointReset(),
    onSuccess: (res) => {
      applyResult(res)
      setConfirmReset(false)
      toast.success('Agent endpoint reverted to the environment value')
    },
    onError: (err) => {
      setConfirmReset(false)
      toast.error(friendlyMessage(err))
    },
  })

  const testMutation = useMutation({
    mutationFn: () => api.agentEndpointTest(payload()),
    onSuccess: (res) => setTestResult(res),
    onError: (err) =>
      setTestResult({
        ok: false,
        checked_url: previewUrl ?? '',
        status_code: null,
        latency_ms: null,
        error: friendlyMessage(err),
      }),
  })

  const header = (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
      <div className="flex items-center gap-2">
        <h2 className="text-xs font-medium text-text">Agent endpoint</h2>
        {endpoint ? <SourceBadge source={endpoint.source} /> : null}
      </div>
      {currentUrl ? <Mono className="text-3xs text-muted">{currentUrl}</Mono> : null}
    </div>
  )

  const copy = (
    <p className="mt-0.5 max-w-prose text-2xs leading-relaxed text-muted">
      The protocol, host and port routers dial. Every install command, the installer's heartbeat URL
      and the URLs baked into an installation script use this address. The proxy keeps using the
      internal panel URL.
    </p>
  )

  if (loading) {
    return (
      <section className="tg-card overflow-hidden">
        {header}
        <div className="space-y-2 p-3.5">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-8 w-full" />
          ))}
        </div>
      </section>
    )
  }

  // The panel can report no usable endpoint at all (TUNNELGATE_PANEL_URL is not a valid
  // http(s) URL and nothing is stored). An admin must still be able to fix it from here - the
  // backend's own error text says "set the endpoint here instead" - so the form renders empty.
  const missing = (
    <InlineAlert
      tone="warning"
      className="mt-3"
      title={isAdmin ? 'The panel has no usable agent endpoint yet' : 'No agent endpoint is configured'}
    >
      {isAdmin
        ? 'TUNNELGATE_PANEL_URL is not a valid http(s) URL and no override is stored, so no install command can point anywhere. Set the protocol, host and port below.'
        : 'Routers cannot be installed until an administrator sets the address they dial.'}
    </InlineAlert>
  )

  if (!isAdmin) {
    return (
      <section className="tg-card overflow-hidden">
        {header}
        <div className="p-3.5">
          {copy}
          {endpoint ? (
            <dl className="mt-3 divide-y divide-border/60 rounded border border-border">
              {[
                ['Protocol', endpoint.scheme],
                ['Host', endpoint.host],
                [
                  'Port',
                  endpoint.port === null
                    ? `${DEFAULT_PORTS[endpoint.scheme]} (scheme default)`
                    : String(endpoint.port),
                ],
                ['Certificate', endpoint.verify_tls === false ? 'not verified' : 'verified'],
              ].map(([label, value]) => (
                <div key={label} className="flex items-start gap-3 px-3 py-1.5">
                  <dt className="w-24 shrink-0 text-2xs text-muted">{label}</dt>
                  <dd className="min-w-0 flex-1 break-all font-mono text-2xs text-text">{value}</dd>
                </div>
              ))}
            </dl>
          ) : null}
          {endpoint && endpoint.verify_tls === false ? (
            <InlineAlert tone="warning" className="mt-3" title="Certificate verification is off">
              Routers accept this panel&apos;s certificate without checking who issued it, so an impostor
              that can intercept the connection would go unnoticed. Install commands and heartbeat
              tokens travel over that same connection. An administrator can change it in Agent
              endpoint.
            </InlineAlert>
          ) : null}
          {/* Pre-existing bug fixed here: `missing` was rendered unconditionally, so a viewer saw
              "No agent endpoint is configured" directly under a fully configured endpoint. */}
          {endpoint ? null : missing}
          <InlineAlert tone="info" className="mt-3" title="Only an admin can change where routers dial">
            Ask an administrator if this address is wrong - every pending install command points at it.
          </InlineAlert>
        </div>
      </section>
    )
  }

  return (
    <section className="tg-card overflow-hidden">
      {header}
      <form
        className="p-3.5"
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          setFieldError({})
          if (!host.trim() || hostProblem) return
          if (portProblem) return
          saveMutation.mutate()
        }}
      >
        {copy}
        {!endpoint ? missing : null}

        <div className="mt-3 flex flex-wrap items-start gap-2.5">
          <SelectField
            label="Protocol"
            name="agent_scheme"
            markOptional={false}
            className="w-28"
            value={scheme}
            disabled={saveMutation.isPending}
            onChange={(e) => {
              setScheme(e.target.value as AgentScheme)
              setTestResult(null)
            }}
            options={[
              { value: 'https', label: 'https' },
              { value: 'http', label: 'http' },
            ]}
          />
          <TextField
            label="Host"
            name="agent_host"
            markOptional={false}
            className="min-w-[14rem] flex-1"
            placeholder="gate.example.com"
            autoCapitalize="none"
            autoComplete="off"
            spellCheck={false}
            value={host}
            error={fieldError.host || hostProblem || null}
            disabled={saveMutation.isPending}
            onChange={(e) => {
              setHost(e.target.value)
              setFieldError((f) => ({ ...f, host: '' }))
              setTestResult(null)
            }}
          />
          <TextField
            label="Port"
            name="agent_port"
            className="w-32"
            inputMode="numeric"
            placeholder="443"
            autoComplete="off"
            value={port}
            hint="Leave empty for the default (80/443)"
            error={fieldError.port || portProblem || null}
            disabled={saveMutation.isPending}
            onChange={(e) => {
              setPort(e.target.value.replace(/[^0-9]/g, ''))
              setFieldError((f) => ({ ...f, port: '' }))
              setTestResult(null)
            }}
          />
        </div>

        {/* Phrased as an explicit opt-out, because that is what it is: the default must never
            read as "the router does not check". Disabled over http - there is no certificate. */}
        <div className="mt-3 rounded border border-border px-3 py-2" aria-disabled={!tlsApplies}>
          <label
            htmlFor="f-ignore_tls"
            className={cn(
              'flex items-start gap-2 text-2xs',
              tlsApplies ? 'cursor-pointer text-text' : 'cursor-not-allowed text-faint',
            )}
          >
            <input
              id="f-ignore_tls"
              name="ignore_tls"
              type="checkbox"
              checked={tlsOff}
              disabled={!tlsApplies || saveMutation.isPending}
              aria-describedby={tlsApplies ? (tlsOff ? 'tls-off-warning' : 'tls-hint') : 'tls-hint'}
              onChange={(e) => {
                setIgnoreTls(e.target.checked)
                setTestResult(null)
              }}
              className="mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer rounded-sm border-border-strong bg-surface-2 accent-[rgb(var(--tg-accent))] disabled:cursor-not-allowed"
            />
            <span>
              Ignore SSL self-signed certificates
              <span className="mt-0.5 block font-normal text-muted" id="tls-hint">
                {tlsApplies
                  ? 'Leave this off unless the panel uses a certificate this router cannot verify. It changes the install command and every later heartbeat.'
                  : 'Not applicable: plain HTTP has no certificate to check.'}
              </span>
            </span>
          </label>
        </div>

        {tlsOff ? (
          <InlineAlert tone="warning" className="mt-2.5" title="Routers will stop checking who answers">
            <span id="tls-off-warning" className="text-2xs">
              The router can no longer tell this panel from an impostor: anything that can intercept
              the connection could answer in its place and the router would believe it. The bootstrap
              token in the install command and every API token the router then sends ride on that
              connection. Use this only for a panel on a self-signed certificate you control, and turn
              it back on once the certificate is trusted.
            </span>
          </InlineAlert>
        ) : null}

        {previewUrl ? (
          <p className="mt-2.5 text-2xs text-muted">
            Routers will dial:{' '}
            <Mono className="text-text" >{previewUrl}</Mono>
            {savedUrl && savedUrl === previewUrl ? (
              <span className="ml-1.5 text-3xs text-success">· saved</span>
            ) : null}
          </p>
        ) : null}

        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-border pt-3">
          <Button
            type="submit"
            size="sm"
            variant="primary"
            loading={saveMutation.isPending}
            disabled={pristine || invalid}
          >
            {saveMutation.isPending ? 'Saving…' : 'Save'}
          </Button>
          <Button
            size="sm"
            variant="secondary"
            icon="activity"
            loading={testMutation.isPending}
            disabled={
              !testable ||
              !host.trim() ||
              Boolean(hostProblem) ||
              Boolean(portProblem) ||
              testMutation.isPending
            }
            title={testable ? undefined : 'The panel has no address of its own to probe from'}
            onClick={() => testMutation.mutate()}
          >
            Test connection
          </Button>
          {endpoint?.source === 'database' ? (
            <Button
              size="sm"
              variant="ghost"
              icon="refresh"
              disabled={resetMutation.isPending}
              onClick={() => setConfirmReset(true)}
            >
              Use environment default
            </Button>
          ) : null}
          {reloading ? (
            <span className="ml-auto flex items-center gap-1.5 text-3xs text-faint">
              <Icon name="spinner" size={11} className="animate-spin" />
              refreshing
            </span>
          ) : (
            <Button size="sm" variant="ghost" icon="refresh" className="ml-auto" onClick={onReload}>
              Reload
            </Button>
          )}
        </div>

        <AgentEndpointTestResult result={testResult} testing={testMutation.isPending} />
      </form>

      <ConfirmDialog
        open={confirmReset}
        onClose={() => setConfirmReset(false)}
        onConfirm={() => resetMutation.mutate()}
        title="Revert to the environment default?"
        description="The endpoint you saved in the panel is removed."
        confirmLabel="Use environment default"
        loading={resetMutation.isPending}
      >
        <p className="text-2xs leading-relaxed text-muted">
          Routers will dial the address the server was started with, and the next install command will
          contain it instead of <Mono className="text-text">{currentUrl ?? ''}</Mono>. Existing tunnels are
          not touched.
        </p>
      </ConfirmDialog>
    </section>
  )
}

/** Inline (never toasted) result of the reachability probe, announced politely. */
function AgentEndpointTestResult({
  result,
  testing,
}: {
  result: AgentEndpointTest | null
  testing: boolean
}) {
  const live = testing || result !== null
  return (
    <div aria-live="polite" role="status" className={cn('mt-2.5', !live && 'sr-only')}>
      {testing ? (
        <p className="flex items-center gap-1.5 text-2xs text-muted">
          <Icon name="spinner" size={12} className="animate-spin" />
          Checking the endpoint…
        </p>
      ) : result ? (
        <div
          className={cn(
            'rounded border px-2.5 py-2 text-2xs',
            result.ok ? 'border-success/35 bg-success/[0.07] text-success' : 'border-danger/35 bg-danger/[0.07] text-danger',
          )}
        >
          <div className="flex items-start gap-1.5">
            <Icon name={result.ok ? 'check-circle' : 'alert'} size={13} className="mt-px shrink-0" />
            <div className="min-w-0">
              <div className="font-medium">
                {result.ok
                  ? `Reachable: HTTP ${result.status_code ?? '?'} in ${result.latency_ms ?? '?'} ms`
                  : `Not reachable: ${result.error ?? 'the panel could not reach that address.'}`}
              </div>
              <div className="mt-0.5 break-all text-3xs opacity-80">
                Checked <Mono>{result.checked_url}</Mono>
                {result.latency_ms !== null && !result.ok ? ` in ${result.latency_ms} ms` : null}
              </div>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  )
}

function ConfigList({ config }: { config: PanelConfig }) {
  const pathMode = config.route_mode === 'path'
  const rows: Array<[string, string, string | null]> = [
    ['Agent URL', config.agent_url, 'What routers dial (editable above).'],
    ['Internal panel URL', config.panel_url, 'How the proxy reaches the panel on this host.'],
    [
      'Panel listener',
      config.panel_listen_address,
      'Where the panel process binds. Set by TUNNELGATE_PANEL_BIND_ADDRESS when the panel starts.',
    ],
    [
      'Tunnel listener',
      config.tunnel_listen_address,
      'Where routers open their reverse tunnel. Set by TUNNELGATE_TUNNEL_BIND_ADDRESS; the proxy forwards here.',
    ],
    ['Route mode', config.route_mode, pathMode ? 'One gateway host, and a path per router.' : 'One host per router.'],
    [
      'Certificate check',
      config.agent_endpoint
        ? config.agent_endpoint.verify_tls
          ? 'verified'
          : 'ignored (self-signed)'
        : '',
      config.agent_endpoint
        ? 'What the router does with the panel certificate (editable above).'
        : 'Unknown until the panel has an agent endpoint.',
    ],
    ...(pathMode
      ? ([
          [
            'Gateway host',
            config.gateway_host,
            'Every router is published as <gateway>/<slug>/.',
          ],
        ] as Array<[string, string, string | null]>)
      : ([
          [
            'Subdomain suffix',
            config.subdomain_suffix,
            'Per-router hostnames are <slug>.<suffix>.',
          ],
        ] as Array<[string, string, string | null]>)),
    [
      'Bootstrap TTL',
      config.bootstrap_ttl_minutes + ' min',
      'How long an install command stays valid.',
    ],
    [
      'PIN reuse window',
      config.pin_reuse_seconds + ' s',
      'How long a verified console/LuCI PIN stays valid. Set by TUNNELGATE_PIN_REUSE_SECONDS (0 asks every time).',
    ],
    [
      'Poll interval',
      config.poll_interval_seconds + ' s',
      'How often the wizard and status views re-check.',
    ],
    ['Proxy driver', config.proxy_driver, 'Component that writes per-router vhosts.'],
    ['Version', config.version, null],
  ]

  return (
    <dl className="divide-y divide-border/60">
      {rows.map(([label, value, hint]) => (
        <div key={label} className="flex items-start gap-3 px-3.5 py-2">
          <dt className="w-36 shrink-0 pt-0.5 text-2xs text-muted">{label}</dt>
          <dd className="min-w-0 flex-1">
            {value ? (
              <div className="break-all font-mono text-2xs text-text">{value}</div>
            ) : (
              <div className="font-mono text-2xs text-faint">not set</div>
            )}
            {hint ? <div className="mt-0.5 text-3xs leading-relaxed text-faint">{hint}</div> : null}
          </dd>
        </div>
      ))}
    </dl>
  )
}

function Capacity({ label, value, hint }: { label: string; value: number; hint: string }) {
  return (
    <div className="rounded border border-border bg-surface-2 px-2.5 py-2">
      <div className="text-3xs uppercase tracking-wide text-muted">{label}</div>
      <div className="mt-0.5 font-mono text-sm tabular-nums text-text">{value}</div>
      <div className="mt-0.5 text-3xs text-faint">{hint}</div>
    </div>
  )
}
