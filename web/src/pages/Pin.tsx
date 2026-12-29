import { useEffect, useMemo, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ApiError, DEFAULT_RETRY_AFTER, api, friendlyMessage } from '../lib/api'
import { useCountdown } from '../lib/hooks'
import { Button } from '../components/Button'
import { TextField } from '../components/Field'
import { Icon } from '../components/Icon'
import { InlineAlert } from '../components/States'

/** Only same-origin absolute paths; a crafted ?next= cannot leave the panel. */
function safeNext(raw: string | null): string | null {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return null
  return raw
}

const REASON_COPY: Record<string, string> = {
  mfa_required: 'Two-factor authentication must be set up before a PIN can be used for console and LuCI access.',
  pin_not_set: 'Set a 6-digit PIN to open a console or LuCI.',
  pin_required: 'Enter your 6-digit PIN to continue.',
  pin_locked: 'Too many wrong PIN attempts. Wait for the lockout to expire, or reset the PIN from Settings with your password.',
}

/** Rejects the modal/reason query values so a redirected PIN page can say why it was reached. */
export function PinPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()
  const params = useMemo(() => new URLSearchParams(location.search), [location.search])
  const routerSlug = params.get('router')
  const nextPath = safeNext(params.get('next'))
  const reason = params.get('reason')

  const statusQuery = useQuery({
    queryKey: ['pin'],
    queryFn: ({ signal }) => api.pinStatus(signal),
    retry: false,
  })
  const status = statusQuery.data

  const [password, setPassword] = useState('')
  const [pin, setPin] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [fieldError, setFieldError] = useState<{ password?: string; pin?: string; confirm?: string }>({})
  const [submitting, setSubmitting] = useState(false)
  const [retryAfter, setRetryAfter] = useState<number | null>(null)

  useEffect(() => {
    if (retryAfter === null) return
    if (retryAfter <= 0) {
      setRetryAfter(null)
      return
    }
    const id = window.setTimeout(() => setRetryAfter((n) => (n === null ? null : n - 1)), 1000)
    return () => window.clearTimeout(id)
  }, [retryAfter])

  const lockedUntil = status?.locked ? status.locked_until : null
  const { secondsLeft } = useCountdown(lockedUntil)
  const locked = Boolean(status?.locked && (secondsLeft === null || secondsLeft > 0))
  const configured = status?.configured === true
  const mfaEnabled = status?.mfa_enabled === true

  const proceed = () => {
    if (routerSlug) {
      // Full navigation: /__tg/launch is a server endpoint, not an SPA route.
      window.location.assign(
        `/__tg/launch?router=${encodeURIComponent(routerSlug)}&next=${encodeURIComponent(nextPath ?? '/')}`,
      )
      return
    }
    navigate(nextPath ?? '/hosts', { replace: true })
  }

  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ['pin'] })
  }

  const finish = async () => {
    setError(null)
    setFieldError({})
    setPassword('')
    setPin('')
    setConfirm('')
    refresh()
    proceed()
  }

  const submitVerify = async (e: React.FormEvent) => {
    e.preventDefault()
    if (retryAfter !== null || submitting) return
    if (!/^\d{6}$/.test(pin)) {
      setFieldError({ pin: 'Enter the 6-digit PIN.' })
      return
    }
    setSubmitting(true)
    setError(null)
    setFieldError({})
    try {
      await api.pinVerify(pin)
      await finish()
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setRetryAfter(err.retryAfter ?? DEFAULT_RETRY_AFTER)
      } else {
        setError(friendlyMessage(err))
      }
      setPin('')
    } finally {
      setSubmitting(false)
    }
  }

  const submitSetup = async (e: React.FormEvent) => {
    e.preventDefault()
    if (submitting) return
    const nextErrors: typeof fieldError = {}
    if (!password) nextErrors.password = 'Enter your account password.'
    if (!/^\d{6}$/.test(pin)) nextErrors.pin = 'The PIN must be exactly 6 digits.'
    if (pin !== confirm) nextErrors.confirm = 'The two PINs do not match.'
    setFieldError(nextErrors)
    if (Object.keys(nextErrors).length > 0) return
    setSubmitting(true)
    setError(null)
    try {
      await api.pinSetup(password, pin)
      await finish()
    } catch (err) {
      setError(friendlyMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="relative flex min-h-full items-center justify-center overflow-hidden bg-bg px-4 py-10">
      <div className="pointer-events-none absolute left-1/2 top-0 h-[420px] w-[720px] -translate-x-1/2 rounded-full bg-accent/10 blur-[120px]" aria-hidden="true" />

      <div className="relative w-full max-w-sm">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg bg-accent-gradient shadow-sm">
            <Icon name="shield" size={22} className="text-white" />
          </div>
          <h1 className="text-lg font-semibold tracking-tight text-text">TunnelGate</h1>
          <p className="mt-1 text-xs text-muted">Confirm it is you before opening protected access</p>
        </div>

        <div className="tg-card p-5">
          {error ? (
            <InlineAlert tone="danger" className="mb-4">
              {error}
            </InlineAlert>
          ) : null}

          {reason && REASON_COPY[reason] ? (
            <InlineAlert tone="info" className="mb-4">
              {REASON_COPY[reason]}
            </InlineAlert>
          ) : null}

          {statusQuery.isLoading ? (
            <p className="text-center text-2xs text-muted">Checking your PIN status…</p>
          ) : statusQuery.error ? (
            <InlineAlert tone="danger">
              {friendlyMessage(statusQuery.error)}
            </InlineAlert>
          ) : status && !mfaEnabled ? (
            <div className="space-y-4 text-center">
              <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-xl border border-warning/40 bg-warning/10 text-warning">
                <Icon name="shield" size={20} />
              </div>
              <h2 className="text-sm font-semibold text-text">Set up two-factor authentication first</h2>
              <p className="text-2xs leading-relaxed text-muted">
                A PIN works together with a second factor. Enable an authenticator app or passkey in
                Settings, then return here to set your PIN.
              </p>
              <Button variant="primary" size="lg" className="w-full justify-center" onClick={() => navigate('/settings')}>
                Open Settings
              </Button>
            </div>
          ) : status && !configured ? (
            <form onSubmit={submitSetup} noValidate>
              <div className="mb-3 flex items-start gap-2">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-accent/35 bg-accent/10 text-accent">
                  <Icon name="key" size={14} />
                </div>
                <div className="min-w-0">
                  <h2 className="text-xs font-medium text-text">Set a 6-digit PIN</h2>
                  <p className="mt-0.5 text-2xs leading-relaxed text-muted">
                    You will enter it whenever a console or LuCI is opened, with a short{' '}
                    {status.reuse_seconds}-second reuse window after a correct entry.
                  </p>
                </div>
              </div>
              <div className="space-y-3">
                <TextField
                  label="Account password"
                  name="password"
                  markOptional={false}
                  type="password"
                  autoComplete="current-password"
                  required
                  value={password}
                  error={fieldError.password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <TextField
                  label="New PIN"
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
                  hint="Exactly 6 digits."
                />
                <TextField
                  label="Repeat PIN"
                  name="confirm"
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
              </div>
              <Button type="submit" variant="primary" size="lg" className="mt-4 w-full justify-center" loading={submitting}>
                Set PIN
              </Button>
            </form>
          ) : (
            <form onSubmit={submitVerify} noValidate>
              <div className="mb-3 flex items-start gap-2">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-accent/35 bg-accent/10 text-accent">
                  <Icon name="shield" size={14} />
                </div>
                <div className="min-w-0">
                  <h2 className="text-xs font-medium text-text">Enter your PIN</h2>
                  <p className="mt-0.5 text-2xs leading-relaxed text-muted">
                    Confirm your 6-digit PIN to open a console or LuCI.
                  </p>
                </div>
              </div>
              {locked ? (
                <InlineAlert tone="warning" title="PIN locked" className="mb-3">
                  Too many wrong attempts. Try again in{' '}
                  <strong className="tabular-nums text-warning">{secondsLeft ?? 'a few'}s</strong>, or
                  reset it from Settings with your password.
                </InlineAlert>
              ) : null}
              {retryAfter !== null ? (
                <InlineAlert tone="warning" title="Too many PIN attempts" className="mb-3">
                  Try again in <strong className="tabular-nums text-warning">{retryAfter}s</strong>.
                </InlineAlert>
              ) : null}
              <TextField
                label="PIN"
                name="pin_verify"
                markOptional={false}
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                required
                placeholder="000000"
                maxLength={6}
                value={pin}
                error={fieldError.pin}
                onChange={(e) => setPin(e.target.value.replace(/\D/gu, '').slice(0, 6))}
              />
              <Button
                type="submit"
                variant="primary"
                size="lg"
                className="mt-4 w-full justify-center"
                loading={submitting}
                disabled={locked || retryAfter !== null}
              >
                Verify PIN
              </Button>
              <button
                type="button"
                className="mt-3 w-full text-center text-2xs text-muted underline-offset-2 hover:text-text hover:underline"
                onClick={() => navigate('/settings')}
              >
                Forgot your PIN? Change it in Settings
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  )
}
