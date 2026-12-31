import { useEffect, useMemo, useRef, useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { ApiError, DEFAULT_RETRY_AFTER, api, friendlyMessage, setSession } from '../lib/api'
import type { LoginResult, MfaEnrolRequired, MfaMethod, MfaRequired, Session, TotpSetup } from '../lib/types'
import { useAuth } from '../lib/hooks'
import { PASSKEY_UNSUPPORTED_MESSAGE, getPasskey, isPasskeySupported } from '../lib/webauthn'
import { copyText } from '../lib/clipboard'
import { Button } from '../components/Button'
import { Modal } from '../components/Modal'
import { TextField } from '../components/Field'
import { InlineAlert } from '../components/States'
import { Icon } from '../components/Icon'
import { useToast } from '../components/Toast'

interface LocationState {
  from?: { pathname: string; search?: string }
}

/**
 * Accept only a same-origin absolute path as a post-sign-in destination: one leading
 * slash and not two. Rejects protocol-relative '//evil.example' and the backslash
 * variant '/\evil.example' that browsers normalise to the same thing, so a crafted
 * ?next= cannot turn the login page into an open redirect.
 */
function safeNext(raw: string | null): string | null {
  if (!raw || !raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return null
  return raw
}

function isMfaRequired(result: LoginResult): result is MfaRequired {
  return 'mfa_required' in result && result.mfa_required === true
}

function isMfaEnrolRequired(result: LoginResult): result is MfaEnrolRequired {
  return 'mfa_enrolment_required' in result && result.mfa_enrolment_required === true
}

/** Pick the first second factor the server offered that this browser can actually complete. */
function initialMfaMode(methods: MfaMethod[]): 'totp' | 'recovery' {
  if (methods.includes('totp')) return 'totp'
  if (methods.includes('recovery')) return 'recovery'
  return 'totp'
}

const EXPIRED_MESSAGE = 'Your sign-in attempt expired. Start again.'

export function LoginPage() {
  const { bootState, user } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const [mode, setMode] = useState<'password' | 'passkey'>('password')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [fieldError, setFieldError] = useState<{ username?: string; password?: string; code?: string }>({})
  const [submitting, setSubmitting] = useState(false)
  const [retryAfter, setRetryAfter] = useState<number | null>(null)
  const [mfa, setMfa] = useState<MfaRequired | null>(null)
  const [mfaMode, setMfaMode] = useState<'totp' | 'recovery'>('totp')
  const [code, setCode] = useState('')
  // Mandatory-MFA enrolment: an account without a second factor cannot finish signing in,
  // so the login page carries the TOTP setup (password re-check, then first code).
  const [enrol, setEnrol] = useState<MfaEnrolRequired | null>(null)
  const [enrolSetup, setEnrolSetup] = useState<TotpSetup | null>(null)
  const [enrolPassword, setEnrolPassword] = useState('')
  const [enrolCode, setEnrolCode] = useState('')
  const [enrolError, setEnrolError] = useState<string | null>(null)
  const [enrolRecoveryCodes, setEnrolRecoveryCodes] = useState<string[] | null>(null)
  const [enrolSession, setEnrolSession] = useState<Session | null>(null)
  const toast = useToast()
  const enrolCodeRef = useRef<HTMLInputElement>(null)
  const usernameRef = useRef<HTMLInputElement>(null)
  const codeRef = useRef<HTMLInputElement>(null)
  const passkeySupported = useMemo(() => isPasskeySupported(), [])
  // Signing in mints a normal-length session first, then asks whether to keep this device
  // signed in. Holding the session here (instead of calling setSession straight away) keeps
  // the bootState redirect from firing before the operator answers.
  const [rememberPrompt, setRememberPrompt] = useState<{ dest: string; session: Session } | null>(null)
  const [rememberSaving, setRememberSaving] = useState(false)
  const [rememberError, setRememberError] = useState<string | null>(null)

  // Count the 429 cooldown down to zero, then let the form submit again.
  useEffect(() => {
    if (retryAfter === null) return
    if (retryAfter <= 0) {
      setRetryAfter(null)
      return
    }
    const id = window.setTimeout(() => setRetryAfter((n) => (n === null ? null : n - 1)), 1000)
    return () => window.clearTimeout(id)
  }, [retryAfter])

  useEffect(() => {
    usernameRef.current?.focus()
  }, [])

  useEffect(() => {
    if (mfa || enrol) codeRef.current?.focus()
  }, [mfa, mfaMode, enrol])

  useEffect(() => {
    if (enrolSetup) enrolCodeRef.current?.focus()
  }, [enrolSetup])

  const state = location.state as LocationState | null
  const fromState = state?.from ? `${state.from.pathname}${state.from.search ?? ''}` : null

  // The nginx auth gate redirects to /login?router=<slug>&next=<original URI> when a
  // router vhost rejects an anonymous request. RequireAuth records the destination in
  // history state instead, so fall back to ?next= to keep the operator's original page.
  //
  // With ?router= present, `next` is a path on the ROUTER, not on this panel: applying it
  // here would 404 the panel and, worse, the resulting session cookie would still not be
  // valid over there. /__tg/launch is the handoff that mints a single-use ticket and sends
  // the browser to that router's own host, where the path actually means something.
  const params = new URLSearchParams(location.search)
  const routerSlug = params.get('router')
  const nextPath = safeNext(params.get('next'))
  const handoff =
    !fromState && routerSlug
      ? `/__tg/launch?router=${encodeURIComponent(routerSlug)}&next=${encodeURIComponent(nextPath ?? '/')}`
      : null
  const from = fromState ?? handoff ?? nextPath ?? '/hosts'

  // A /__tg/ path is a server endpoint, not an SPA route, so it needs a real navigation:
  // react-router would swap in the not-found page instead of ever reaching FastAPI.
  const leave = (dest: string) => {
    if (dest.startsWith('/__tg/')) window.location.assign(dest)
    else navigate(dest, { replace: true })
  }

  // Already signed in and bounced here by a router vhost: skip the form and complete the
  // handoff immediately, otherwise the operator has to sign in a second time for nothing.
  useEffect(() => {
    if (bootState === 'authenticated' && handoff) window.location.replace(handoff)
  }, [bootState, handoff])

  if (bootState === 'authenticated' && user) {
    if (handoff) return <p className="p-10 text-center text-xs text-muted">Opening your router…</p>
    return <Navigate to={from} replace />
  }

  /** Shared mapping of API failures onto the alerts/countdown; returns nothing. */
  const showFailure = (err: unknown, onExpired: () => void) => {
    if (err instanceof ApiError && err.status === 429) {
      setRetryAfter(err.retryAfter ?? DEFAULT_RETRY_AFTER)
      setError(null)
      return
    }
    if (err instanceof ApiError && err.code === 'mfa_expired') {
      onExpired()
      return
    }
    if (err instanceof ApiError && err.status === 401 && mfa) {
      // The server's mfa_failed / passkey_failed message is written to be shown as-is.
      setError(err.message || friendlyMessage(err))
      return
    }
    setError(friendlyMessage(err))
  }

  const resetToPasswordStep = () => {
    setMfa(null)
    setEnrol(null)
    setEnrolSetup(null)
    setEnrolPassword('')
    setEnrolCode('')
    setEnrolError(null)
    setCode('')
    setFieldError({})
    setPassword('')
  }

  const enrolFailure = (err: unknown) => {
    if (err instanceof ApiError && err.code === 'mfa_expired') {
      resetToPasswordStep()
      setError(EXPIRED_MESSAGE)
      return
    }
    if (err instanceof ApiError && err.status === 403 && err.code === 'invalid_credentials') {
      setEnrolError('Current password is not correct.')
      return
    }
    if (err instanceof ApiError && err.status === 429) {
      setRetryAfter(err.retryAfter ?? DEFAULT_RETRY_AFTER)
      setEnrolError(null)
      return
    }
    setEnrolError(friendlyMessage(err))
  }

  const startEnrol = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!enrol || submitting || retryAfter !== null) return
    if (!enrolPassword) {
      setEnrolError('Enter your current password.')
      return
    }
    setSubmitting(true)
    setEnrolError(null)
    try {
      const setup = await api.enrolTotpSetup(enrol.challenge_token, enrolPassword)
      setEnrolSetup(setup)
      setEnrolPassword('')
    } catch (err) {
      enrolFailure(err)
    } finally {
      setSubmitting(false)
    }
  }

  const completeEnrol = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!enrol || !enrolSetup || submitting || retryAfter !== null) return
    const trimmed = enrolCode.trim()
    if (!/^\d{6}$/.test(trimmed)) {
      setEnrolError('Enter the 6-digit code from your authenticator app.')
      return
    }
    setSubmitting(true)
    setEnrolError(null)
    try {
      const result = await api.enrolTotpEnable(enrol.challenge_token, trimmed)
      const session = await api.me()
      setEnrol(null)
      setEnrolSetup(null)
      setEnrolCode('')
      setEnrolRecoveryCodes(Array.isArray(result.recovery_codes) ? result.recovery_codes : [])
      setEnrolSession(session)
    } catch (err) {
      enrolFailure(err)
      setEnrolCode('')
    } finally {
      setSubmitting(false)
    }
  }

  const closeRecoveryCodes = () => {
    setEnrolRecoveryCodes(null)
    // The recovery codes are shown once; only then does the session continue to the usual
    // "keep this device signed in?" prompt.
    if (enrolSession) {
      const session = enrolSession
      setEnrolSession(null)
      setRememberPrompt({ dest: from, session })
    }
  }

  const finishSignIn = (session: Session, dest: string) => {
    setRememberPrompt(null)
    setRememberError(null)
    setSession(session)
    leave(dest)
  }

  const answerRemember = async (remember: boolean) => {
    if (!rememberPrompt || rememberSaving) return
    if (!remember) {
      finishSignIn(rememberPrompt.session, rememberPrompt.dest)
      return
    }
    setRememberSaving(true)
    setRememberError(null)
    try {
      const updated = await api.remember(true)
      finishSignIn(updated, rememberPrompt.dest)
    } catch (err) {
      setRememberError(friendlyMessage(err))
    } finally {
      setRememberSaving(false)
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (retryAfter !== null || submitting) return
    setError(null)
    setFieldError({})

    const nextFieldErrors: { username?: string; password?: string } = {}
    if (!username.trim()) nextFieldErrors.username = 'Enter your username.'
    if (!password) nextFieldErrors.password = 'Enter your password.'
    if (Object.keys(nextFieldErrors).length > 0) {
      setFieldError(nextFieldErrors)
      return
    }

    setSubmitting(true)
    try {
      const result = await api.login(username.trim(), password)
      setPassword('')
      if (isMfaRequired(result)) {
        setMfa(result)
        setMfaMode(initialMfaMode(result.methods))
        setCode('')
        return
      }
      if (isMfaEnrolRequired(result)) {
        // No second factor yet: the panel will not open a session until one is enrolled.
        setEnrol(result)
        setEnrolSetup(null)
        setEnrolPassword('')
        setEnrolCode('')
        setEnrolError(null)
        return
      }
      // `from` is history state recorded by RequireAuth or a same-origin path vetted by
      // safeNext(), so this navigation cannot leave the panel; a router handoff is a
      // same-origin /__tg/launch URL, which the server answers with a 303 to the router.
      setRememberPrompt({ dest: from, session: result })
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setRetryAfter(err.retryAfter ?? DEFAULT_RETRY_AFTER)
        setError(null)
      } else if (err instanceof ApiError && err.status === 401) {
        // Do not leak whether the username exists.
        setError('Wrong username or password.')
      } else {
        setError(friendlyMessage(err))
      }
      setPassword('')
    } finally {
      setSubmitting(false)
    }
  }

  const verifyCode = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!mfa || retryAfter !== null || submitting) return
    setError(null)
    setFieldError({})

    const trimmed = code.trim()
    if (mfaMode === 'totp' && !/^\d{6}$/.test(trimmed)) {
      setFieldError({ code: 'Enter the 6-digit code from your authenticator app.' })
      return
    }
    if (mfaMode === 'recovery' && trimmed.length === 0) {
      setFieldError({ code: 'Enter one of your recovery codes.' })
      return
    }

    setSubmitting(true)
    try {
      const session =
        mfaMode === 'totp'
          ? await api.mfaVerifyTotp(mfa.challenge_token, trimmed)
          : await api.mfaVerifyRecovery(mfa.challenge_token, trimmed)
      setRememberPrompt({ dest: from, session })
    } catch (err) {
      showFailure(err, () => {
        resetToPasswordStep()
        setError(EXPIRED_MESSAGE)
      })
      setCode('')
    } finally {
      setSubmitting(false)
    }
  }

  const verifyWithPasskey = async () => {
    if (!mfa || retryAfter !== null || submitting) return
    if (!passkeySupported) {
      setError(PASSKEY_UNSUPPORTED_MESSAGE)
      return
    }
    setError(null)
    setFieldError({})
    setSubmitting(true)
    try {
      const challenge = await api.mfaPasskeyOptions(mfa.challenge_token)
      const credential = await getPasskey(challenge.options)
      const session = await api.mfaPasskeyVerify(challenge.challenge_token || mfa.challenge_token, credential)
      setRememberPrompt({ dest: from, session })
    } catch (err) {
      showFailure(err, () => {
        resetToPasswordStep()
        setError(EXPIRED_MESSAGE)
      })
    } finally {
      setSubmitting(false)
    }
  }

  const signInWithPasskey = async () => {
    if (retryAfter !== null || submitting) return
    setError(null)
    setFieldError({})
    if (!passkeySupported) {
      setError(PASSKEY_UNSUPPORTED_MESSAGE)
      return
    }
    if (!username.trim()) {
      setFieldError({ username: 'Enter your username first.' })
      usernameRef.current?.focus()
      return
    }
    setSubmitting(true)
    try {
      const challenge = await api.passkeyOptions(username.trim())
      const credential = await getPasskey(challenge.options)
      const session = await api.passkeyVerify(challenge.challenge_token, credential)
      setRememberPrompt({ dest: from, session })
    } catch (err) {
      showFailure(err, () => {
        setError(EXPIRED_MESSAGE)
      })
    } finally {
      setSubmitting(false)
    }
  }

  const switchMode = (next: 'password' | 'passkey') => {
    if (next === mode) return
    setMode(next)
    setError(null)
    setFieldError({})
  }

  const offered = mfa?.methods ?? []
  const canTotp = offered.includes('totp')
  const canRecovery = offered.includes('recovery')
  const canPasskey = offered.includes('passkey')
  const canCode = canTotp || canRecovery
  const codeFormMode = mfaMode === 'recovery' ? 'recovery' : 'totp'

  return (
    <div className="relative flex min-h-full items-center justify-center overflow-hidden bg-bg px-4 py-10">
      <div className="relative w-full max-w-sm">
        <div className="mb-7 flex flex-col items-center text-center">
          <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg bg-accent-fill shadow-sm">
            <Icon name="activity" size={22} className="text-white" />
          </div>
          <h1 className="text-lg font-semibold tracking-tight text-text">TunnelGate</h1>
          <p className="mt-1 text-xs text-muted">Centralised LuCI access over SSH reverse tunnels</p>
        </div>

        <div className="tg-card p-5">
          {error ? (
            <InlineAlert tone="danger" className="mb-4">
              {error}
            </InlineAlert>
          ) : null}

          {handoff ? (
            <InlineAlert tone="info" className="mb-4">
              Sign in to open <strong>{routerSlug}</strong>. You are signing in here; the
              router gets its own short-lived session and never sees this cookie.
            </InlineAlert>
          ) : null}

          {retryAfter !== null ? (
            <InlineAlert tone="warning" title="Too many sign-in attempts" className="mb-4">
              For security, this address is temporarily locked. Try again in{' '}
              <strong className="tabular-nums text-warning">{retryAfter}s</strong>.
            </InlineAlert>
          ) : null}

          {enrol ? (
            enrolSetup ? (
              <form onSubmit={completeEnrol} noValidate>
                <div className="mb-3 flex items-start gap-2">
                  <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-accent/35 bg-accent/10 text-accent">
                    <Icon name="shield" size={14} />
                  </div>
                  <div className="min-w-0">
                    <h2 className="text-xs font-medium text-text">Set up two-factor authentication</h2>
                    <p className="mt-0.5 text-2xs leading-relaxed text-muted">
                      Signing in requires a second factor. Add TunnelGate to an authenticator app on
                      your device, then enter the code it shows.
                    </p>
                  </div>
                </div>

                {enrolError ? (
                  <InlineAlert tone="danger" className="mb-3">
                    {enrolError}
                  </InlineAlert>
                ) : null}

                <div className="space-y-3">
                  <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
                    {enrolSetup.qr_svg ? (
                      <img
                        src={enrolSetup.qr_svg}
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
                            {enrolSetup.secret}
                          </code>
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            icon="copy"
                            onClick={() => {
                              void copyText(enrolSetup.secret).then((ok) => {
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
                    ref={enrolCodeRef}
                    label="Authenticator code"
                    name="enrol_totp_code"
                    markOptional={false}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    autoCapitalize="none"
                    spellCheck={false}
                    required
                    placeholder="000000"
                    maxLength={6}
                    value={enrolCode}
                    onChange={(e) => setEnrolCode(e.target.value.replace(/\D/gu, '').slice(0, 6))}
                    disabled={submitting || retryAfter !== null}
                    hint="Six digits from your authenticator app."
                  />
                </div>

                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  className="mt-4 w-full justify-center"
                  loading={submitting}
                  disabled={retryAfter !== null}
                >
                  {submitting ? 'Verifying…' : 'Enable two-factor and sign in'}
                </Button>

                <button
                  type="button"
                  className="mt-3 w-full text-center text-2xs text-muted underline-offset-2 hover:text-text hover:underline"
                  onClick={() => {
                    resetToPasswordStep()
                    setError(null)
                  }}
                  disabled={submitting}
                >
                  Use a different account
                </button>
              </form>
            ) : (
              <form onSubmit={startEnrol} noValidate>
                <div className="mb-3 flex items-start gap-2">
                  <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-accent/35 bg-accent/10 text-accent">
                    <Icon name="shield" size={14} />
                  </div>
                  <div className="min-w-0">
                    <h2 className="text-xs font-medium text-text">Two-factor authentication is required</h2>
                    <p className="mt-0.5 text-2xs leading-relaxed text-muted">
                      This account has no second factor yet. Set one up now to finish signing in.
                    </p>
                  </div>
                </div>

                {enrolError ? (
                  <InlineAlert tone="danger" className="mb-3">
                    {enrolError}
                  </InlineAlert>
                ) : null}

                <TextField
                  label="Current password"
                  name="enrol_password"
                  type="password"
                  autoComplete="current-password"
                  markOptional={false}
                  required
                  value={enrolPassword}
                  onChange={(e) => setEnrolPassword(e.target.value)}
                  disabled={submitting}
                  hint="Confirm it is you before creating a second factor."
                />

                <Button
                  type="submit"
                  variant="primary"
                  size="lg"
                  className="mt-4 w-full justify-center"
                  loading={submitting}
                  disabled={retryAfter !== null}
                >
                  {submitting ? 'Checking…' : 'Set up an authenticator app'}
                </Button>

                <button
                  type="button"
                  className="mt-3 w-full text-center text-2xs text-muted underline-offset-2 hover:text-text hover:underline"
                  onClick={() => {
                    resetToPasswordStep()
                    setError(null)
                  }}
                  disabled={submitting}
                >
                  Use a different account
                </button>
              </form>
            )
          ) : mfa ? (
            <form onSubmit={verifyCode} noValidate>
              <div className="mb-3 flex items-start gap-2">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded border border-accent/35 bg-accent/10 text-accent">
                  <Icon name="shield" size={14} />
                </div>
                <div className="min-w-0">
                  <h2 className="text-xs font-medium text-text">Two-factor verification</h2>
                  <p className="mt-0.5 text-2xs leading-relaxed text-muted">
                    Signed in as <span className="font-medium text-text">{username.trim()}</span>. Confirm
                    it is you to finish signing in.
                  </p>
                </div>
              </div>

              {canTotp && mfaMode === 'totp' ? (
                <div className="space-y-3">
                  <TextField
                    ref={codeRef}
                    label="Authenticator code"
                    name="totp_code"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    autoCapitalize="none"
                    spellCheck={false}
                    required
                    placeholder="000000"
                    maxLength={6}
                    value={code}
                    error={fieldError.code}
                    onChange={(e) => setCode(e.target.value.replace(/\D/gu, '').slice(0, 6))}
                    disabled={submitting || retryAfter !== null}
                    hint="Six digits from your authenticator app."
                  />
                </div>
              ) : null}

              {canRecovery && (!canTotp || codeFormMode === 'recovery') ? (
                <div className="space-y-3">
                  <TextField
                    ref={mfaMode === 'recovery' ? codeRef : undefined}
                    label="Recovery code"
                    name="recovery_code"
                    autoComplete="one-time-code"
                    autoCapitalize="characters"
                    spellCheck={false}
                    required
                    value={code}
                    error={fieldError.code}
                    onChange={(e) => setCode(e.target.value)}
                    disabled={submitting || retryAfter !== null}
                    hint="One of the single-use codes you saved when setting up two-factor authentication."
                  />
                </div>
              ) : null}

              {canCode ? (
                <>
                  <Button
                    type="submit"
                    variant={canPasskey ? 'secondary' : 'primary'}
                    size="lg"
                    className="mt-4 w-full justify-center"
                    loading={submitting}
                    disabled={retryAfter !== null}
                  >
                    {submitting ? 'Verifying…' : 'Verify and sign in'}
                  </Button>

                  {canTotp && canRecovery ? (
                <button
                  type="button"
                  className="mt-3 w-full text-center text-2xs text-muted underline-offset-2 hover:text-text hover:underline"
                  onClick={() => {
                    setMfaMode(codeFormMode === 'totp' ? 'recovery' : 'totp')
                    setCode('')
                    setFieldError({})
                    setError(null)
                  }}
                >
                  {codeFormMode === 'totp' ? 'Use a recovery code instead' : 'Use your authenticator app instead'}
                </button>
                  ) : null}
                </>
              ) : null}

              {canPasskey ? (
                <>
                  <div className="my-4 flex items-center gap-3">
                    <span className="h-px flex-1 bg-border" />
                    <span className="text-2xs uppercase tracking-wide text-faint">or</span>
                    <span className="h-px flex-1 bg-border" />
                  </div>
                  {!passkeySupported ? (
                    <InlineAlert tone="warning" className="mb-3">
                      {PASSKEY_UNSUPPORTED_MESSAGE}
                    </InlineAlert>
                  ) : null}
                  <Button
                    type="button"
                    variant="primary"
                    size="lg"
                    icon="key"
                    className="w-full justify-center"
                    loading={submitting}
                    disabled={retryAfter !== null || !passkeySupported}
                    onClick={() => void verifyWithPasskey()}
                  >
                    Sign in with a passkey
                  </Button>
                </>
              ) : null}

              <button
                type="button"
                className="mt-3 w-full text-center text-2xs text-muted underline-offset-2 hover:text-text hover:underline"
                onClick={() => {
                  resetToPasswordStep()
                  setError(null)
                }}
                disabled={submitting}
              >
                Use a different account
              </button>
            </form>
          ) : (
            <>
              <div className="mb-4 flex rounded border border-border bg-surface-2 p-0.5" role="tablist" aria-label="Sign-in method">
                {(['password', 'passkey'] as const).map((m) => (
                  <button
                    key={m}
                    type="button"
                    role="tab"
                    aria-selected={mode === m}
                    onClick={() => switchMode(m)}
                    disabled={submitting}
                    className={
                      mode === m
                        ? 'flex flex-1 items-center justify-center gap-1.5 rounded-sm bg-surface px-2 py-1.5 text-2xs font-medium text-text shadow-sm'
                        : 'flex flex-1 items-center justify-center gap-1.5 rounded-sm px-2 py-1.5 text-2xs font-medium text-muted transition-colors hover:text-text'
                    }
                  >
                    <Icon name={m === 'password' ? 'user' : 'key'} size={12} />
                    {m === 'password' ? 'Password' : 'Sign in with a passkey'}
                  </button>
                ))}
              </div>

              {mode === 'passkey' ? (
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    void signInWithPasskey()
                  }}
                  noValidate
                >
                  {!passkeySupported ? (
                    <InlineAlert tone="warning" title="Passkeys are not available here" className="mb-4">
                      Passkeys require HTTPS (or localhost) and a modern browser. Use your password
                      on this device, or open the panel over a secure connection.
                    </InlineAlert>
                  ) : (
                    <p className="mb-3 text-2xs leading-relaxed text-muted">
                      No password needed. Enter your username, then approve the prompt with your
                      device&apos;s passkey (Touch ID, Windows Hello, a security key or your phone).
                    </p>
                  )}

                  <div className="space-y-3.5">
                    <TextField
                      ref={usernameRef}
                      label="Username"
                      name="username"
                      autoComplete="username webauthn"
                      autoCapitalize="none"
                      spellCheck={false}
                      required
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      error={fieldError.username}
                      disabled={submitting}
                    />
                  </div>

                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    icon="key"
                    className="mt-5 w-full justify-center"
                    loading={submitting}
                    disabled={retryAfter !== null || !passkeySupported}
                  >
                    {submitting ? 'Waiting for passkey…' : 'Sign in with a passkey'}
                  </Button>
                </form>
              ) : (
                <form onSubmit={submit} noValidate>
                  <div className="space-y-3.5">
                    <TextField
                      ref={usernameRef}
                      label="Username"
                      name="username"
                      autoComplete="username"
                      autoCapitalize="none"
                      spellCheck={false}
                      required
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      error={fieldError.username}
                      disabled={submitting}
                    />

                    <div>
                      <div className="relative">
                        <TextField
                          label="Password"
                          name="password"
                          type={showPassword ? 'text' : 'password'}
                          autoComplete="current-password"
                          required
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          error={fieldError.password}
                          disabled={submitting}
                          className="[&_input]:pr-9"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((v) => !v)}
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                          aria-pressed={showPassword}
                          className="absolute right-2 top-[30px] rounded p-1 text-muted transition-colors hover:text-text"
                        >
                          <Icon name={showPassword ? 'eye-off' : 'eye'} size={14} />
                        </button>
                      </div>
                    </div>
                  </div>

                  <Button
                    type="submit"
                    variant="primary"
                    size="lg"
                    className="mt-5 w-full justify-center"
                    loading={submitting}
                    disabled={retryAfter !== null}
                  >
                    {submitting ? 'Signing in…' : 'Sign in'}
                  </Button>
                </form>
              )}
            </>
          )}
        </div>

        <p className="mt-5 text-center text-2xs leading-relaxed text-faint">
          Access is logged. Session cookies are HttpOnly and CSRF-protected.
        </p>
      </div>

      <Modal
        open={rememberPrompt !== null}
        onClose={() => void answerRemember(false)}
        title="Keep this device signed in?"
        description={
          rememberPrompt
            ? `Stay signed in on this device for ${Math.max(
                1,
                Math.round((rememberPrompt.session.remember_ttl_minutes ?? 14400) / 1440),
              )} days?`
            : ''
        }
        size="sm"
        dismissOnBackdrop={false}
        footer={
          <>
            <Button onClick={() => void answerRemember(false)} disabled={rememberSaving}>
              No, just this session
            </Button>
            <Button
              variant="primary"
              onClick={() => void answerRemember(true)}
              loading={rememberSaving}
              data-autofocus
            >
              Yes, keep me signed in
            </Button>
          </>
        }
      >
        {rememberError ? (
          <InlineAlert tone="danger" className="mb-2">
            {rememberError}
          </InlineAlert>
        ) : null}
        <p className="text-2xs leading-relaxed text-muted">
          Keeping this device signed in remembers you here for the longer period. Only do this on
          a device you trust and that only you use. You can always sign out from the menu, which
          ends the session on this device.
        </p>
      </Modal>

      <Modal
        open={enrolRecoveryCodes !== null}
        onClose={closeRecoveryCodes}
        title="Save your recovery codes"
        description="These codes are shown once. Each one signs you in if you lose your authenticator."
        size="sm"
        dismissOnBackdrop={false}
        footer={
          <Button variant="primary" onClick={closeRecoveryCodes} data-autofocus>
            I have saved them
          </Button>
        }
      >
        {enrolRecoveryCodes ? (
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-1.5 rounded border border-border bg-surface-2 p-2.5 font-mono text-2xs text-text">
              {enrolRecoveryCodes.map((c) => (
                <span key={c} className="tabular-nums">
                  {c}
                </span>
              ))}
            </div>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              icon="copy"
              onClick={() => {
                void copyText(enrolRecoveryCodes.join('\n')).then((ok) => {
                  if (ok) toast.success('Recovery codes copied.')
                  else toast.error('Could not copy. Select the codes and copy them manually.')
                })
              }}
            >
              Copy all
            </Button>
            <p className="text-2xs leading-relaxed text-muted">
              Store them offline and separately from this device. You can generate new ones from
              Settings after signing in.
            </p>
          </div>
        ) : null}
      </Modal>
    </div>
  )
}
