import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, friendlyMessage } from '../lib/api'
import { relativeTime } from '../lib/format'
import type { FailedLoginsSummary } from '../lib/types'
import { Badge } from './Badge'
import { Icon } from './Icon'
import { InlineAlert, Skeleton } from './States'

/** Window choices offered on the card, in hours. */
const WINDOWS: { value: number; label: string }[] = [
  { value: 1, label: 'Last hour' },
  { value: 24, label: 'Last 24 hours' },
  { value: 168, label: 'Last 7 days' },
]

function totalLabel(summary: FailedLoginsSummary): string {
  return summary.total === 1 ? '1 refused sign-in' : `${summary.total} refused sign-ins`
}

/**
 * Set of failed sign-ins in a window. The panel already records every refused password,
 * MFA and PIN attempt as `auth.*_failed`; this card is the only place that groups them, so a
 * brute-force attempt is visible without paging the audit stream row by row.
 */
export function FailedLoginsCard() {
  const [windowHours, setWindowHours] = useState(24)
  const { data, isLoading, error } = useQuery({
    queryKey: ['failed-logins', windowHours],
    queryFn: ({ signal }) => api.failedLogins(windowHours, signal),
    refetchInterval: 15_000,
  })

  const summary = data

  return (
    <section className="tg-card mx-4 mt-4 overflow-hidden" aria-label="Failed sign-ins">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-3.5 py-2.5">
        <div className="flex items-center gap-2">
          <Icon name="shield" size={14} className="text-muted" />
          <h2 className="text-xs font-medium text-text">Failed sign-ins</h2>
          {summary ? <Badge tone={summary.total > 0 ? 'warning' : 'neutral'}>{totalLabel(summary)}</Badge> : null}
        </div>
        <div className="flex items-center gap-2">
          {summary ? (
            <span className="text-3xs text-faint">since {relativeTime(summary.since)}</span>
          ) : null}
          <select
            aria-label="Failed sign-in window"
            value={windowHours}
            onChange={(e) => setWindowHours(Number(e.target.value))}
            className="tg-input h-7 w-auto py-0 pr-7 text-xs"
          >
            {WINDOWS.map((w) => (
              <option key={w.value} value={w.value}>
                {w.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      {error ? (
        <InlineAlert tone="danger" title="Could not load failed sign-ins" className="m-3.5">
          {friendlyMessage(error)}
        </InlineAlert>
      ) : isLoading || !summary ? (
        <div className="space-y-2 p-3.5" aria-busy="true">
          <Skeleton className="h-4 w-48" />
          <Skeleton className="h-4 w-72" />
          <Skeleton className="h-4 w-60" />
        </div>
      ) : summary.total === 0 ? (
        <p className="px-3.5 py-3 text-xs text-muted">
          No refused sign-ins in the selected window.
        </p>
      ) : (
        <div className="space-y-3 p-3.5">
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Metric label="Total" value={summary.total} tone="warning" />
            <Metric label="Password" value={summary.login_failed} />
            <Metric label="MFA" value={summary.mfa_failed} />
            <Metric label="PIN" value={summary.pin_failed} />
          </div>
          <div className="grid gap-3 lg:grid-cols-2">
            <div>
              <h3 className="mb-1 text-2xs font-medium uppercase tracking-wide text-muted">
                Top source IPs
              </h3>
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-2xs uppercase tracking-wide text-faint">
                    <th scope="col" className="py-1 pr-2 font-medium">
                      Source IP
                    </th>
                    <th scope="col" className="py-1 pr-2 font-medium">
                      Attempts
                    </th>
                    <th scope="col" className="py-1 pr-2 font-medium">
                      Usernames
                    </th>
                    <th scope="col" className="py-1 font-medium">
                      Last seen
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {summary.top_ips.slice(0, 5).map((row) => (
                    <tr key={row.ip ?? 'unknown'} className="border-b border-border/60 last:border-0">
                      <td className="py-1 pr-2 font-mono text-2xs text-text">{row.ip ?? 'unknown'}</td>
                      <td className="py-1 pr-2 tabular-nums text-text">{row.attempts}</td>
                      <td className="py-1 pr-2 tabular-nums text-muted">{row.usernames}</td>
                      <td className="py-1 text-2xs text-muted">{relativeTime(row.last_seen)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {summary.unique_usernames > 0 ? (
                <p className="mt-1 text-3xs text-faint">
                  {summary.unique_usernames} {summary.unique_usernames === 1 ? 'username' : 'usernames'} targeted ·{' '}
                  {summary.unique_ips} source {summary.unique_ips === 1 ? 'IP' : 'IPs'}
                </p>
              ) : null}
            </div>
            <div>
              <h3 className="mb-1 text-2xs font-medium uppercase tracking-wide text-muted">
                Recent attempts
              </h3>
              <ul className="space-y-1">
                {summary.recent.map((row) => (
                  <li key={row.id} className="flex items-center gap-1.5 text-2xs text-muted">
                    <span className="w-[66px] shrink-0 text-faint">{relativeTime(row.ts)}</span>
                    <span className="truncate font-mono text-text">{row.ip ?? 'unknown'}</span>
                    <span className="truncate">{row.actor_username ?? '—'}</span>
                    <Badge tone="neutral">{row.reason ?? 'unknown'}</Badge>
                  </li>
                ))}
              </ul>
            </div>
          </div>
          <p className="text-3xs text-faint">
            Passwords are never recorded. Open the audit stream below for the full rows, or lower the window to see a burst.
          </p>
        </div>
      )}
    </section>
  )
}

function Metric({ label, value, tone }: { label: string; value: number; tone?: 'warning' }) {
  return (
    <div className="rounded border border-border bg-surface-2/60 px-2.5 py-2">
      <div className="text-2xs uppercase tracking-wide text-muted">{label}</div>
      <div className={tone === 'warning' ? 'text-lg font-semibold tabular-nums text-warning' : 'text-lg font-semibold tabular-nums text-text'}>
        {value}
      </div>
    </div>
  )
}
