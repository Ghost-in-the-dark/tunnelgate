import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { api, clearSession, friendlyMessage } from '../lib/api'
import { useAuth, useLocalStorage } from '../lib/hooks'
import { cn } from '../lib/cn'
import { Icon } from './Icon'
import type { IconName } from './Icon'
import { Button } from './Button'
import { useToast } from './Toast'
import { UpdateNotice } from './UpdateNotice'
import { openExternal, unopenableReason } from '../lib/external'

interface NavEntry {
  to: string
  label: string
  icon: IconName
  /** Only admins see Settings (it holds the user list). */
  adminOnly?: boolean
}

const NAV_GROUPS: { label: string; items: NavEntry[] }[] = [
  {
    label: 'Overview',
    items: [{ to: '/hosts', label: 'Hosts', icon: 'hosts' }],
  },
  {
    label: 'Operations',
    items: [
      { to: '/automations', label: 'Automations', icon: 'automations' },
      { to: '/access', label: 'Access', icon: 'access' },
      { to: '/audit', label: 'Audit', icon: 'audit' },
    ],
  },
  {
    label: 'System',
    items: [{ to: '/settings', label: 'Settings', icon: 'settings', adminOnly: true }],
  },
]

export function AppShell() {
  const { user } = useAuth()
  const navigate = useNavigate()
  const toast = useToast()
  const [userMenu, setUserMenu] = useState(false)
  const menuRef = useRef<HTMLDivElement>(null)
  const accountBtnRef = useRef<HTMLButtonElement>(null)
  const accountMenuRef = useRef<HTMLDivElement>(null)
  const [accountPos, setAccountPos] = useState<{ top: number; left: number } | null>(null)
  const [dismissedUpdate, setDismissedUpdate] = useLocalStorage<string | null>(
    'tg.updateNotice.version',
    null,
  )
  const updateQuery = useQuery({
    queryKey: ['update'],
    queryFn: ({ signal }) => api.updateStatus(signal),
    // Six-hour server cache: poll a few times an hour at most, and never on a 401.
    refetchInterval: 15 * 60_000,
    retry: false,
  })
  const openRelease = () => {
    const url = updateQuery.data?.release_url
    if (!url) return
    const problem = unopenableReason(url)
    if (problem) {
      toast.error(problem)
      return
    }
    const opened = openExternal(url)
    if (!opened.ok) toast.error(opened.reason)
  }

  useEffect(() => {
    if (!userMenu) return
    const close = (e: MouseEvent) => {
      const target = e.target as Node
      if (!menuRef.current?.contains(target) && !accountMenuRef.current?.contains(target)) {
        setUserMenu(false)
      }
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setUserMenu(false)
    }
    document.addEventListener('mousedown', close)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('keydown', onKey)
    }
  }, [userMenu])

  // The account menu is portalled out of the sidebar: the rail scrolls, so an
  // absolutely positioned child would be clipped at its edge.
  const placeAccountMenu = () => {
    const btn = accountBtnRef.current
    const list = accountMenuRef.current
    if (!btn || !list) return
    const b = btn.getBoundingClientRect()
    const l = list.getBoundingClientRect()
    const gap = 8
    const mobile = window.matchMedia('(max-width: 767px)').matches
    // The account button is at the bottom edge on both layouts, so the menu
    // always opens upward; on mobile it is right-aligned to the trigger.
    // Below md the rail collapses to a bottom bar (Tailwind's md breakpoint).
    const left = mobile
      ? Math.max(gap, Math.min(b.right - l.width, window.innerWidth - l.width - gap))
      : Math.max(gap, Math.min(b.left, window.innerWidth - l.width - gap))
    const top = Math.max(gap, b.top - l.height - gap)
    setAccountPos({ top, left })
  }
  useLayoutEffect(() => {
    if (!userMenu) return
    placeAccountMenu()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userMenu])
  useEffect(() => {
    if (!userMenu) return
    const onScroll = () => placeAccountMenu()
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onScroll)
    return () => {
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onScroll)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userMenu])

  const logout = async () => {
    try {
      await api.logout()
    } catch (err) {
      // A failed logout must still clear local state - otherwise the UI lies.
      toast.error(friendlyMessage(err))
    } finally {
      clearSession()
      navigate('/login', { replace: true })
    }
  }

  const visibleGroups = NAV_GROUPS.map((g) => ({
    label: g.label,
    items: g.items.filter((n) => !n.adminOnly || user?.role === 'admin'),
  })).filter((g) => g.items.length > 0)

  return (
    <div className="relative flex h-dvh min-h-0 overflow-hidden bg-bg max-md:pb-14">
      <a href="#main" className="tg-skip-link">
        Skip to content
      </a>

      {/* ---------------------------------------------------------- sidebar */}
      <nav
        aria-label="Primary"
        className={cn(
          'relative z-20 flex shrink-0 flex-col gap-0.5 overflow-y-auto overflow-x-hidden border-r border-border/80 bg-surface/60 py-3',
          'w-52 px-2.5 max-md:w-auto max-md:px-2',
          'max-md:fixed max-md:inset-x-0 max-md:bottom-0 max-md:z-40 max-md:h-14 max-md:w-auto max-md:flex-row max-md:items-center max-md:justify-around max-md:gap-0 max-md:overflow-hidden max-md:border-r-0 max-md:border-t max-md:bg-surface/95 max-md:px-2 max-md:py-0',
        )}
      >
        <div className="mb-4 flex items-center gap-2.5 px-1 max-md:hidden">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-accent-fill shadow-sm">
            <Icon name="activity" size={18} className="text-white" />
          </div>
          <div className="min-w-0">
            <div className="truncate text-sm font-semibold text-text">TunnelGate</div>
            <div className="truncate text-3xs uppercase tracking-wider text-faint">Control panel</div>
          </div>
        </div>

        {visibleGroups.map((group) => (
          <div key={group.label} className="flex w-full flex-col gap-0.5 max-md:w-auto max-md:flex-row max-md:items-center max-md:gap-1">
            <h3 className="px-2 pb-1 pt-3 text-3xs font-semibold uppercase tracking-wider text-faint max-md:hidden">
              {group.label}
            </h3>
            {group.items.map((entry) => (
              <NavLink
                key={entry.to}
                to={entry.to}
                title={entry.label}
                aria-label={entry.label}
                className={({ isActive }) =>
                  cn(
                    'relative flex h-9 items-center gap-2.5 rounded-lg px-2.5 text-sm font-medium transition-colors',
                    'max-md:h-11 max-md:w-11 max-md:justify-center max-md:px-0',
                    isActive
                      ? 'bg-accent-fill text-white shadow-sm'
                      : 'text-muted hover:bg-surface-2 hover:text-text',
                  )
                }
              >
                <Icon name={entry.icon} size={17} className="shrink-0" />
                <span className="truncate max-md:hidden">{entry.label}</span>
              </NavLink>
            ))}
          </div>
        ))}

        <div className="mt-auto pt-3 max-md:ml-auto max-md:mt-0 max-md:pt-0" ref={menuRef}>
          <button
            ref={accountBtnRef}
            type="button"
            onClick={() => setUserMenu((v) => !v)}
            aria-haspopup="menu"
            aria-expanded={userMenu}
            aria-controls={userMenu ? 'account-menu' : undefined}
            aria-label={`Account menu for ${user?.username ?? 'user'}`}
            className="flex w-full items-center gap-2 rounded-lg border border-border bg-surface-2 p-2 text-left transition-colors hover:border-border-strong max-md:w-auto max-md:flex-col max-md:justify-center max-md:border-0 max-md:bg-transparent max-md:p-0"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-full border border-border-strong bg-surface-3 text-xs font-semibold uppercase text-text max-md:h-10 max-md:w-10">
              {(user?.display_name ?? user?.username ?? '?').slice(0, 2)}
            </span>
            <span className="min-w-0 flex-1 max-md:hidden">
              <span className="block truncate text-xs font-medium text-text">
                {user?.display_name ?? user?.username}
              </span>
              <span className="block truncate text-2xs text-muted">{user?.username}</span>
            </span>
            <Icon name="more" size={14} className="shrink-0 text-faint max-md:hidden" />
          </button>
        </div>

        {userMenu
          ? createPortal(
            <div
              ref={accountMenuRef}
              id="account-menu"
              role="menu"
              aria-label="Account"
              style={accountPos ? { top: accountPos.top, left: accountPos.left } : undefined}
              className={cn(
                'fixed z-50 w-56 animate-pop-in rounded-lg border border-border bg-surface p-1 shadow-pop',
                accountPos ? '' : 'invisible',
              )}
            >
              <div className="border-b border-border px-2 py-2">
                <div className="truncate text-xs font-medium text-text">
                  {user?.display_name ?? user?.username}
                </div>
                <div className="mt-0.5 flex items-center gap-1.5 text-2xs text-muted">
                  <Icon name="shield" size={10} />
                  <span className="capitalize">{user?.role}</span>
                  <span aria-hidden="true">·</span>
                  <span className="truncate">{user?.username}</span>
                </div>
              </div>
              <button
                type="button"
                role="menuitem"
                onClick={() => {
                  setUserMenu(false)
                  navigate('/settings')
                }}
                className="mt-1 flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-xs text-text hover:bg-surface-2"
              >
                <Icon name="user" size={13} />
                Account settings
              </button>
              <button
                type="button"
                role="menuitem"
                onClick={logout}
                className="flex w-full items-center gap-2 rounded-sm px-2 py-1.5 text-xs text-danger hover:bg-danger/10"
              >
                <Icon name="logout" size={13} />
                Sign out
              </button>
            </div>,
            document.body,
          )
          : null}
      </nav>

      {/* ---------------------------------------------------------- content */}
      <main id="main" className="relative flex min-w-0 flex-1 flex-col">
        {updateQuery.data ? (
          <UpdateNotice
            status={updateQuery.data}
            dismissedVersion={dismissedUpdate}
            onDismiss={() => setDismissedUpdate(updateQuery.data?.latest_version ?? null)}
            onOpen={openRelease}
          />
        ) : null}
        <Outlet />
      </main>
    </div>
  )
}
/**
 * Top bar shared by every panel screen: a real global search that jumps to /hosts
 * (the only searchable collection today) plus the live fleet counters.
 */
export function TopBar({
  search,
  onSearchChange,
  placeholder = 'Search hosts, groups, IPs…',
  children,
}: {
  search?: string
  onSearchChange?: (v: string) => void
  placeholder?: string
  children?: React.ReactNode
}) {
  const inputRef = useRef<HTMLInputElement>(null)

  // "/" focuses search, the way every infra console does it.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      const typing =
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement ||
        target?.isContentEditable === true
      if (e.key === '/' && !typing && onSearchChange) {
        e.preventDefault()
        inputRef.current?.focus()
      }
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onSearchChange])

  return (
    <header className="z-10 flex h-12 shrink-0 items-center gap-2 border-b border-border/80 bg-surface/50 px-2 md:h-14 md:gap-4 md:px-4">
      <div className="relative min-w-0 max-w-md flex-1">
        <Icon
          name="search"
          size={15}
          className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-faint"
        />
        <input
          ref={inputRef}
          name="q"
          type="search"
          value={search ?? ''}
          onChange={(e) => onSearchChange?.(e.target.value)}
          placeholder={placeholder}
          aria-label="Search"
          className="h-9 w-full rounded-lg border border-border bg-surface-2 pl-8 pr-8 text-sm text-text placeholder:text-faint transition-colors hover:border-border-strong focus:border-accent focus:outline-none focus-visible:outline-none"
        />
        <span className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 sm:block">
          <kbd className="tg-kbd">/</kbd>
        </span>
      </div>
      <div className="ml-auto flex shrink-0 items-center gap-2 md:gap-4">{children}</div>
    </header>
  )
}

/** Fleet counters in the top bar, fed by the router list envelope. */
export function FleetCounters({
  online,
  offline,
  pending,
}: {
  online: number
  offline: number
  pending: number
}) {
  const { data: stats } = useQuery({
    queryKey: ['stats'],
    queryFn: ({ signal }) => api.stats(signal),
    refetchInterval: 10_000,
  })
  const consoleActive = stats?.console_sessions_active ?? 0

  return (
    <div className="flex items-center gap-2 text-2xs" aria-live="off">
      <Counter label="Online" value={online} dot="bg-success" />
      <Counter label="Offline" value={offline} dot="bg-danger" />
      <Counter label="Pending" value={pending} dot="bg-warning" />
      {consoleActive > 0 ? (
        <span
          className="flex items-center gap-1.5 rounded-full border border-accent/30 bg-accent/10 px-2 py-0.5 text-accent"
          title="Interactive console sessions currently open on the panel"
        >
          <Icon name="terminal" size={11} />
          {consoleActive} console
        </span>
      ) : null}
    </div>
  )
}

function Counter({ label, value, dot }: { label: string; value: number; dot: string }) {
  return (
    <span
      className="flex items-center gap-1.5 rounded-full border border-border/70 bg-surface-2 px-2 py-1"
      title={`${value} ${label.toLowerCase()} routers`}
    >
      <span className={cn('h-1.5 w-1.5 rounded-full', dot)} aria-hidden="true" />
      <span className="sr-only">{label}:</span>
      <span className="font-semibold tabular-nums text-text">{value}</span>
      <span className="hidden text-muted lg:inline">{label}</span>
    </span>
  )
}

/** Placeholder screen for rail entries that are out of scope for this build. */
export function ComingSoon({ title, description }: { title: string; description: string }) {
  return (
    <div className="flex h-full flex-col">
      <TopBar search="" onSearchChange={undefined} placeholder="Search…">
        <span className="text-2xs uppercase tracking-wide text-muted">planned</span>
      </TopBar>
      <div className="flex flex-1 items-center justify-center p-8">
        <div className="max-w-md text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-lg border border-border bg-surface-2 text-muted">
            <Icon name="activity" size={22} />
          </div>
          <h1 className="text-base font-semibold">{title}</h1>
          <p className="mt-2 text-xs leading-relaxed text-muted">{description}</p>
          <Button className="mt-5" variant="secondary" icon="hosts" onClick={() => (window.location.href = '/hosts')}>
            Back to hosts
          </Button>
        </div>
      </div>
    </div>
  )
}
