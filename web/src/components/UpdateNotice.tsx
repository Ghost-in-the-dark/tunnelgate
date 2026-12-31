import { Button } from './Button'
import { Icon } from './Icon'
import { versionTag } from '../lib/format'
import type { UpdateStatus } from '../lib/types'

/**
 * Banner shown in the shell while a newer release exists. Dismissal is remembered per version
 * in localStorage, so a new release brings the notice back instead of being silently hidden.
 */
export function UpdateNotice({
  status,
  dismissedVersion,
  onDismiss,
  onOpen,
}: {
  status: UpdateStatus
  dismissedVersion: string | null
  onDismiss: () => void
  onOpen: () => void
}) {
  if (!status.available || !status.latest_version) return null
  if (dismissedVersion === status.latest_version) return null

  return (
    <div
      role="status"
      className="flex items-center gap-2 border-b border-accent/35 bg-accent/[0.07] px-3 py-2 text-xs text-accent md:px-4"
    >
      <Icon name="alert" size={13} />
      <span className="min-w-0 flex-1">
        TunnelGate <span className="font-mono">{versionTag(status.latest_version)}</span> is available
        <span className="hidden text-accent/70 sm:inline"> (you are running {versionTag(status.current_version)})</span>
      </span>
      <Button variant="secondary" size="sm" onClick={onOpen}>
        Release notes
      </Button>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss update notice"
        className="rounded-sm p-1 text-accent/70 transition-colors hover:bg-accent/10 hover:text-accent"
      >
        <Icon name="x" size={13} />
      </button>
    </div>
  )
}
