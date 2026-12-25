import type { PointerEvent } from 'react'
import { cn } from '../lib/cn'
import {
  ARROW_KEYS,
  CONTROL_KEYS,
  EXTRA_KEYS,
  MODIFIER_KEYS,
  SYMBOL_KEYS,
  type ActiveModifiers,
  type KeySpec,
} from '../lib/consoleKeys'

/**
 * On-screen keys for a touch keyboard, which has no Ctrl, Alt, Esc, Tab or arrows.
 * Buttons never take focus (mousedown is prevented) so the soft keyboard stays up and
 * the terminal keeps receiving typed characters; a tap sends the same bytes xterm
 * would send, honouring the sticky Ctrl/Alt modifiers.
 */
export function ConsoleKeyBar({
  mods,
  onToggle,
  onKey,
  disabled = false,
}: {
  mods: ActiveModifiers
  onToggle: (which: 'ctrl' | 'alt') => void
  onKey: (spec: KeySpec) => void
  disabled?: boolean
}) {
  const stopFocusLoss = (e: PointerEvent<HTMLButtonElement>) => {
    // Keeping focus on the terminal textarea keeps the phone keyboard open.
    e.preventDefault()
  }

  const renderKey = (spec: KeySpec) => {
    const active = spec.modifier !== undefined && mods[spec.modifier]
    return (
      <button
        key={spec.id}
        type="button"
        disabled={disabled}
        aria-label={spec.ariaLabel ?? spec.label}
        aria-pressed={spec.modifier !== undefined ? active : undefined}
        onPointerDown={stopFocusLoss}
        onMouseDown={(e) => e.preventDefault()}
        onClick={() => {
          if (spec.modifier !== undefined) onToggle(spec.modifier)
          else onKey(spec)
        }}
        className={cn(
          'inline-flex h-11 min-w-9 shrink-0 touch-manipulation select-none items-center justify-center',
          'rounded border px-1.5 font-mono text-xs transition-colors',
          'md:h-8 md:min-w-8 md:px-2 md:text-3xs',
          active
            ? 'border-accent bg-accent/20 text-accent'
            : 'border-border-strong bg-surface-2 text-text active:bg-surface-3',
          'disabled:cursor-not-allowed disabled:opacity-40',
        )}
      >
        {spec.label}
      </button>
    )
  }

  return (
    <div
      role="group"
      aria-label="Terminal keys"
      className="shrink-0 border-t border-border bg-surface/95 px-1.5 py-1.5"
    >
      <div className="flex flex-col gap-1 md:flex-row md:flex-wrap md:items-center">
        <div className="flex flex-wrap gap-1 md:contents">
          {MODIFIER_KEYS.map(renderKey)}
          {CONTROL_KEYS.map(renderKey)}
          <span aria-hidden="true" className="mx-0.5 w-px shrink-0 bg-border" />
          {ARROW_KEYS.map(renderKey)}
        </div>
        <div className="flex flex-wrap gap-1 md:contents">{EXTRA_KEYS.map(renderKey)}</div>
        <div className="flex flex-wrap gap-1 md:contents">{SYMBOL_KEYS.map(renderKey)}</div>
      </div>
    </div>
  )
}
