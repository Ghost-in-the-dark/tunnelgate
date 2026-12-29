/**
 * Compute the fixed viewport coordinates for a menu popover anchored to a trigger
 * button. Kept as a pure function so the geometry can be unit tested without a DOM:
 * the popover lives in a portal, so it must stay inside the viewport and flip up
 * when the trigger sits near the bottom edge (the users table in Settings).
 */
export interface RectLike {
  top: number
  left: number
  right: number
  bottom: number
  width: number
  height: number
}

export interface Viewport {
  innerWidth: number
  innerHeight: number
}

export interface MenuPosition {
  top: number
  left: number
}

const EDGE_GAP = 8
const TRIGGER_GAP = 4

export function menuPosition(
  button: RectLike,
  list: RectLike,
  viewport: Viewport,
  align: 'left' | 'right' = 'right',
): MenuPosition {
  const preferredLeft = align === 'right' ? button.right - list.width : button.left
  const maxLeft = viewport.innerWidth - list.width - EDGE_GAP
  const left = Math.max(EDGE_GAP, Math.min(preferredLeft, maxLeft))

  const below = viewport.innerHeight - button.bottom - TRIGGER_GAP - EDGE_GAP
  const above = button.top - TRIGGER_GAP - EDGE_GAP
  const flipUp = list.height > below && above > below
  const rawTop = flipUp ? button.top - TRIGGER_GAP - list.height : button.bottom + TRIGGER_GAP

  return { top: Math.max(EDGE_GAP, rawTop), left }
}
