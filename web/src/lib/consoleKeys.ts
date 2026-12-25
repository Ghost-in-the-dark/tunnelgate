/**
 * Byte sequences for the on-screen console keys.
 *
 * A phone keyboard has no Ctrl, Alt, Esc, Tab or arrow keys, and those are the keys a
 * shell needs. The key bar sends the same bytes a hardware keyboard sends to xterm:
 * control characters for Ctrl+letter, an ESC prefix for Alt, and the CSI/SS3 forms for
 * cursor keys - which depend on the terminal's application-cursor-keys mode, toggled by
 * programs such as vim, less and top. Keeping the rules here as pure functions lets
 * node:test cover every sequence without a browser or a real terminal.
 */

export interface ActiveModifiers {
  ctrl: boolean
  alt: boolean
}

export const NO_MODIFIERS: ActiveModifiers = { ctrl: false, alt: false }

export type NamedKey =
  | 'esc'
  | 'tab'
  | 'shift-tab'
  | 'enter'
  | 'backspace'
  | 'up'
  | 'down'
  | 'left'
  | 'right'
  | 'home'
  | 'end'
  | 'pageup'
  | 'pagedown'

export interface KeySpec {
  id: string
  label: string
  ariaLabel?: string
  /** Sticky modifier keys toggle a modifier instead of sending bytes. */
  modifier?: 'ctrl' | 'alt'
  /** Control and cursor keys whose encoding depends on modifiers or terminal mode. */
  named?: NamedKey
  /** A literal character that takes part in Ctrl/Alt encoding. */
  text?: string
  /** A fixed sequence that ignores the sticky modifiers (Ctrl+C as one tap). */
  sequence?: string
}

export const MODIFIER_KEYS: KeySpec[] = [
  { id: 'ctrl', label: 'Ctrl', ariaLabel: 'Ctrl modifier', modifier: 'ctrl' },
  { id: 'alt', label: 'Alt', ariaLabel: 'Alt modifier', modifier: 'alt' },
]

export const CONTROL_KEYS: KeySpec[] = [
  { id: 'esc', label: 'Esc', named: 'esc' },
  { id: 'tab', label: 'Tab', named: 'tab' },
]

export const ARROW_KEYS: KeySpec[] = [
  { id: 'left', label: '←', ariaLabel: 'Left arrow', named: 'left' },
  { id: 'up', label: '↑', ariaLabel: 'Up arrow', named: 'up' },
  { id: 'down', label: '↓', ariaLabel: 'Down arrow', named: 'down' },
  { id: 'right', label: '→', ariaLabel: 'Right arrow', named: 'right' },
]

export const EXTRA_KEYS: KeySpec[] = [
  { id: 'home', label: 'Home', named: 'home' },
  { id: 'end', label: 'End', named: 'end' },
  { id: 'pageup', label: 'PgUp', named: 'pageup' },
  { id: 'pagedown', label: 'PgDn', named: 'pagedown' },
  { id: 'shift-tab', label: '⇧Tab', ariaLabel: 'Shift Tab', named: 'shift-tab' },
  { id: 'enter', label: '⏎', ariaLabel: 'Enter', named: 'enter' },
  { id: 'backspace', label: '⌫', ariaLabel: 'Backspace', named: 'backspace' },
  { id: 'ctrl-c', label: '^C', ariaLabel: 'Ctrl C', sequence: '\x03' },
  { id: 'ctrl-d', label: '^D', ariaLabel: 'Ctrl D', sequence: '\x04' },
  { id: 'ctrl-z', label: '^Z', ariaLabel: 'Ctrl Z', sequence: '\x1a' },
  { id: 'ctrl-l', label: '^L', ariaLabel: 'Ctrl L', sequence: '\x0c' },
]

export const SYMBOL_KEYS: KeySpec[] = [
  { id: 'pipe', label: '|', ariaLabel: 'Pipe', text: '|' },
  { id: 'tilde', label: '~', ariaLabel: 'Tilde', text: '~' },
  { id: 'slash', label: '/', ariaLabel: 'Slash', text: '/' },
  { id: 'dash', label: '-', ariaLabel: 'Dash', text: '-' },
  { id: 'dollar', label: '$', ariaLabel: 'Dollar sign', text: '$' },
  { id: 'amp', label: '&', ariaLabel: 'Ampersand', text: '&' },
  { id: 'gt', label: '>', ariaLabel: 'Greater than', text: '>' },
  { id: 'backslash', label: '\\', ariaLabel: 'Backslash', text: '\\' },
]

const CURSOR_FINALS: Record<'up' | 'down' | 'right' | 'left' | 'home' | 'end', string> = {
  up: 'A',
  down: 'B',
  right: 'C',
  left: 'D',
  home: 'H',
  end: 'F',
}

/** The xterm modifier parameter: 1 + Shift(1) + Alt(2) + Ctrl(4); the key bar has no Shift. */
export function modifierBits(mods: ActiveModifiers): number {
  return 1 + (mods.alt ? 2 : 0) + (mods.ctrl ? 4 : 0)
}

/**
 * Control character for Ctrl+<char>, or null when the pair has no control encoding.
 * Letters map to 0x01-0x1a; the punctuation cases follow the standard control table
 * (Ctrl+[ is ESC, Ctrl+? is DEL, ...).
 */
export function ctrlSequence(text: string): string | null {
  if (text.length !== 1) return null
  const code = text.toUpperCase().charCodeAt(0)
  if (code >= 65 && code <= 90) return String.fromCharCode(code - 64)
  switch (text) {
    case '@':
    case ' ':
      return '\x00'
    case '[':
      return '\x1b'
    case '\\':
      return '\x1c'
    case ']':
      return '\x1d'
    case '^':
      return '\x1e'
    case '_':
      return '\x1f'
    case '?':
      return '\x7f'
    default:
      return null
  }
}

/** Bytes a key-bar tap sends, given the sticky modifiers and the terminal's cursor mode. */
export function keySequence(spec: KeySpec, mods: ActiveModifiers, appCursor: boolean): string {
  if (spec.sequence !== undefined) return spec.sequence
  const altPrefix = mods.alt ? '\x1b' : ''
  if (spec.named !== undefined) {
    switch (spec.named) {
      case 'esc':
        return '\x1b' + altPrefix
      case 'tab':
        return altPrefix + '\t'
      case 'shift-tab':
        return '\x1b[Z'
      case 'enter':
        return altPrefix + '\r'
      case 'backspace':
        return altPrefix + '\x7f'
      case 'up':
      case 'down':
      case 'right':
      case 'left':
      case 'home':
      case 'end': {
        const final = CURSOR_FINALS[spec.named]
        if (mods.ctrl || mods.alt) return '\x1b[1;' + modifierBits(mods) + final
        return appCursor ? '\x1bO' + final : '\x1b[' + final
      }
      case 'pageup':
      case 'pagedown': {
        const number = spec.named === 'pageup' ? '5' : '6'
        if (mods.ctrl || mods.alt) return '\x1b[' + number + ';' + modifierBits(mods) + '~'
        return '\x1b[' + number + '~'
      }
    }
  }
  const base = spec.text ?? spec.label
  if (mods.ctrl) {
    const ctrl = ctrlSequence(base)
    if (ctrl !== null) return altPrefix + ctrl
  }
  return altPrefix + base
}

export interface TextWithModifiers {
  data: string
  consumed: boolean
}

/**
 * Applies sticky Ctrl/Alt to text typed on the soft keyboard. Only a single printable
 * character is transformed; escape sequences, pasted text and control characters pass
 * through untouched so a real keyboard still behaves normally.
 */
export function applyModifiersToText(text: string, mods: ActiveModifiers): TextWithModifiers {
  if (!mods.ctrl && !mods.alt) return { data: text, consumed: false }
  if (text.length !== 1) return { data: text, consumed: false }
  const code = text.charCodeAt(0)
  if (code < 32 || code > 126) return { data: text, consumed: false }
  let data = text
  if (mods.ctrl) {
    const ctrl = ctrlSequence(text)
    if (ctrl !== null) data = ctrl
  }
  if (mods.alt) data = '\x1b' + data
  return { data, consumed: true }
}

export function toggleModifier(mods: ActiveModifiers, which: 'ctrl' | 'alt'): ActiveModifiers {
  return { ...mods, [which]: !mods[which] }
}
