import { test } from 'node:test'
import assert from 'node:assert/strict'

import {
  ARROW_KEYS,
  CONTROL_KEYS,
  EXTRA_KEYS,
  MODIFIER_KEYS,
  NO_MODIFIERS,
  SYMBOL_KEYS,
  applyModifiersToText,
  ctrlSequence,
  keySequence,
  modifierBits,
  toggleModifier,
} from './consoleKeys.ts'

const key = (id: string) => {
  const found = [...MODIFIER_KEYS, ...CONTROL_KEYS, ...ARROW_KEYS, ...EXTRA_KEYS, ...SYMBOL_KEYS].find(
    (k) => k.id === id,
  )
  assert.ok(found, 'missing key ' + id)
  return found
}

test('Ctrl+letter sends the control character the shell expects', () => {
  assert.equal(ctrlSequence('c'), '\x03')
  assert.equal(ctrlSequence('C'), '\x03')
  assert.equal(ctrlSequence('d'), '\x04')
  assert.equal(ctrlSequence('l'), '\x0c')
  assert.equal(ctrlSequence('z'), '\x1a')
  assert.equal(ctrlSequence('@'), '\x00')
  assert.equal(ctrlSequence('['), '\x1b')
  assert.equal(ctrlSequence('?'), '\x7f')
  assert.equal(ctrlSequence('1'), null)
})

test('a sticky Ctrl turns the next printable character into a control code', () => {
  const ctrl = { ctrl: true, alt: false }
  assert.deepEqual(applyModifiersToText('c', ctrl), { data: '\x03', consumed: true })
  assert.deepEqual(applyModifiersToText('x', { ctrl: false, alt: true }), {
    data: '\x1bx',
    consumed: true,
  })
  assert.deepEqual(applyModifiersToText('c', { ctrl: true, alt: true }), {
    data: '\x1b\x03',
    consumed: true,
  })
})

test('without a modifier, or for escape sequences and pastes, typing is untouched', () => {
  assert.deepEqual(applyModifiersToText('c', NO_MODIFIERS), { data: 'c', consumed: false })
  assert.deepEqual(applyModifiersToText('\x1b[A', { ctrl: true, alt: false }), {
    data: '\x1b[A',
    consumed: false,
  })
  assert.deepEqual(applyModifiersToText('echo hi', { ctrl: true, alt: false }), {
    data: 'echo hi',
    consumed: false,
  })
  assert.deepEqual(applyModifiersToText('\r', { ctrl: true, alt: false }), {
    data: '\r',
    consumed: false,
  })
})

test('cursor keys follow the terminal application-cursor-keys mode', () => {
  assert.equal(keySequence(key('up'), NO_MODIFIERS, false), '\x1b[A')
  assert.equal(keySequence(key('up'), NO_MODIFIERS, true), '\x1bOA')
  assert.equal(keySequence(key('left'), NO_MODIFIERS, true), '\x1bOD')
  assert.equal(keySequence(key('home'), NO_MODIFIERS, false), '\x1b[H')
  assert.equal(keySequence(key('end'), NO_MODIFIERS, false), '\x1b[F')
})

test('a modifier on a cursor key uses the xterm 1;<modifier> form', () => {
  assert.equal(keySequence(key('up'), { ctrl: false, alt: true }, false), '\x1b[1;3A')
  assert.equal(keySequence(key('right'), { ctrl: true, alt: false }, true), '\x1b[1;5C')
  assert.equal(keySequence(key('down'), { ctrl: true, alt: true }, false), '\x1b[1;7B')
  assert.equal(modifierBits(NO_MODIFIERS), 1)
  assert.equal(modifierBits({ ctrl: true, alt: false }), 5)
  assert.equal(modifierBits({ ctrl: false, alt: true }), 3)
  assert.equal(modifierBits({ ctrl: true, alt: true }), 7)
})

test('paging keys and Shift+Tab have their own sequences', () => {
  assert.equal(keySequence(key('pageup'), NO_MODIFIERS, false), '\x1b[5~')
  assert.equal(keySequence(key('pagedown'), NO_MODIFIERS, false), '\x1b[6~')
  assert.equal(keySequence(key('pageup'), { ctrl: true, alt: false }, false), '\x1b[5;5~')
  assert.equal(keySequence(key('shift-tab'), NO_MODIFIERS, false), '\x1b[Z')
  assert.equal(keySequence(key('esc'), NO_MODIFIERS, false), '\x1b')
  assert.equal(keySequence(key('tab'), NO_MODIFIERS, false), '\t')
  assert.equal(keySequence(key('enter'), NO_MODIFIERS, false), '\r')
  assert.equal(keySequence(key('backspace'), NO_MODIFIERS, false), '\x7f')
})

test('fixed one-tap control keys ignore the sticky modifiers', () => {
  assert.equal(keySequence(key('ctrl-c'), { ctrl: true, alt: true }, false), '\x03')
  assert.equal(keySequence(key('ctrl-l'), { ctrl: true, alt: false }, false), '\x0c')
})

test('symbol keys send themselves and take Ctrl/Alt when held', () => {
  assert.equal(keySequence(key('pipe'), NO_MODIFIERS, false), '|')
  assert.equal(keySequence(key('pipe'), { ctrl: false, alt: true }, false), '\x1b|')
  assert.equal(keySequence(key('backslash'), NO_MODIFIERS, false), '\\')
})

test('toggling a sticky modifier flips only that one', () => {
  const once = toggleModifier(NO_MODIFIERS, 'ctrl')
  assert.deepEqual(once, { ctrl: true, alt: false })
  const both = toggleModifier(once, 'alt')
  assert.deepEqual(both, { ctrl: true, alt: true })
  assert.deepEqual(toggleModifier(both, 'ctrl'), { ctrl: false, alt: true })
})
