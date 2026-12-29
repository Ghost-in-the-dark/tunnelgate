import { test } from 'node:test'
import assert from 'node:assert/strict'

import { menuPosition } from './menu.ts'

const BTN = { top: 100, left: 800, right: 828, bottom: 128, width: 28, height: 28 }
const LIST = { top: 0, left: 0, right: 0, bottom: 0, width: 208, height: 120 }
const VIEW = { innerWidth: 1400, innerHeight: 800 }

test('opens below the trigger and right-aligned by default', () => {
  const p = menuPosition(BTN, LIST, VIEW, 'right')
  assert.equal(p.left, 828 - 208)
  assert.equal(p.top, 128 + 4)
})

test('aligns to the left edge when asked', () => {
  const p = menuPosition(BTN, LIST, VIEW, 'left')
  assert.equal(p.left, 800)
})

test('a trigger at the bottom of the viewport flips the menu up', () => {
  // The case from the bug report: the last user row in Settings sits near the
  // bottom of the viewport, and the dropdown used to be clipped by the card.
  const bottomBtn = { ...BTN, top: 720, bottom: 748 }
  const p = menuPosition(bottomBtn, LIST, VIEW, 'right')
  assert.equal(p.top, 720 - 4 - 120)
})

test('a menu that fits below stays below', () => {
  const p = menuPosition({ ...BTN, top: 600, bottom: 628 }, LIST, VIEW, 'right')
  assert.equal(p.top, 632)
})

test('never leaves the right edge of the viewport', () => {
  const edgeBtn = { ...BTN, left: 1388, right: 1400 }
  const p = menuPosition(edgeBtn, LIST, VIEW, 'right')
  assert.equal(p.left, 1400 - 208 - 8)
})

test('never leaves the top edge of the viewport', () => {
  const topBtn = { ...BTN, top: 2, bottom: 30 }
  const p = menuPosition(topBtn, LIST, VIEW, 'right')
  assert.ok(p.top >= 8)
})
