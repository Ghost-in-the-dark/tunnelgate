import { test } from 'node:test'
import assert from 'node:assert/strict'

import { versionTag } from './format.ts'

test('adds one leading v to a bare running version', () => {
  assert.equal(versionTag('1.11.3'), 'v1.11.3')
})

test('keeps the v of a release tag instead of doubling it', () => {
  assert.equal(versionTag('v1.12.0'), 'v1.12.0')
})

test('a missing version is a dash', () => {
  assert.equal(versionTag(null), '—')
  assert.equal(versionTag(undefined), '—')
})
