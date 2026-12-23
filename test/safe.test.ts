// SPDX-License-Identifier: MPL-2.0
import assert from 'node:assert/strict'
import test from 'node:test'
import { nextNonce, queuedWith } from '../src/shared/safe.ts'

test('a replacement competes at its own nonce and still detects spends elsewhere', () => {
  const data = `0x${'a'.padStart(64, '0')}`
  const queued = [5n, 7n].map((nonce) => ({ nonce, data }))
  const queue = { nonce: 5n, queued }
  assert.equal(nextNonce(queue), 8n)
  assert.equal(nextNonce({ ...queue, requested: 5n }), 5n)
  assert.equal(queuedWith(queue, 10n, 5n)?.nonce, 7n)
  assert.equal(nextNonce({ nonce: 0n, queued, requested: 0n }), 0n)
})
