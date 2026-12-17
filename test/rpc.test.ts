// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 v1rtl, moneysurfer: https://app.radicle.at/nodes/seed.radicle.at/rad:z3J1GzkKpv3WsrvvJ2vu8XP3PRDDr
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RangeLimitError, rpc } from '../src/shared/rpc.ts'

test('eth_getLogs distinguishes a block cap in error.data from other invalid params', async (t) => {
  const error = { code: -32602, message: 'invalid params', data: 'Block range too large: maximum 1500 blocks' }
  t.mock.method(globalThis, 'fetch', async () => Response.json({ error }))
  const net = rpc('https://rpc.example')
  await assert.rejects(net.call('eth_getLogs', {}), RangeLimitError)
  error.data = 'invalid address'
  await assert.rejects(net.call('eth_getLogs', {}), { code: -32602, data: error.data })
})
