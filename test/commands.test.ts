// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 v1rtl, moneysurfer: https://app.radicle.at/nodes/seed.radicle.at/rad:z3J1GzkKpv3WsrvvJ2vu8XP3PRDDr
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { after, afterEach, test } from 'node:test'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'
import type { RpcClient } from 'micro-eth-signer/net.js'
import type { PoolEvents } from '../src/v1/chain.ts'
import type { Pool } from '../src/v1/config.ts'

const home = mkdtempSync('.test-commands-')
const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
process.env.MONEYSURFER_HOME = home
process.env.MONEYSURFER_MNEMONIC = mnemonic
after(() => rmSync(home, { recursive: true, force: true }))

const realFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = realFetch
})

const v1 = await import('../src/v1/commands.ts')
const v2 = await import('../src/v2/commands.ts')
const { makeSigner, signerAddress } = await import('../src/shared/signer.ts')
const { markUsed } = await import('../src/shared/used.ts')
const { masterKeys } = await import('../src/v1/crypto.ts')
const { deriveKeys, nullifyingKeyHash } = await import('../src/v2/crypto.ts')
const { stateTree } = await import('../src/v1/chain.ts')
const { sync, TOPIC } = await import('../src/v2/chain.ts')
const { deployment, ENTRYPOINT_ADDR, KEYSTORE_ADDR, POOL_ADDR, setChain } = await import('../src/v2/config.ts')

const from = `0x${'11'.repeat(20)}`
const common = { sig: { from }, dryRun: true, threads: 1 }
const words = (...values: number[]) => `0x${values.map((n) => n.toString(16).padStart(64, '0')).join('')}`

test('unsupported V1 dry runs fail before any RPC or wallet access', async () => {
  globalThis.fetch = async () => assert.fail('unexpected RPC')
  for (const cmd of ['deposit', 'ragequit']) {
    await assert.rejects(v1.run(cmd, ['eth', '1'], { id: '1' }, common), /does not support --dry-run/)
  }
})

test('local signing rejects a conflicting --from and accepts the matching address', async () => {
  const privateKey = words(1)
  const net = {} as RpcClient
  await assert.rejects(makeSigner(net, 1, { privateKey, from }), /does not match local signer/)
  await assert.rejects(signerAddress({ privateKey, from }), /does not match local signer/)
  const address = await signerAddress({ privateKey })
  assert.equal((await makeSigner(net, 1, { privateKey, from: address.toLowerCase() })).address, address)
})

test('an explicit balance chain is queried even if only another chain is cached', async () => {
  const v1Key = bytesToHex(sha256(utf8ToBytes(String(masterKeys(mnemonic).masterNullifier))))
  const hash = nullifyingKeyHash(deriveKeys(new Uint8Array(16)).privateNullifyingKey)
  markUsed(home, v1Key, 1)
  markUsed(`${home}/v2`, `${from}:0x${hash.toString(16).padStart(64, '0')}`, 1)
  globalThis.fetch = async () => new Response(JSON.stringify({ result: '0x1' }))
  for (const version of [v1, v2]) {
    await assert.rejects(version.run('balance', [], { chain: 'optimism' }, common), /not Optimism/)
  }
})

test('V2 rejects deposits for another seed before proof generation, including Safe deposits', async () => {
  globalThis.fetch = async (_, init) => {
    const { method, params } = JSON.parse(String(init?.body))
    if (method === 'eth_chainId') return new Response(JSON.stringify({ result: '0x1' }))
    assert.equal(method, 'eth_call')
    const { to, data } = params[0]
    const target = to.toLowerCase()
    let result: string
    if (target === ENTRYPOINT_ADDR.toLowerCase()) result = words(1, 0, 0, 0)
    else if (target === POOL_ADDR.toLowerCase()) result = words(0)
    else if (target === KEYSTORE_ADDR.toLowerCase()) result = words(123)
    else if (data === '0x95d89b41') result = `${words(32, 1)}${'41'.padEnd(64, '0')}`
    else result = words(18)
    return new Response(JSON.stringify({ result }))
  }
  for (const safe of [undefined, `0x${'22'.repeat(20)}`]) {
    await assert.rejects(v2.run('deposit', ['eth', '1'], { chain: 'ethereum' }, { ...common, safe }), /different seed/)
  }
})

test('V1 reports a root mismatch when the leaf count matches', async () => {
  const results = [words(123), words(2)]
  const net = { ethCall: async () => results.shift() } as unknown as RpcClient
  const ev: PoolEvents = {
    block: 1,
    deposits: [],
    withdrawals: [],
    ragequits: [],
    leaves: [
      [0n, 1n],
      [1n, 2n],
    ],
  }
  await assert.rejects(stateTree(net, { address: from } as Pool, ev), /root mismatch/)
})

test('V2 replays a reorg with no replacement inserts while keeping older leaves', async () => {
  setChain(1)
  const start = deployment().deployedBlock
  const head = start + 3000
  const inserts = (blockNumber: number, index: number) => [
    { blockNumber, address: KEYSTORE_ADDR, topics: [TOPIC.LeafInserted], data: words(11 + index, 0, index) },
    { blockNumber, address: POOL_ADDR, topics: [TOPIC.LeavesInserted], data: words(96, 0, index, 1, 21 + index) },
  ]
  let logs = [...inserts(start, 0), ...inserts(head, 1)]
  const net = {
    call: async (method: string, range: { fromBlock: string }) =>
      method === 'eth_blockNumber' ? head : logs.filter((l) => l.blockNumber >= Number(range.fromBlock)),
  } as unknown as RpcClient
  const before = await sync(net)
  assert.equal(before.leaves.length, 2)
  assert.equal(before.keystoreLeaves.length, 2)
  logs = []
  const after = await sync(net)
  assert.deepEqual(after.leaves, [[0, 21n]])
  assert.deepEqual(after.keystoreLeaves, [[0, 11n]])
})
