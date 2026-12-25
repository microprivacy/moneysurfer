#!/usr/bin/env node
// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 v1rtl, moneysurfer: https://app.radicle.at/nodes/seed.radicle.at/rad:z3J1GzkKpv3WsrvvJ2vu8XP3PRDDr
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

/**
 * moneysurfer -- a Privacy Pools client, for both protocols.
 *
 * TypeScript run directly by Node. Chain access and signing via
 * micro-eth-signer; Poseidon, BIP-32/39 and hashing via noble and scure;
 * witnesses from the circuits' own wasm and Groth16 proofs via
 * micro-zk-proofs. One seed derives every note, so there is nothing else to
 * back up.
 *
 * V1 and V2 are different protocols, not different tools: they sign the same
 * way, propose to a Safe the same way, and prove with the same engine. So the
 * flags are parsed once here and the protocol only decides which contracts the
 * commands talk to. `v1` is assumed when the command is one of V1's, which is
 * every invocation that worked before V2 existed.
 */
import { availableParallelism } from 'node:os'
import { parseArgs } from 'node:util'
import { setRpcUrl, UsageError } from './shared/config.ts'
import { type Common, checksummed, type Flags, OPTIONS } from './shared/flags.ts'
import * as v1 from './v1/commands.ts'
import * as v2 from './v2/commands.ts'

const out = (s: string) => process.stdout.write(`${s}\n`)
const log = (s: string) => process.stderr.write(`${s}\n`)
process.stdout.on('error', (e: NodeJS.ErrnoException) => {
  if (e.code === 'EPIPE') process.exit(0)
  throw e
})

/** A protocol's help, without its own title line, indentation kept. */
const section = (help: string) => help.split('\n').slice(2).join('\n').replace(/\s+$/, '')

/** The flags both protocols take, so `v1 --help` and `v2 --help` list them too. */
const SHARED = `shared by both:
  --safe SAFE                        propose a Safe transaction (Safe owns the deposit)
  --safe-nonce N                     propose at nonce N instead of appending to the Safe queue
  --rpc-url URL                      override the default RPC
  --all-chains                       scan all chains for balance
  --threads N                        prover threads (default: all cores)
  --dry-run                          simulate only (V1: withdraw only)

signing (default: Frame or wallet at --rpc-url):
  --private-key PK | MONEYSURFER_PRIVATE_KEY, --account NAME, --keystore FILE, --from ADDR

env: MONEYSURFER_HOME, MONEYSURFER_ASSETS, MONEYSURFER_SAFE_TX_SERVICE, SAFE_API_KEY, MONEYSURFER_CHUNK,
     MONEYSURFER_PRIVATE_KEY, MONEYSURFER_KEYSTORE_PASSWORD`

const HELP = `moneysurfer -- Lightweight CLI for Privacy Pools V1 and V2

  moneysurfer [v1|v2] <command> ...    shared commands default to V1

${section(v1.HELP)}

${section(v2.HELP)}

${SHARED}`

/**
 * Flags a protocol has no use for. Refusing one is better than ignoring it.
 * `--chain` is not among them: each protocol checks it against the chains it
 * is deployed on, so `v1 --chain base` is refused there, by name.
 */
const REJECTS: Record<'v1' | 'v2', { flag: keyof Flags; why: string }[]> = {
  v1: [{ flag: 'owner', why: 'a V1 note has no owner address; the seed alone spends it' }],
  v2: [],
}

try {
  const { values: v, positionals } = parseArgs({ allowPositionals: true, options: OPTIONS })
  let [head = 'help', ...rest] = positionals

  // `v1`/`v2` names the protocol; otherwise a command only V2 has picks V2 and
  // everything else falls to V1, so every V1 invocation keeps working.
  let protocol: 'v1' | 'v2' = 'v1'
  let explicit = false
  if (head === 'v1' || head === 'v2') {
    protocol = head
    explicit = true
    ;[head = 'help', ...rest] = rest
  } else if (!(v1.COMMANDS as readonly string[]).includes(head) && (v2.COMMANDS as readonly string[]).includes(head)) {
    protocol = 'v2'
  }

  // `moneysurfer v2 --help` narrows to that protocol; a bare --help covers both.
  if (v.help || head === 'help') {
    out(explicit ? `${protocol === 'v2' ? v2.HELP : v1.HELP}\n\n${SHARED}` : HELP)
    process.exit(0)
  }
  for (const { flag, why } of REJECTS[protocol]) {
    if (v[flag] !== undefined) throw new UsageError(`${protocol} takes no --${flag}: ${why}`)
  }
  if (v['all-chains'] && head !== 'balance') throw new UsageError('only balance takes --all-chains')
  if (v['all-chains'] && v.chain !== undefined) throw new UsageError('--all-chains and --chain do not go together')

  setRpcUrl(v['rpc-url'])
  const threads = v.threads === undefined ? availableParallelism() : Number(v.threads)
  if (!Number.isInteger(threads) || threads < 1) throw new UsageError('--threads must be a positive integer')
  const maxFeePercent = v['max-fee-percent'] === undefined ? undefined : Number(v['max-fee-percent'])
  if (maxFeePercent !== undefined && !(maxFeePercent >= 0 && maxFeePercent <= 10))
    throw new UsageError('--max-fee-percent must be from 0 to 10')
  const nonce = v['safe-nonce']
  if (nonce !== undefined) {
    if (!v.safe) throw new UsageError('--safe-nonce requires --safe')
    if (!['register', 'deposit', 'withdraw', 'ragequit'].includes(head))
      throw new UsageError('--safe-nonce requires a Safe proposal')
    if (!/^\d+$/.test(nonce) || BigInt(nonce) >= 1n << 256n)
      throw new UsageError('--safe-nonce must be an unsigned 256-bit decimal integer')
  }
  const common: Common = {
    threads,
    safe: v.safe === undefined ? undefined : checksummed(v.safe),
    safeNonce: nonce === undefined ? undefined : BigInt(nonce),
    owner: v.owner === undefined ? undefined : checksummed(v.owner),
    maxFeePercent,
    dryRun: v['dry-run'] ?? false,
    sig: {
      privateKey: v['private-key'],
      account: v.account,
      keystore: v.keystore,
      from: v.from === undefined ? undefined : checksummed(v.from),
    },
  }
  await (protocol === 'v1' ? v1.run : v2.run)(head, rest, v, common)
} catch (e) {
  // Node's own errors carry string codes; JSON-RPC errors carry numbers (4001: rejected in the wallet).
  const code = (e as { code?: unknown }).code
  const usage = e instanceof UsageError || (typeof code === 'string' && code.startsWith('ERR_PARSE_ARGS'))
  log(`error: ${(e as Error).message}`)
  if (process.env.DEBUG) log((e as Error).stack ?? '')
  process.exit(usage ? 2 : 1)
}
