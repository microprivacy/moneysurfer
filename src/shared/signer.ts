// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 v1rtl, moneysurfer: https://app.radicle.at/nodes/seed.radicle.at/rad:z3J1GzkKpv3WsrvvJ2vu8XP3PRDDr
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

/**
 * Transaction signing, the way `cast send` does it: either a local key, or a
 * wallet over JSON-RPC.
 *
 * Local key -- sign here and broadcast raw:
 *   --private-key PK             visible in /proc/<pid>/cmdline while running
 *                                and saved in shell history
 *   MONEYSURFER_PRIVATE_KEY      the same key, kept out of argv
 *   --account NAME | --keystore  Web3 Secret Storage (V3) keystore -- the format
 *                                `cast wallet import` writes to ~/.foundry/keystores
 *
 * No key -- send eth_sendTransaction and let a wallet sign: the one at
 * --rpc-url (Frame, a hardware-wallet bridge, anvil), else Frame on its local
 * port, with reads and the wait for the receipt left on the public RPC.
 * --from picks the account; by default it is the wallet's first.
 */
import { openSync, readFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { ReadStream } from 'node:tty'
import { bytesToHex } from '@noble/hashes/utils.js'
import { addr, signTyped as signTypedWithKey, Transaction } from 'micro-eth-signer'
import { privFromLegacyKeystore } from 'micro-eth-signer/keystore.js'
import type { RpcClient } from 'micro-eth-signer/net.js'
import { chainName, customRpc, FRAME_RPC, rpcOverrideUrl, UsageError } from './config.ts'
import { rpc, urlOf } from './rpc.ts'

export type Call = { to: string; value?: bigint; data?: Uint8Array }

/** EIP-712 typed data, as eth_signTypedData_v4 takes it (EIP712Domain included in `types`). */
export type TypedData = {
  types: Record<string, { name: string; type: string }[]>
  primaryType: string
  domain: Record<string, unknown>
  message: Record<string, unknown>
}

export type Signer = {
  address: string
  /** Send, wait for the receipt, and return the hash. Throws if it reverts. */
  send(call: Call): Promise<string>
  /** Sign EIP-712 typed data; a 65-byte r || s || v signature, as hex. */
  signTyped(typed: TypedData): Promise<string>
}

export type SignerOpts = { privateKey?: string; account?: string; keystore?: string; from?: string }

const hexData = (d?: Uint8Array) => (d ? `0x${bytesToHex(d)}` : '0x')

/**
 * Resolve the signer up front -- including the wallet's account and chain --
 * so a misconfiguration fails before anything is created or sent. `net` is
 * the command's RPC, on `chainId`.
 */
export async function makeSigner(net: RpcClient, chainId: number, o: SignerOpts): Promise<Signer> {
  const key = await localKey(o)
  if (key) return localSigner(net, key, o.from)
  return walletSigner(customRpc() ? net : rpc(FRAME_RPC, { retry: false }), net, chainId, o.from)
}

/**
 * The signer's address, for a command that only reads. A wallet is asked for
 * its account but never to switch chains: the address is the same on all.
 */
export async function signerAddress(o: SignerOpts): Promise<string> {
  const key = await localKey(o)
  if (key) return localAddress(key, o.from)
  return walletAccount(rpc(rpcOverrideUrl() ?? FRAME_RPC, { retry: false }), o.from)
}

/** The key from --private-key, MONEYSURFER_PRIVATE_KEY or a keystore; none means a wallet signs. */
async function localKey(o: SignerOpts): Promise<string | Uint8Array | undefined> {
  const pk = o.privateKey ?? process.env.MONEYSURFER_PRIVATE_KEY
  if (pk) return pk.startsWith('0x') ? pk : `0x${pk}`
  if (!o.account && !o.keystore) return undefined
  const file = o.keystore ?? join(homedir(), '.foundry/keystores', o.account!)
  const keystore = JSON.parse(readFileSync(file, 'utf8'))
  try {
    // nonStrict: accept keystores whose JSON keys vary in case, as some tools write them
    return await privFromLegacyKeystore(keystore, await password(file), true)
  } catch (e) {
    if (e instanceof UsageError) throw e
    throw new UsageError(`cannot decrypt ${file}: ${(e as Error).message}`)
  }
}

const hexNum = (n: bigint) => `0x${n.toString(16)}`

/**
 * The gas `call` needs in the block it will land in. Estimated against the
 * latest block, a call can come out short: that block's once-per-block work --
 * Aave accruing a reserve's interest, say -- may already be done, and the
 * next block does it again. `pending` is the next block, so the estimate is
 * made there; `latest` only for a node that refuses `pending`. The 10% is for
 * transactions mined ahead of this one that move what it reads, like a
 * deposit that shifts where its leaf goes in the tree.
 */
async function gasFor(net: RpcClient, from: string, { to, value = 0n, data }: Call): Promise<bigint> {
  const tx = { from, to, value: hexNum(value), data: hexData(data) }
  const gas = await net.estimateGas(tx, 'pending').catch(() => net.estimateGas(tx, 'latest'))
  return (gas * 11n) / 10n
}

/** Long enough for a congested block or two; past this the tx was likely dropped or replaced. */
const RECEIPT_TIMEOUT_MS = 15 * 60_000

async function confirm(net: RpcClient, hash: string): Promise<string> {
  const receipt = await net.waitForReceipt(hash, { timeoutMs: RECEIPT_TIMEOUT_MS }).catch((e: Error) => {
    throw new Error(`transaction ${hash} unconfirmed after ${RECEIPT_TIMEOUT_MS / 60_000} min: ${e.message}`)
  })
  if (!receipt.status) throw new Error(`transaction ${hash} reverted`)
  return hash
}

function localAddress(privateKey: string | Uint8Array, from?: string): string {
  const address = addr.fromPrivateKey(privateKey)
  if (from && from.toLowerCase() !== address.toLowerCase()) {
    throw new UsageError(`--from ${from} does not match local signer ${address}`)
  }
  return address
}

function localSigner(net: RpcClient, privateKey: string | Uint8Array, from?: string): Signer {
  const address = localAddress(privateKey, from)
  return {
    address,
    async send(call) {
      const { to, value = 0n, data } = call
      // micro-eth-signer fills nonce and fees. 'ethers_v6' is only the name
      // of its fee formula (ethers is not involved): maxFee = 2 x base fee + tip.
      // The default formula caps at 1.2 x, which a couple of full blocks outgrow,
      // leaving the tx stuck. The cap is a ceiling -- you still pay base + tip.
      const [prepared, gasLimit] = await Promise.all([
        net.prepare({ from: address, to, value, data: hexData(data) }, 'ethers_v6'),
        gasFor(net, address, call),
      ])
      const tx = Transaction.prepare({ ...prepared, gasLimit }).signBy(privateKey)
      const hash = tx.hash
      try {
        await net.broadcast(tx)
      } catch (e) {
        // A broadcast retried after the node already took it fails -- "already
        // known" while pending, "nonce too low" once mined. Whatever the
        // wording: if the node has the transaction, wait for it.
        if (!(await net.call('eth_getTransactionByHash', hash).catch(() => null))) throw e
      }
      return confirm(net, hash)
    },
    async signTyped(typed) {
      return signTypedWithKey(typed as never, privateKey)
    },
  }
}

/** Sign with `wallet`; wait for receipts on `net`. The two are one client when --rpc-url is the wallet. */
async function walletSigner(wallet: RpcClient, net: RpcClient, chainId: number, from?: string): Promise<Signer> {
  // The same pool address can hold a different pool on another chain, or
  // nothing at all. The wallet's user can switch its chain at any time --
  // even while a withdrawal syncs and proves -- so it is asked to switch
  // (EIP-3326) whenever it is elsewhere, here and again just before sending,
  // and the transaction names its chain for wallets that refuse a mismatch
  // themselves.
  const want = `${chainName(chainId)} (${chainId})`
  const onChain = async () => {
    const was = Number(await wallet.chainId())
    if (was === chainId) return
    process.stderr.write(`Switching wallet to ${want}\n`)
    try {
      await wallet.call('wallet_switchEthereumChain', { chainId: `0x${chainId.toString(16)}` })
    } catch (e) {
      throw new UsageError(`the wallet at ${urlOf(wallet)} would not switch to ${want}: ${(e as Error).message}`)
    }
    const got = Number(await wallet.chainId())
    if (got !== chainId) {
      throw new UsageError(`the wallet at ${urlOf(wallet)} is still on ${chainName(got)} (${got}), not ${want}`)
    }
  }
  try {
    await onChain()
  } catch (e) {
    if (e instanceof UsageError) throw e
    throw noWallet(wallet, e)
  }
  const address = await walletAccount(wallet, from)
  return {
    address,
    async send(call) {
      const { to, value = 0n, data } = call
      const gas = await gasFor(net, address, call)
      await onChain()
      // The wallet fills in nonce and fees, and asks its user to approve. Gas
      // is given: a wallet's own estimate is of the latest block, unpadded.
      const hash = (await wallet.call('eth_sendTransaction', {
        from: address,
        to,
        value: hexNum(value),
        data: hexData(data),
        gas: hexNum(gas),
        chainId: hexNum(BigInt(chainId)),
      })) as string
      return confirm(net, hash)
    },
    async signTyped(typed) {
      await onChain()
      const json = JSON.stringify(typed, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))
      return (await wallet.call('eth_signTypedData_v4', address, json)) as string
    },
  }
}

const noWallet = (wallet: RpcClient, e: unknown) =>
  new UsageError(
    `wallet unavailable at ${urlOf(wallet)} (${(e as { cause?: { code?: string } }).cause?.code ?? (e as Error).message}). Start Frame or specify a signer.`,
  )

/** `from`, checked against what the wallet holds, else the wallet's first account. */
async function walletAccount(wallet: RpcClient, from?: string): Promise<string> {
  let accounts: string[] = []
  try {
    accounts = ((await wallet.call('eth_accounts')) as string[]).map((a) => a.toLowerCase())
  } catch (e) {
    // A plain node may not implement eth_accounts at all, and says so with a
    // JSON-RPC error code. Anything else means nothing answered.
    if (typeof (e as { code?: unknown }).code !== 'number') throw noWallet(wallet, e)
  }
  const picked = from ?? accounts[0]
  // A wallet may list no accounts until it prompts, so --from is trusted.
  if (!picked) {
    throw new UsageError(`no accounts at ${urlOf(wallet)}; pass --from or a key`)
  }
  if (from && accounts.length && !accounts.includes(from.toLowerCase())) {
    throw new UsageError(`${urlOf(wallet)} does not hold ${from}; it has ${accounts.join(', ')}`)
  }
  return addr.addChecksum(picked)
}

/** MONEYSURFER_KEYSTORE_PASSWORD, else a no-echo prompt on /dev/tty (stdin may be carrying the mnemonic). */
async function password(file: string): Promise<string> {
  const env = process.env.MONEYSURFER_KEYSTORE_PASSWORD
  if (env !== undefined) return env
  let tty: ReadStream
  try {
    tty = new ReadStream(openSync('/dev/tty', 'r'))
  } catch {
    throw new UsageError('no terminal for a password prompt; set MONEYSURFER_KEYSTORE_PASSWORD')
  }
  process.stderr.write(`password for ${file}: `)
  tty.setRawMode(true)
  tty.setEncoding('utf8')
  return new Promise((ok, fail) => {
    let pass = ''
    tty.on('data', (chunk: string) => {
      for (const ch of chunk) {
        if (ch === '\r' || ch === '\n') {
          tty.setRawMode(false)
          tty.destroy()
          process.stderr.write('\n')
          return ok(pass)
        }
        if (ch === '\u0003') {
          tty.setRawMode(false)
          tty.destroy()
          return fail(new UsageError('aborted'))
        }
        if (ch === '\u007f' || ch === '\b') pass = pass.slice(0, -1)
        else pass += ch
      }
    })
  })
}
