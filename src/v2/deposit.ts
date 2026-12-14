// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 v1rtl, moneysurfer: https://app.radicle.at/nodes/seed.radicle.at/rad:z3J1GzkKpv3WsrvvJ2vu8XP3PRDDr
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

/**
 * A whole deposit, assembled: the Groth16 proof, the note the depositor keeps,
 * the opening the ASP reads, and the `Entrypoint.deposit` calldata that carries
 * all three. Nothing here signs or sends anything -- what comes out is a
 * transaction someone else may choose to broadcast.
 *
 * The Entrypoint is the only way into the pool (it holds DEPOSITOR_ROLE), it
 * charges the asset's `vettingFeeBPS` on top of the deposited value, and it
 * forwards the third argument to the ASPRegistry untouched.
 */
import { bytesToNumberBE, numberToBytesBE } from '@noble/curves/utils.js'
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils.js'
import { RLP } from 'micro-eth-signer/core/rlp.js'
import type { SafeQueue } from '../shared/safe.ts'
import { encodeOpening, seal, unseal } from './asp.ts'
import { ENTRYPOINT } from './chain.ts'
import { ASP_PUBLIC_KEY, ENTRYPOINT_ADDR, isNative, NATIVE, UsageError } from './config.ts'
import { commitment, depositContext, label as labelOf, noteAddressHash, precommitment } from './crypto.ts'
import { deposit as depositWitness } from './notes.ts'
import { type Proof, prove, solidityProof } from './prover.ts'

/** The `(bytes32 hint, bytes ciphertext)` a deposit publishes for the recipient. */
export type NoteData = { hint: string; ciphertext: Uint8Array }

/**
 * What a deposit that tells nobody anything carries. The pool takes it: the
 * Note event is how a *recipient* finds a note they did not create, and a
 * depositor who keeps their own note secret needs no such event.
 */
export const NO_NOTE: NoteData = { hint: `0x${'00'.repeat(32)}`, ciphertext: new Uint8Array(0) }

/** What a sealed note tells whoever holds the viewing key it was sealed to. */
export type NotePayload = { noteSecret: bigint; value: bigint; tokenId: string; label: bigint }

/**
 * A note sealed to an owner's viewing key, as the SDK publishes every output:
 * `RLP([0x02, 0x01, noteSecret, value, tokenId, label])` in the same sealed box
 * as the ASP opening, under a random hint. A change note is sealed to the
 * spender's own key, a transfer's to the key the recipient put in the
 * Keystore. The pool would take NO_NOTE for a change note too, but the relayer
 * refuses empty note data. `value` is padded to 32 bytes, as the SDK's
 * transact path pads it.
 */
export function sealedNote(viewingPublicKey: Uint8Array, n: NotePayload): NoteData {
  const payload = RLP.encode([
    Uint8Array.of(2),
    Uint8Array.of(1),
    numberToBytesBE(n.noteSecret, 32),
    numberToBytesBE(n.value, 32),
    hexToBytes(n.tokenId.slice(2)),
    numberToBytesBE(n.label, 32),
  ])
  return { hint: `0x${bytesToHex(randomBytes(32))}`, ciphertext: seal(payload, viewingPublicKey) }
}

/** Open a note sealed to `viewingPrivateKey`'s public half; undefined when it was sealed to someone else. */
export function openNote(viewingPrivateKey: Uint8Array, ciphertext: Uint8Array): NotePayload | undefined {
  let fields: unknown
  try {
    fields = RLP.decode(unseal(ciphertext, viewingPrivateKey))
  } catch {
    return undefined
  }
  if (!Array.isArray(fields) || fields.length !== 6) return undefined
  const [version, kind, noteSecret, value, tokenId, label] = fields as Uint8Array[]
  if (version?.[0] !== 2 || kind?.[0] !== 1 || tokenId?.length !== 20) return undefined
  return {
    noteSecret: bytesToNumberBE(noteSecret!),
    value: bytesToNumberBE(value!),
    tokenId: `0x${bytesToHex(tokenId)}`,
    label: bytesToNumberBE(label!),
  }
}

export type DepositParams = {
  owner: string
  noteSecret: bigint
  depositSecret: bigint
  tokenId?: string
  value: bigint
  /** the asset's `vettingFeeBPS`, read off `Entrypoint.assets(tokenId)` */
  vettingFeeBPS: bigint
  /** the ASP's X25519 key; defaults to the one this deployment publishes */
  aspPublicKey?: string
  noteData?: NoteData
  threads?: number
}

export type Deposit = {
  /** the Entrypoint: a deposit sent straight to the pool reverts, it has no DEPOSITOR_ROLE */
  to: string
  data: Uint8Array
  /** msg.value -- the deposited value plus the vetting fee, or 0 for an ERC-20 */
  value: bigint
  /** what the depositor must keep: without these the note is unspendable and unragequittable */
  noteSecret: bigint
  depositSecret: bigint
  label: bigint
  commitment: bigint
  context: bigint
  noteData: NoteData
  aspCiphertext: Uint8Array
  /** the Groth16 proof itself, which a PPRouter deposit has to pass through unchanged */
  proof: Proof
}

/** What the Entrypoint takes for `value` wei of deposit: the fee is added on top, not deducted. */
export const msgValue = (tokenId: string, value: bigint, vettingFeeBPS: bigint) =>
  isNative(tokenId) ? value + (value * vettingFeeBPS) / 10_000n : 0n

/**
 * Build the whole thing. The proof binds the context, the context binds the
 * note data, and the ASP's opening binds the same `noteAddressHash`, `tokenId`,
 * `value` and `depositSecret` the proof is over -- so the three parts cannot be
 * mixed between deposits.
 */
export async function buildDeposit(p: DepositParams): Promise<Deposit> {
  const tokenId = p.tokenId ?? NATIVE
  if (p.value <= 0n) throw new UsageError('a deposit of nothing is not a deposit')
  const noteData = p.noteData ?? NO_NOTE
  const addressHash = noteAddressHash(p.owner, p.noteSecret)
  const pre = precommitment(addressHash, tokenId, p.value)
  const label = labelOf(pre, p.depositSecret)
  const context = depositContext(noteData.hint, noteData.ciphertext)

  const proof = await prove(
    'deposit',
    depositWitness(p.owner, p.noteSecret, p.depositSecret, tokenId, p.value, context),
    p.threads,
  )
  const out = commitment(pre, label)
  if (proof.publicSignals[0] !== out) throw new Error('the circuit disagrees with our own commitment')

  const aspCiphertext = encodeOpening(
    { noteAddressHash: addressHash, tokenId, value: p.value, depositSecret: p.depositSecret },
    p.aspPublicKey ?? ASP_PUBLIC_KEY,
  )
  return {
    to: ENTRYPOINT_ADDR,
    data: ENTRYPOINT.deposit.encodeInput({
      proof: solidityProof(proof),
      noteData: { hint: hexToBytes(noteData.hint.slice(2)), ciphertext: noteData.ciphertext },
      aspCiphertext,
    }),
    value: msgValue(tokenId, p.value, p.vettingFeeBPS),
    noteSecret: p.noteSecret,
    depositSecret: p.depositSecret,
    label,
    commitment: out,
    context,
    noteData,
    aspCiphertext,
    proof,
  }
}

/** The transaction, as an eth_call or eth_sendTransaction takes it. */
export const asTransaction = (d: Deposit, from: string) => ({
  from,
  to: d.to,
  data: `0x${bytesToHex(d.data)}`,
  value: `0x${d.value.toString(16)}`,
})

/**
 * The deposits of `tokenId` waiting in a Safe's queue, read off their proofs.
 * A deposit's public signals are (commitment, tokenId, value, context), four
 * adjacent words in the calldata whether the Entrypoint or a PPRouter is
 * called, and batched or not. A stray match elsewhere only costs a skipped index.
 */
export function queuedDeposits(q: SafeQueue, tokenId: string): { commitment: bigint; value: bigint }[] {
  const tok = BigInt(tokenId).toString(16).padStart(64, '0')
  const found: { commitment: bigint; value: bigint }[] = []
  for (const { data } of q.queued) {
    for (let i = data.indexOf(tok); i !== -1; i = data.indexOf(tok, i + 1)) {
      const before = data.slice(i - 64, i)
      const after = data.slice(i + 64, i + 128)
      if (i < 64 || after.length < 64 || !/^[0-9a-f]+$/.test(before + after)) continue
      found.push({ commitment: BigInt(`0x${before}`), value: BigInt(`0x${after}`) })
    }
  }
  return found
}
