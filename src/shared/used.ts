// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 v1rtl, moneysurfer: https://app.radicle.at/nodes/seed.radicle.at/rad:z3J1GzkKpv3WsrvvJ2vu8XP3PRDDr
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

/**
 * The chains a seed has notes on, so `balance` reads those and not every one:
 * a sync of a chain never used is minutes of logs, and the one keyless
 * provider some chains have may be out of quota. Written when a balance finds
 * notes or a deposit goes out. Each protocol keeps its own file in its own
 * home, under a key that says which seed (and, for V2, which owner) it is for
 * without revealing anything a spend needs.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const file = (home: string) => join(home, 'chains.json')

function readAll(home: string): Record<string, number[]> {
  return existsSync(file(home)) ? JSON.parse(readFileSync(file(home), 'utf8')) : {}
}

export function markUsed(home: string, key: string, chainId: number): void {
  const all = readAll(home)
  if (all[key]?.includes(chainId)) return
  all[key] = [...(all[key] ?? []), chainId].sort((a, b) => a - b)
  mkdirSync(home, { recursive: true, mode: 0o700 })
  writeFileSync(file(home), `${JSON.stringify(all, null, 2)}\n`)
}

/**
 * The chains `balance` reads: those the seed has used, once there are any;
 * until then, and with --all-chains, every one given.
 */
export function usedOf<T extends { chainId: number }>(home: string, key: string, chains: T[], all: boolean): T[] {
  const used = all ? [] : (readAll(home)[key] ?? [])
  return used.length ? chains.filter((c) => used.includes(c.chainId)) : chains
}
