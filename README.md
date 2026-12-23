# moneysurfer

Lightweight CLI for [Privacy Pools](https://privacypools.com) V1 and V2.

```
moneysurfer [v1|v2] <command> ...
```

## Features

- Full V1 and V2 support: V1 on Ethereum, Optimism and Arbitrum; V2 on Ethereum, Optimism, Base, Arbitrum and BNB Chain
- One seed per protocol
- V1: nothing is sent to the ASP
- V2: every deposit tells the ASP its amount and secret, encrypted so only the ASP can read
  it. privacypools.com does the same: it is how the ASP approves deposits
- Withdraw via a relayer, yourself, or a Safe; ragequit if unapproved
- Local prover in pure JS, everything simulated before sending
- Sign with Frame, a private key or a keystore
- Minimal and security audited dependencies, bundled in: an install adds one package
- Node runs the sources as they are; only the published bundle is built

## Install

```sh
pnpm i -g moneysurfer
```

Then fetch the circuits and make a seed:

```sh
moneysurfer setup
moneysurfer init
```

## Usage

### V1

```sh
moneysurfer pools
moneysurfer deposit usdc 100 --chain optimism
moneysurfer balance
moneysurfer withdraw usdc 50 0xRecipient --chain optimism
```

A deposit can be withdrawn once the ASP approves it (up to 7 days); until then
`ragequit` returns it publicly.
V1 supports `--dry-run` only for `withdraw`.

### V2

A withdrawal goes through 0xbow's relayer, which pays the gas and takes its fee out of
`<amount>`. A wrapped asset (ppETH, ppUSDC, ppUSDT) is redeemed on the way out, as the app
does it, so `<to>` gets ETH, USDC or USDT. With `--self` or `--safe` you submit it instead,
and then `<to>` has to be the submitter unless the asset is wrapped: the pool pays
`msg.sender`, and only a relayer's contract or the asset's router splits the payout.
Safe proposals normally go after the last queued nonce. To replace a pending proposal, repeat
the command with `--safe SAFE_ADDRESS --safe-nonce 5` and the corrected arguments. Both proposals
can stay visible until one executes. The replacement needs its own signatures.

`--safe` also spends the Safe's own notes; add `--owner ADDR` to have it submit a withdrawal of
ADDR's notes instead, proposed by any owner or delegate.

```sh
moneysurfer v2 setup
moneysurfer v2 init                # --from-wallet derives the seed the app would
moneysurfer v2 register            # a Keystore leaf; required before spending
moneysurfer v2 pools
moneysurfer v2 deposit usdc 10.02
moneysurfer v2 withdraw ppusdc 5 0xRecipient
```

`--chain optimism`, `base`, `arbitrum` or `bnb` uses that chain, with a seed's notes kept
apart from its mainnet ones. Each chain reads through a default public RPC, and
`--rpc-url` (or `MONEYSURFER_RPC`) with a key of your own replaces it. Like V1's, it
reads every other chain when no `--chain` is given, and an `--rpc-url` serves the chain it is on.

V2 withdrawals use one approved note when possible and combine up to five in one
transaction when needed. `all` spends **all approved, spendable notes** for the asset.
If there are more than five, select a subset with `--id`, for example
`moneysurfer v2 withdraw ppeth all 0xRecipient --id 1,2,3,4`.
The first multi-note withdrawal downloads and verifies the required circuit.

Use the ID shown by `balance` for `--id`. If concurrent deposits share an index,
each has a separate ID, e.g. `1` and `1.2`.

In both, `balance` reads only the chains the seed has found notes on or deposited to, once it
knows of any. `--chain` always reads the selected chain; `--all-chains` reads every chain.

Run `moneysurfer help` for all commands and options.

## License

MPL-2.0
