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
- V2: transfer privately to another registered account, through a relayer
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

### V2

A withdrawal goes through 0xbow's relayer, which pays the gas and takes its fee out of
`<amount>`. A wrapped asset (ppETH, ppUSDC, ppUSDT) is redeemed on the way out, as the app
does it, so `<to>` gets ETH, USDC or USDT. With `--self` or `--safe` you submit it instead,
and then `<to>` has to be the submitter unless the asset is wrapped: the pool pays
`msg.sender`, and only a relayer's contract or the asset's router splits the payout.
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

`transfer` pays another registered account a note inside the pool, as the app's Send does.
The note is sealed to the viewing key the recipient put in the Keystore, the change stays
yours as a new note, and only the relayer's fee leaves the pool. An address that has not
registered on that chain is refused. It proves with `transact_1x2`, which `setup` does not
fetch by default. `balance` does not list notes sent to you yet; the app finds them.

```sh
moneysurfer v2 setup transact_1x2
moneysurfer v2 transfer ppeth 0.1 0xRecipient
```

`--chain optimism`, `base`, `arbitrum` or `bnb` uses that chain, with a seed's notes kept
apart from its mainnet ones. Each chain reads through a default public RPC, and
`--rpc-url` (or `MONEYSURFER_RPC`) with a key of your own replaces it. Like V1's, it
reads every other chain when no `--chain` is given, and an `--rpc-url` serves the chain it is on.

In both, `balance` reads only the chains the seed has found notes on or deposited to, once it
knows of any; `--all-chains` reads every chain, for a seed used from another machine.

Run `moneysurfer help` for all commands and options.

## License

MPL-2.0
