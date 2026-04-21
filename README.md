# hrd — hashrate-derivative MVP on Liquid

A minimal, working implementation of a cash-settled hashrate forward on the
Liquid Network. Two counterparties (a miner hedging difficulty and a buyer
taking directional exposure) lock L-BTC into a taproot escrow whose
script-path enforces a covenant: at maturity, a signed oracle attestation of
the realized difficulty decides the deterministic payout split.

Design and motivation are in [ARCHITECTURE.md](ARCHITECTURE.md). This README
is the walkthrough.

## What's in the box

- `crates/contract` — pure library. Payoff math, the settlement tapscript,
  taproot escrow derivation, and unsigned settlement-tx construction. No
  network, no wallet.
- `crates/oracle` — HTTP oracle (`hrd-oracle`). Fetches difficulty from
  mempool.space (or a stub), signs schnorr attestations over
  `(contract_id || maturity_height || realized)`.
- `crates/cli` — `hrd` command-line orchestrator. Builds contract artifacts,
  computes escrow addresses, fetches attestations, and emits unsigned
  settlement transactions in hex.

The CLI is deliberately thin: it does not talk to a Liquid node. Funding,
blinding, fee estimation and broadcast are delegated to `elements-cli` or
`lwk_cli`.

## Status

MVP — single trusted oracle, unilateral settlement path, cooperative
key-path uses a plain x-only pubkey (drop-in slot for MuSig2 aggregation in
v1). 18 tests green; smoke-tested end to end against the local oracle.

## Build

```
cargo build
cargo test
```

## End-to-end demo (stub oracle, local)

Everything below runs offline — no Liquid node, no real mempool.space calls.
The stub oracle returns a fixed difficulty you set at startup.

```sh
# 1. Start the oracle with a stub difficulty (anything; 120_000_000 means
#    "realized == strike" in the demo, so both sides recover collateral).
./target/debug/hrd-oracle \
  --key /tmp/oracle.key \
  --bind 127.0.0.1:8765 \
  --source stub:120000000 &

# 2. Generate miner & buyer keys.
mkdir -p /tmp/hrd-demo && cd /tmp/hrd-demo
hrd keygen --path miner.sk   # prints xonly pubkey — save it
hrd keygen --path buyer.sk

# 3. Create the contract artifact. For a real deploy, pass real Liquid
#    testnet addresses; for local smoke-tests, "script:<hex>" dodges the
#    blech32 checksum requirement.
hrd new \
  --contract-id $(openssl rand -hex 32) \
  --strike 120000000 \
  --notional 10 \
  --collateral 50000000 \
  --maturity-height 4000000 \
  --oracle-url http://127.0.0.1:8765 \
  --miner-destination  "script:0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  --buyer-destination  "script:0014bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" \
  --cooperative-key    <miner_xonly_from_step_2> \
  --network testnet \
  --out contract.json

# 4. Print the escrow address. Each side funds `collateral_sats` into it.
hrd address --contract contract.json

# 5. At/after maturity, fetch the signed attestation. The CLI verifies the
#    signature before persisting.
hrd attest \
  --contract contract.json \
  --oracle-url http://127.0.0.1:8765 \
  --out attestation.json

# 6. Dry-run the payoff for any hypothetical realized value.
hrd simulate --contract contract.json --realized 125000000

# 7. Build the unsigned settlement tx. Pipe the hex into a wallet to attach
#    a fee output, blind, and broadcast.
hrd settle \
  --contract contract.json \
  --attestation attestation.json \
  --escrow-txid <escrow_funding_txid> \
  --escrow-vout <vout> \
  --lbtc-asset  <32-byte L-BTC asset id for the target network>
```

## Testnet walkthrough (real Liquid testnet)

The shape is identical to the stub flow. The differences:

1. **Oracle source.** Run the oracle with `--source mempool-testnet` (or
   `mempool-mainnet` — the oracle signs whatever difficulty source it is
   told to trust; it does not verify that the network you settle on matches).
2. **Maturity.** Pick a `--maturity-height` near a real testnet retarget
   boundary. The oracle refuses to attest before the tip reaches it.
3. **Destinations.** Use real blech32 Liquid testnet addresses
   (`tex1q...`, `tex1p...`) instead of `script:<hex>`.
4. **Cooperative key.** For MVP, any x-only pubkey controlled by one
   party works (key-path spends are a trust shortcut, not a security
   assumption). Replace with a MuSig2 aggregate key when v1 lands.
5. **L-BTC asset id.** Liquid testnet L-BTC is
   `144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49`.
   Liquid mainnet L-BTC is
   `6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d`.
6. **Funding.** Both sides send exactly `collateral_sats` of L-BTC to the
   escrow address `hrd address` prints. They can send in one tx or two;
   the settlement covenant inspects only the total value and the two
   deterministic outputs.
7. **Broadcast.** Take the hex from `hrd settle`, hand it to `elements-cli`
   or `lwk_cli` to attach a fee output, blind, and send.

Sanity-check any step with `hrd simulate` — the payoff is pure arithmetic
over `(realized, strike, notional, collateral)` and can be replayed
without touching the chain.

## Payoff

```
raw_payoff_to_buyer = (realized - strike) * notional_sats_per_unit
clamped             = max(-collateral_sats, min(+collateral_sats, raw_payoff))

buyer_sats = collateral_sats + clamped
miner_sats = collateral_sats - clamped
```

Both sides post `collateral_sats`; `2 * collateral_sats` is locked and
fully paid out at settlement. The sum is invariant — no dust, no
residue. `realized`, `strike` and `notional_sats_per_unit` are all `i64`
in the same scaled units (the oracle publishes difficulty × 1e-6 to fit
in i64 safely).

## Trust model (MVP)

- **Oracle** is a single signing key. Compromise ⇒ counterparty can be
  drained via a fake attestation. This is the MVP's primary trust
  assumption and the first thing v1 replaces (DLC with oracle federation
  or threshold schnorr).
- **Liquid functionaries** sign the federated 1-minute blocks — trusted
  for censorship-resistance and peg integrity, same as any Liquid asset.
- **Counterparties** cannot rug each other once funded. The covenant in
  `crates/contract/src/script.rs` enforces the split bit-for-bit; the only
  way out is a cooperative key-path signature from both sides.

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full trust / threat model
and the v1 roadmap (MuSig2, DLC oracle, liquidity).

## Repo layout

```
crates/
  contract/      # pure library: params, payoff, script, escrow, settlement
  oracle/        # hrd-oracle binary + difficulty sources
  cli/           # hrd binary
ARCHITECTURE.md  # design doc
```
