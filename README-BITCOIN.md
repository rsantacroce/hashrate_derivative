# hrd-btc — hashrate derivative on Bitcoin (DLC)

Companion to the Liquid version — same product, Bitcoin L1 only. Uses
**Discreet Log Contracts** (DLC) instead of covenants, so no soft fork
is required.

- Design rationale: [ARCHITECTURE-BITCOIN.md](ARCHITECTURE-BITCOIN.md)
- Liquid version: [ARCHITECTURE.md](ARCHITECTURE.md), [README.md](README.md)

## Status — MVP scaffold

**Builds and runs; the ceremony crypto is a skeleton.** The design,
message types, crate layout, bucket/payoff math, oracle announcement
publishing, funding-address derivation, CET and refund builders, and
CLI subcommand surface are all in place and tested (16 tests green).

The `sign_adaptor / verify_adaptor / decrypt_adaptor / extract_oracle_scalar`
bodies in `crates/contract-btc/src/adaptor.rs` are deliberately stubbed
pending a careful implementation with BIP-340 parity handling — see the
module docs for why. The same applies to the `/attest` endpoint's
BIP-340-sign-with-fixed-nonce routine in `hrd-oracle-btc`.

Everything non-crypto can be exercised today.

## What's in the box (new this branch)

- `crates/contract-btc` — DLC primitives: params + bucket grid,
  announcement/attestation wire formats, adaptor-sig API skeleton,
  CET builder, funding (P2TR NUMS + 2-of-2 tapscript leaf), refund,
  offer/accept/sign session types.
- `crates/oracle-btc` — `hrd-oracle-btc` HTTP daemon. Persists
  per-contract nonces, signs announcements, enforces no-double-sign.
- `crates/cli-btc` — `hrd-btc` with `keygen | announce | new |
  address | offer | accept | sign | execute | refund | simulate`.

## Build

```
cargo build
cargo test
```

## Smoke-test the non-crypto path (stub oracle)

```sh
# Run the oracle.
./target/debug/hrd-oracle-btc \
  --key /tmp/hrd-btc/oracle.key \
  --store /tmp/hrd-btc/store.json \
  --bind 127.0.0.1:8766 \
  --source stub:120000000 &

mkdir -p /tmp/hrd-btc && cd /tmp/hrd-btc
hrd-btc keygen --path miner.sk   # prints xonly pubkey
hrd-btc keygen --path buyer.sk

# Contract-opening: ask oracle for an announcement.
hrd-btc announce \
  --contract-id $(openssl rand -hex 32) \
  --maturity-height 4000000 \
  --bucket-count 16 \
  --oracle-url http://127.0.0.1:8766

# Assemble a contract around it.
hrd-btc new \
  --announcement announcement.json \
  --strike 120000000 --notional 10 --collateral 50000000 \
  --refund-delay 144 \
  --grid-lo 100000000 --grid-hi 140000000 \
  --miner-destination  "script:0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  --buyer-destination  "script:0014bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" \
  --miner-funding-xonly <miner_xonly> \
  --buyer-funding-xonly <buyer_xonly> \
  --network regtest

# Print the 2-of-2 funding address and the funding amount per side.
hrd-btc address

# Dry-run the payoff, including quantization drift vs. the true curve.
hrd-btc simulate --realized 125000000
```

`hrd-btc offer`, `accept`, `sign`, `execute`, `refund` currently return
"not yet implemented" — they depend on the adaptor-sig code. Implementing
them against the API shape in `session.rs` is the next step.

## Regtest walkthrough (when ceremony lands)

Skeleton — filling in when the adaptor crypto ships. The shape will be:

1. Spin up a `bitcoind -regtest` and mine 101 blocks to fund both wallets.
2. `hrd-oracle-btc --source stub:N` with a realized value that lands mid-grid.
3. Miner: `hrd-btc announce` → `hrd-btc new` → `hrd-btc offer`. Share
   `offer.json` with buyer.
4. Buyer: verify offer → `hrd-btc accept`. Share `accept.json` with miner.
5. Miner: `hrd-btc sign`. Funding tx goes on-chain.
6. At maturity: `hrd-btc execute --attestation …` on either side.
7. Alternatively (if oracle silent): `hrd-btc refund` after the timelock.

## Why Bitcoin vs. Liquid?

| | Liquid covenant | Bitcoin DLC |
|---|---|---|
| Soft fork needed | No (tapscript introspection already live) | No (schnorr + taproot only) |
| Outcome space | Continuous | Discrete (must quantize) |
| Setup ceremony | One-shot, no pre-signing | Multi-round, both parties online |
| Trust | Liquid functionary federation + oracle | Oracle only |
| On-chain privacy | Script-path reveals covenant | CETs look like vanilla 2-of-2 spends |
| MVP maturity | Full end-to-end working | Scaffold — adaptor crypto stubbed |

Pick Liquid if you want to ship tomorrow and can accept the functionary
trust assumption. Pick Bitcoin-DLC if you want pure L1 settlement and
are willing to finish the adaptor-sig implementation.
