# hrd-btc — hashrate derivative on Bitcoin (DLC)

Companion to the Liquid version — same product, Bitcoin L1 only. Uses
**Discreet Log Contracts** (DLC) instead of covenants, so no soft fork
is required.

- Design rationale: [ARCHITECTURE-BITCOIN.md](ARCHITECTURE-BITCOIN.md)
- Liquid version: [ARCHITECTURE.md](ARCHITECTURE.md), [README.md](README.md)

## Status — MVP functional

Schnorr adaptor signatures, BIP-341 tapscript sighashing, and the full
offer / accept / sign / execute / refund ceremony are implemented and
exercised by 23 tests in `contract-btc`. A live smoke test against the
oracle produces broadcast-ready CET and refund transactions with witnesses
that carry valid BIP-340 signatures under both parties' funding keys.

The one piece still punted is coordinated funding-tx construction: the
user creates the 2-of-2 funding UTXO externally (with `bitcoin-cli`)
and passes its outpoint + amount into `hrd-btc offer`. PSBT-based
cooperative funding would be the natural follow-up.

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

## Ceremony walkthrough

1. `hrd-oracle-btc --source stub:N` — oracle online.
2. `hrd-btc keygen` (both sides) → xonly funding keys.
3. `hrd-btc announce …` → `announcement.json` (shared).
4. `hrd-btc new …` → `contract.json` (shared).
5. `hrd-btc address` → 2-of-2 funding address. User sends
   `2·collateral + fee` sats to it externally. Record `<txid, vout,
   amount>` of the resulting UTXO.
6. Miner: `hrd-btc offer --funding-sk miner.sk --funding-txid <…>
   --funding-vout <…> --funding-amount <…>` → `offer.json`.
7. Buyer: `hrd-btc accept --funding-sk buyer.sk` (verifies miner's
   bundle, produces buyer's) → `accept.json`.
8. Miner: `hrd-btc sign` (verifies buyer's bundle) → `sign.json`.
9. At maturity, either side: `POST /attest` to the oracle →
   `attestation.json`. Then `hrd-btc execute --attestation …` emits
   the signed CET hex for external broadcast.
10. Or, past `maturity + refund_delay`: `hrd-btc refund` emits the
    signed refund hex.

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
