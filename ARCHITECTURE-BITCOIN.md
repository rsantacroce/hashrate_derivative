# Bitcoin-only hashrate derivative — architecture (DLC variant)

Companion to [ARCHITECTURE.md](ARCHITECTURE.md). Same product (cash-settled
hashrate forward between a miner and a buyer, settled against an oracle's
difficulty attestation), but on Bitcoin L1 — **no covenants, no soft forks,
no federated sidechain**.

## The fundamental shift

The Liquid design uses a covenant: the script inspects its own outputs and
enforces the split arithmetically. Bitcoin script cannot do that. Instead
we pre-sign every possible outcome transaction up front, using adaptor
signatures keyed to the oracle's future attestation. The oracle reveals a
scalar at maturity; that scalar unlocks exactly one of the pre-signed
transactions. This is the **Discreet Log Contract** (DLC) pattern.

| Aspect | Liquid (covenant) | Bitcoin (DLC) |
|---|---|---|
| Script enforces split | Yes, at spend time | No — split is pre-committed in CET set |
| Soft fork required | No (tapscript introspection already live) | No (schnorr + taproot only) |
| Outcome space | Continuous (64-bit arithmetic) | Discrete (must quantize into buckets) |
| Setup ceremony | One-shot tx, no pre-signing | Multi-round offer/accept/sign before funding |
| Both parties online for setup | No | **Yes, mandatory** |
| On-chain footprint | 1 funding + 1 settlement | 1 funding + 1 CET (one of N pre-signed) |
| Oracle trust | Single signer (MVP) | Single signer (same MVP assumption) |
| Privacy | Settlement tx reveals script & covenant | CET reveals only as a 2-of-2 taproot spend |
| Refund path | Cooperative key-path | Pre-signed timelocked refund tx |

Footnote on privacy: the cooperative (key-path) exit on Liquid is fully
indistinguishable from a vanilla taproot spend; the covenant is only
revealed when script-path is taken. Bitcoin DLCs are always taproot
key-path (MuSig2 2-of-2), so CETs look like ordinary payments — *better*
privacy at the cost of setup complexity.

## Payoff discretization

The Liquid design works in continuous `i64` sats. Bitcoin DLCs need a
finite outcome set. Two knobs:

- `bucket_count`: how many outcomes. Each bucket ⇒ one Contract Execution
  Transaction (CET) ⇒ two adaptor signatures (one per party).
- `bucket_range`: `[lo, hi]` covering the plausible realized difficulty.
  Outside the range, clamp to the edge bucket.

MVP target: `bucket_count = 128`, roughly ±2σ around strike. That's
256 adaptor sigs total — a few kilobytes, negotiable in seconds. Numeric
DLC encoding (digit-decomposition, logarithmic outcome trees) is a
nice-to-have for v1; **enum-style encoding is the MVP**.

Given realized difficulty `d`:

```
bucket_index = clamp(
    floor((d - lo) / bucket_width),
    0,
    bucket_count - 1
)
bucket_midpoint = lo + (bucket_index + 0.5) * bucket_width
payoff_split = compute_split(params, bucket_midpoint)
```

`compute_split` is **literally the same function** as in the Liquid crate,
which is a useful tell that the payoff math and the settlement mechanism
are cleanly separated.

## Protocol

### Setup (all off-chain, pre-funding)

1. **Oracle announcement.** Oracle publishes
   `(contract_id, maturity_height, R, P_oracle, outcomes[])` — a fresh
   schnorr nonce point `R`, its long-term pubkey, and the list of outcome
   messages it commits to signing exactly one of at maturity.

2. **Offer (miner).** Miner constructs:
   - Contract params (strike, notional, collateral, bucket grid)
   - Their funding input(s) and change address
   - Their CET payout address
   - Their funding pubkey (for the 2-of-2 MuSig2 funding output)
   - A refund-tx timelocked ~24h past maturity, pre-signed by miner
   - An adaptor signature per CET, encrypted under
     `T_i = R - H(R || P_oracle || outcome_i) * P_oracle`
   Sends to buyer.

3. **Accept (buyer).** Buyer reviews, mirrors the offer with their own
   inputs + pubkey + refund partial sig + adaptor sigs. Sends to miner.

4. **Sign (miner).** Miner completes the funding tx signature and
   broadcasts. Both parties now have everything needed to complete any
   CET on maturity.

### Settlement

- Oracle publishes `s_outcome = k - H(R || P_oracle || outcome) * x_oracle`
  (a standard BIP-340 signature scalar). Anyone can verify against
  the original announcement.
- Either party: `s_full = s_counterparty_adaptor + s_outcome` yields a
  valid schnorr signature for the matching CET. Combined with their own
  regular signature → valid 2-of-2 MuSig2 → broadcast.

### Refund path

If the oracle goes silent (never attests), the pre-signed refund tx
becomes valid after `maturity_height + refund_delay` (~144 blocks). Both
parties get their collateral back, minus fees.

## Trust model

Strictly weaker assumptions than Liquid — there is no functionary
federation. In exchange:

- **Setup liveness.** Both counterparties must be online and complete the
  offer/accept/sign handshake. Drop-out before funding ⇒ no contract
  opens. Drop-out after funding is fine — all CETs and the refund are
  already signed.
- **Oracle trust** is identical to Liquid MVP: single schnorr key,
  compromise ⇒ one side drained. DLC oracle federation (threshold schnorr
  or Fiat-Shamir-based proofs) is a v1 drop-in.
- **Oracle double-signing** is blamable in DLC (oracle can be
  cryptographically proven to have signed two contradictory outcomes —
  useful for reputation, not for automated recovery).
- **Bitcoin base layer.** No sidechain functionaries. Pure PoW finality.

## Crate layout (parallel to Liquid crates, not a replacement)

```
crates/
  contract/              # Liquid (existing)
  oracle/                # Liquid oracle (existing)
  cli/                   # hrd (existing)

  contract-btc/          # NEW — Bitcoin DLC primitives
    params.rs            # ContractParams + BucketGrid
    payoff.rs            # re-exports Liquid compute_split (same math)
    bucket.rs            # realized → bucket_index → midpoint
    announcement.rs      # oracle announcement + attestation wire format
    adaptor.rs           # schnorr adaptor sign / verify / decrypt / extract
    cet.rs               # CET transaction builder
    funding.rs           # 2-of-2 MuSig2 funding output
    refund.rs            # timelocked refund tx
    session.rs           # Offer / Accept / Sign message types

  oracle-btc/            # NEW — oracle with pre-committed nonce
    announcement.rs      # picks fresh R per contract, publishes, persists
    attestation.rs       # signs the attested outcome only
    main.rs              # hrd-oracle-btc HTTP daemon

  cli-btc/               # NEW — hrd-btc
    main.rs              # subcommands: announce, offer, accept, sign,
                         # execute, refund, simulate
```

`contract-btc::payoff` re-exports Liquid's `compute_split` — same payoff
curve, same tests. Only the settlement mechanism changes.

## MVP scope (what we ship on this branch)

- Contract params + bucket grid (`contract-btc/params.rs`,
  `contract-btc/bucket.rs`)
- Enum-style oracle announcement + attestation (`oracle-btc`)
- Schnorr adaptor sig primitives (`contract-btc/adaptor.rs`) built
  directly on rust-secp256k1 — no external adaptor-sig dependency
- CET builder + MuSig2 2-of-2 funding (`contract-btc/{cet,funding}.rs`)
- Pre-signed timelocked refund (`contract-btc/refund.rs`)
- Offer/Accept/Sign JSON message types + validation (`session.rs`)
- CLI with the full ceremony (`cli-btc`)
- Regtest walkthrough in README-BITCOIN.md

## v1 (explicitly deferred)

- **Numeric DLC encoding** (CFD-digit-decomposition) — shrinks CET sets
  from O(bucket_count) to O(log bucket_count).
- **Oracle federation** — threshold schnorr across multiple attesters.
- **Lightning-native settlement** — channel-factory style DLCs
  (LN-penalty-spared), experimental today.
- **Streaming attestations** (per-block difficulty) for continuous
  settlement products.
