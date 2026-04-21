# Hashrate Derivative on Liquid — MVP Architecture

## 1. Instrument

**Cash-settled hashrate forward** on Liquid Network.

- **Underlying**: Bitcoin network difficulty at a pre-agreed settlement height (MVP). Later: cumulative block rewards, implied hashrate, fees.
- **Settlement**: bilateral L-BTC transfer between miner (seller) and buyer, capped by posted collateral.
- **Non-deliverable**: no rerouting of physical pool payouts in v0. Pure financial instrument — this sidesteps the hardest piece of Alkimiya's design and bootstraps faster.

### Payoff

At maturity height `H`, oracle attests to realized difficulty `D_H`.

```
payoff_to_buyer = clamp((D_H - strike) * notional, -collateral, +collateral)
```

Buyer is long difficulty (expects it to rise → miner pays). Miner is short (hedges against difficulty rising). Symmetric collateral from each side bounds losses.

## 2. Why Liquid

- **Asset issuance** — each contract series = a Liquid asset ("SILICA-<id>"). Tradable, confidential-amount on Liquid secondary markets.
- **Tapscript introspection** — `OP_INSPECTOUTPUTVALUE`, `OP_INSPECTOUTPUTSCRIPTPUBKEY` enforce exact output structure at settlement. No need for on-chain price feeds inside the script — the covenant verifies the oracle-signed outcome and computes the split.
- **64-bit arithmetic** — `OP_ADD64`, `OP_MUL64`, `OP_SUB64` handle sats/difficulty math natively.
- **OP_CHECKSIGFROMSTACK** — verify oracle signatures on arbitrary messages inside the script.
- **1-minute blocks, federated finality** — tighter settlement windows than Bitcoin mainnet.
- **L-BTC** — collateral and payouts denominated in BTC-pegged asset, not USDC/ETH. Different buyer pool than Ethereum-based Alkimiya.

Simplicity would strengthen correctness guarantees but is not required for v0. The tapscript covenant is auditable in <50 opcodes.

## 3. Components

```
┌───────────────┐       ┌──────────────────┐       ┌────────────────┐
│   Oracle      │──────▶│  Attestation     │──────▶│  Settlement    │
│  (difficulty) │ signs │  (schnorr sig)   │ input │  Transaction   │
└───────────────┘       └──────────────────┘       └────────────────┘
                                                            │
                                                            ▼
┌───────────────┐       ┌──────────────────┐       ┌────────────────┐
│  Miner        │──────▶│  Contract        │──────▶│  Escrow UTXO   │
│  (short)      │  col. │  Construction    │       │  (tapscript +  │
└───────────────┘       │  (PSET builder)  │       │   silica asset)│
                        └──────────────────┘       └────────────────┘
┌───────────────┐              ▲
│  Buyer        │──────────────┘
│  (long)       │  collateral
└───────────────┘
```

### 3.1 `oracle` crate

- Polls a Bitcoin data source (mempool.space REST, or bitcoind RPC) for difficulty at each retargeting period.
- Holds a persistent schnorr keypair. Publishes the xonly public key.
- Signs attestation message `H(contract_id || settlement_height || realized_difficulty)`.
- Exposes HTTP endpoint `/attest?contract_id=...&height=...` returning `{realized, signature}`.
- **MVP**: single federated oracle. **v1**: n-of-m signers, outcome-specific nonce commitment (proper DLC).

### 3.2 `contract` crate

Pure library, no network:

- `ContractParams` — strike, notional, collateral, maturity, oracle pubkey, miner/buyer payout scripts.
- `settlement_tapscript(params) -> Script` — builds the covenant leaf.
- `escrow_address(params) -> Address` — P2TR with:
  - Internal key = miner+buyer MuSig2 aggregate (cooperative branch, anytime)
  - Script path = settlement covenant (after maturity height)
- `build_issuance_pset()` — mints `notional` units of the silica asset, funds escrow.
- `build_settlement_pset(params, attestation)` — constructs the settlement tx, binds realized difficulty via oracle sig, splits outputs per payoff.

### 3.3 `cli` crate

Orchestrates end-to-end flow:

```
hrd oracle serve --key oracle.key --port 8080
hrd contract new --strike 120T --notional 1000 --collateral 0.5 --maturity <height>
hrd contract fund --contract <id> --role miner
hrd contract fund --contract <id> --role buyer
hrd contract settle --contract <id>  # pulls attestation, builds settlement tx
```

## 4. Settlement Tapscript (the covenant)

Witness (bottom of stack first):

```
<oracle_sig>         # schnorr sig over attestation message
<realized_diff>      # the realized difficulty, as LE64
```

Script (conceptual — actual asm uses OP_SUCCESSxxx opcodes):

```
# 1. Rebuild the attestation message and verify oracle signed it
<realized_diff>                          # push realized
OP_DUP                                   # keep one for math
<contract_id> <maturity_height>          # context, pushed as immediates
OP_CAT OP_CAT                            # msg = contract_id || height || realized
OP_SHA256
<oracle_xonly_pubkey>
OP_ROT                                   # stack: sig, msg_hash, pubkey → reorder
OP_CHECKSIGFROMSTACKVERIFY

# 2. Compute payoff (LE64 arithmetic)
OP_SCRIPTNUMTOLE64
<strike_le64> OP_SUB64 OP_VERIFY         # verify no overflow
<notional_le64> OP_MUL64 OP_VERIFY
# clamp: if > collateral → collateral; if < -collateral → -collateral
OP_DUP <collateral_le64> OP_GREATERTHAN64 OP_IF
    OP_DROP <collateral_le64>
OP_ENDIF
OP_DUP <neg_collateral_le64> OP_LESSTHAN64 OP_IF
    OP_DROP <neg_collateral_le64>
OP_ENDIF
# payoff_to_buyer on stack

# 3. Enforce output structure
OP_DUP <collateral_le64> OP_ADD64 OP_VERIFY  # buyer_take = collateral + payoff
# miner_take = 2*collateral - buyer_take
<two_collateral_le64> OP_OVER OP_SUB64 OP_VERIFY

# stack: miner_take, buyer_take
0 OP_INSPECTOUTPUTSCRIPTPUBKEY <miner_spk_hash> OP_EQUALVERIFY
0 OP_INSPECTOUTPUTVALUE OP_DROP OP_EQUALVERIFY  # miner output value == miner_take
1 OP_INSPECTOUTPUTSCRIPTPUBKEY <buyer_spk_hash> OP_EQUALVERIFY
1 OP_INSPECTOUTPUTVALUE OP_DROP OP_EQUALVERIFY  # buyer output value == buyer_take
OP_INSPECTLOCKTIME <maturity_height> OP_GREATERTHANOREQUAL VERIFY
OP_TRUE
```

Properties:
- No trusted party can steal: tx outputs must match the oracle-determined split.
- Oracle can only *choose which outcome* (and is bonded off-chain by reputation / slashing in v1).
- Cooperative path via MuSig2 internal key lets parties close early for any split they agree on, leaking no contract details on-chain (privacy win).

## 5. Trust model

| Party     | Trust assumption                                                          |
| --------- | ------------------------------------------------------------------------- |
| Oracle    | Honest majority in v1 federation (MVP: single trusted attestor).          |
| Miner     | Posts collateral. Cannot steal — covenant enforces split.                 |
| Buyer     | Posts collateral. Cannot steal — covenant enforces split.                 |
| Liquid fed| Standard Liquid federation trust (peg, block signing).                    |

Oracle is the weak point. Mitigations for later:
- DLC with oracle signing scalar per-outcome → stops oracle from signing multiple outcomes.
- Multi-oracle threshold attestation.
- On-chain collateral for the oracle, slashable on contradictory signatures.

## 6. MVP scope

**In scope:**
- Oracle daemon with HTTP API, schnorr attestations.
- Contract library: tapscript construction, PSET building.
- CLI orchestrating issuance, funding, cooperative close, covenant settlement.
- Unit tests for script correctness, oracle signing, PSET construction.
- Testnet walkthrough in README.

**Out of scope for v0:**
- DLC adaptor signatures (cooperative-happy-path works with signed 2-of-2).
- Secondary market integration (silica tokens are standard Liquid assets, tradeable via any Liquid DEX/tool).
- Structured products engine (Alkimiya's "Part II" — deferred).
- Pool-integrated reward redirection (deferred indefinitely unless natural demand emerges).
- Multi-oracle federation (single trusted oracle for v0).

## 7. Deployment path

1. Run oracle against Liquid testnet + Bitcoin testnet difficulty.
2. Two test wallets fund escrow with tL-BTC.
3. Settle via covenant, verify expected payout on-chain.
4. Second pass with cooperative close.
5. Migrate to mainnet Liquid, real BTC difficulty, small notionals.
6. Open to external miners/buyers.
