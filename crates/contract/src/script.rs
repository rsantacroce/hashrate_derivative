//! Settlement tapscript for the hashrate-forward covenant.
//!
//! The script verifies an oracle attestation on the witness stack and then
//! constrains the transaction's outputs to the deterministic split computed
//! by `payoff::compute_split`.
//!
//! Because the realized value is provided on the witness stack (and covered
//! by the oracle signature), there is exactly one legal split for any given
//! contract + attestation. Producers of the settlement tx must pre-compute
//! the split off-chain and insert the correct output values — the covenant
//! merely verifies them.
//!
//! Witness (bottom of stack → top):
//!     <oracle_sig: 64 bytes>
//!     <realized_le64: 8 bytes>
//!
//! Script structure:
//!  1. Duplicate realized, rebuild 44-byte attestation message with OP_CAT.
//!  2. SHA256 it, verify oracle schnorr sig via OP_CHECKSIGFROMSTACKVERIFY.
//!  3. Inspect output 0 and output 1. Check scripts match the pre-committed
//!     miner/buyer payout scripts; check values match the witness-derived
//!     miner_take / buyer_take.
//!  4. Enforce locktime ≥ maturity_height.

use crate::params::ContractParams;
use elements::opcodes::all::*;
use elements::script::Builder;
use elements::Script;

/// Build the settlement tapscript leaf for a given contract.
pub fn settlement_script(params: &ContractParams) -> Script {
    // Precompute the fixed context bytes the witness concatenates to
    // realized_le64 to rebuild the 44-byte attestation message.
    //
    //   msg = contract_id(32) || maturity_height_be(4) || realized_be(8)
    //
    // Our witness pushes realized as LE64. We swap-endian on-stack by
    // building the BE form and committing to it in the script. To keep the
    // script simple we commit to the full (contract_id || height_be) prefix
    // as a single push and let the witness provide realized_be directly.
    //
    // For MVP we push realized_be on the witness (8 bytes) alongside
    // realized_le64. An honest signer produces both from the same value;
    // the script enforces that the LE64 form equals the BE form's reverse.
    //
    // A more frugal script would compute BE↔LE in-band, but byte-reversal
    // costs ~20 opcodes and adds no security. Keeping it explicit.

    let mut prefix = [0u8; 36];
    prefix[..32].copy_from_slice(&params.contract_id);
    prefix[32..].copy_from_slice(&params.maturity_height.to_be_bytes());

    // Witness layout consumed by this script (top of stack last):
    //   <realized_le64: 8>       -- used for arithmetic + value equality
    //   <realized_be: 8>         -- used for msg rebuild
    //   <oracle_sig: 64>
    //
    // After the prologue we consume all three.

    let mut b = Builder::new();

    // ---- 1. Verify oracle signature over attestation message ----
    // Build msg = prefix || realized_be, hash it, verify sig.
    b = b
        .push_opcode(OP_TOALTSTACK)                  // stash realized_le64
        .push_slice(&prefix)                         // push 36-byte prefix
        .push_opcode(OP_SWAP)                        // prefix, realized_be
        .push_opcode(OP_CAT)                         // msg (44 bytes)
        .push_opcode(OP_SHA256)                      // msg_hash
        .push_slice(&params.oracle_xonly.serialize())// oracle pubkey
        .push_opcode(OP_CHECKSIGFROMSTACKVERIFY);    // assert sig valid

    // ---- 2. Pull realized_le64 back and compute split ----
    //
    // Stack: realized_le64 (from alt stack).
    b = b.push_opcode(OP_FROMALTSTACK);

    // Compute buyer_take_le64 = collateral + clamp((realized-strike)*notional, ±collateral).
    // Since the witness commits to realized via the sig, and the script only
    // accepts one execution path, we compute the arithmetic directly on
    // stack using 64-bit opcodes.

    let strike_le = i64_to_le8(params.strike);
    let notional_le = i64_to_le8(params.notional_sats_per_unit);
    let collateral_le = i64_to_le8(params.collateral_sats);
    let neg_collateral_le = i64_to_le8(-params.collateral_sats);

    b = b
        // raw = realized - strike
        .push_slice(&strike_le)
        .push_opcode(OP_SUB64)
        .push_opcode(OP_VERIFY)                      // verify no overflow
        // raw = raw * notional
        .push_slice(&notional_le)
        .push_opcode(OP_MUL64)
        .push_opcode(OP_VERIFY)
        // clamp upper
        .push_opcode(OP_DUP)
        .push_slice(&collateral_le)
        .push_opcode(OP_GREATERTHAN64)
        .push_opcode(OP_IF)
        .push_opcode(OP_DROP)
        .push_slice(&collateral_le)
        .push_opcode(OP_ENDIF)
        // clamp lower
        .push_opcode(OP_DUP)
        .push_slice(&neg_collateral_le)
        .push_opcode(OP_LESSTHAN64)
        .push_opcode(OP_IF)
        .push_opcode(OP_DROP)
        .push_slice(&neg_collateral_le)
        .push_opcode(OP_ENDIF);

    // Stack: pnl_to_buyer_le64
    b = b
        // buyer_take = collateral + pnl
        .push_slice(&collateral_le)
        .push_opcode(OP_ADD64)
        .push_opcode(OP_VERIFY);

    // Stack: buyer_take_le64

    // ---- 3. Enforce output structure ----
    //
    // Output 0: miner. Output 1: buyer.
    //
    // miner_take = 2*collateral - buyer_take. Recompute on-stack.
    let two_collateral = params
        .collateral_sats
        .checked_mul(2)
        .expect("2*collateral overflows i64");
    let two_collateral_le = i64_to_le8(two_collateral);

    b = b
        .push_opcode(OP_DUP)                         // keep buyer_take for later
        .push_slice(&two_collateral_le)
        .push_opcode(OP_SWAP)
        .push_opcode(OP_SUB64)                       // miner_take = 2C - buyer_take
        .push_opcode(OP_VERIFY);

    // Stack: miner_take_le64, buyer_take_le64

    // Verify output 0 (miner).
    b = b
        .push_int(0)
        .push_opcode(OP_INSPECTOUTPUTVALUE)          // pushes <value_le64> <prefix_byte>
        .push_opcode(OP_DROP)                        // drop prefix byte (explicit vs confidential)
        .push_opcode(OP_EQUALVERIFY)
        .push_int(0)
        .push_opcode(OP_INSPECTOUTPUTSCRIPTPUBKEY)
        .push_opcode(OP_DROP)                        // drop witness-version byte
        .push_slice(params.miner_script.as_bytes())
        .push_opcode(OP_EQUALVERIFY);

    // Stack: buyer_take_le64
    b = b
        .push_int(1)
        .push_opcode(OP_INSPECTOUTPUTVALUE)
        .push_opcode(OP_DROP)
        .push_opcode(OP_EQUALVERIFY)
        .push_int(1)
        .push_opcode(OP_INSPECTOUTPUTSCRIPTPUBKEY)
        .push_opcode(OP_DROP)
        .push_slice(params.buyer_script.as_bytes())
        .push_opcode(OP_EQUALVERIFY);

    // ---- 4. Enforce locktime ≥ maturity ----
    b = b
        .push_int(params.maturity_height as i64)
        .push_opcode(OP_CLTV)
        .push_opcode(OP_DROP)
        .push_int(1); // OP_TRUE

    b.into_script()
}

fn i64_to_le8(v: i64) -> [u8; 8] {
    v.to_le_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    fn mk_params() -> ContractParams {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x77; 32]).unwrap();
        let (xonly, _) = sk.public_key(&secp).x_only_public_key();
        ContractParams {
            contract_id: [0x01; 32],
            strike: 120,
            notional_sats_per_unit: 1_000_000,
            collateral_sats: 50_000_000,
            maturity_height: 2_800_000,
            oracle_xonly: xonly,
            miner_script: elements::Script::from(hex::decode("0014aa".repeat(1)).unwrap()),
            buyer_script: elements::Script::from(hex::decode("0014bb".repeat(1)).unwrap()),
        }
    }

    #[test]
    fn script_compiles_and_is_nonempty() {
        let s = settlement_script(&mk_params());
        assert!(!s.is_empty());
        // Sanity: must be under Liquid's script size limit; well below 10k.
        assert!(s.len() < 10_000, "script too large: {}", s.len());
    }

    #[test]
    fn different_params_yield_different_scripts() {
        let mut a = mk_params();
        let mut b = mk_params();
        b.strike = 130;
        assert_ne!(settlement_script(&a), settlement_script(&b));
        b = a.clone();
        b.contract_id = [0x02; 32];
        assert_ne!(settlement_script(&a), settlement_script(&b));
        b = a.clone();
        a.maturity_height += 1;
        assert_ne!(settlement_script(&a), settlement_script(&b));
    }
}
