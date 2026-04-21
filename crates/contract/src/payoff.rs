use crate::ContractParams;

/// Split of the escrow pot at settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayoffSplit {
    pub miner_sats: i64,
    pub buyer_sats: i64,
}

impl PayoffSplit {
    pub fn total(&self) -> i64 {
        self.miner_sats + self.buyer_sats
    }
}

/// Compute the settlement split given realized difficulty.
///
/// Buyer is long difficulty:
/// ```text
///   raw_pnl     = (realized - strike) * notional
///   pnl_to_buyer = clamp(raw_pnl, -collateral, +collateral)
///   buyer_sats  = collateral + pnl_to_buyer
///   miner_sats  = collateral - pnl_to_buyer
/// ```
///
/// Both outputs are non-negative and sum to `2 * collateral`, which is
/// exactly what the on-chain covenant enforces.
pub fn compute_split(params: &ContractParams, realized: i64) -> PayoffSplit {
    let delta = realized.saturating_sub(params.strike);
    let raw_pnl = delta.saturating_mul(params.notional_sats_per_unit);
    let collateral = params.collateral_sats;
    let pnl_to_buyer = raw_pnl.clamp(-collateral, collateral);
    PayoffSplit {
        miner_sats: collateral - pnl_to_buyer,
        buyer_sats: collateral + pnl_to_buyer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Secp256k1, SecretKey};

    fn mk(strike: i64, notional: i64, collateral: i64) -> ContractParams {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
        let (xonly, _) = sk.public_key(&secp).x_only_public_key();
        ContractParams {
            contract_id: [0xAB; 32],
            strike,
            notional_sats_per_unit: notional,
            collateral_sats: collateral,
            maturity_height: 100,
            oracle_xonly: xonly,
            miner_script: elements::Script::new(),
            buyer_script: elements::Script::new(),
        }
    }

    #[test]
    fn at_strike_both_get_collateral_back() {
        let p = mk(120, 1_000, 50_000_000);
        let s = compute_split(&p, 120);
        assert_eq!(s.miner_sats, 50_000_000);
        assert_eq!(s.buyer_sats, 50_000_000);
    }

    #[test]
    fn buyer_wins_when_difficulty_rises() {
        let p = mk(120, 1_000_000, 50_000_000);
        let s = compute_split(&p, 140);
        // raw_pnl = 20 * 1_000_000 = 20_000_000 → all goes to buyer
        assert_eq!(s.buyer_sats, 50_000_000 + 20_000_000);
        assert_eq!(s.miner_sats, 50_000_000 - 20_000_000);
        assert_eq!(s.total(), 100_000_000);
    }

    #[test]
    fn miner_wins_when_difficulty_falls() {
        let p = mk(120, 1_000_000, 50_000_000);
        let s = compute_split(&p, 100);
        assert_eq!(s.miner_sats, 50_000_000 + 20_000_000);
        assert_eq!(s.buyer_sats, 50_000_000 - 20_000_000);
    }

    #[test]
    fn payoff_is_clamped_to_collateral() {
        let p = mk(120, 1_000_000, 50_000_000);
        // raw_pnl = 1000 * 1M = 1B, way past collateral; clamped.
        let s = compute_split(&p, 1_120);
        assert_eq!(s.buyer_sats, 100_000_000);
        assert_eq!(s.miner_sats, 0);
    }

    #[test]
    fn negative_clamped_too() {
        let p = mk(120, 1_000_000, 50_000_000);
        let s = compute_split(&p, 0);
        assert_eq!(s.miner_sats, 100_000_000);
        assert_eq!(s.buyer_sats, 0);
    }

    #[test]
    fn total_always_equals_pot() {
        let p = mk(120, 1_000_000, 50_000_000);
        for realized in [-100, 0, 119, 120, 121, 500, i64::MAX / 2] {
            let s = compute_split(&p, realized);
            assert_eq!(s.total(), p.total_locked_sats(), "realized={realized}");
            assert!(s.miner_sats >= 0);
            assert!(s.buyer_sats >= 0);
        }
    }
}
