//! Schnorr adaptor signatures for DLC-style CET pre-signing.
//!
//! # The scheme
//!
//! An adaptor signature is a "sigh that becomes valid once a hidden scalar
//! is revealed." In DLC, the hidden scalar is the oracle's BIP-340 `s`
//! value for the attested outcome. Its matching public point is computable
//! from the announcement up front — call it the **anticipation point**
//! `T_i` for outcome `i`.
//!
//! ```text
//! T_i = R_o + e_i · P_o       where e_i = H(R_o || P_o || m_i)
//! ```
//!
//! When the oracle publishes `s_i` at maturity, `s_i · G == T_i` holds
//! (this is just the verification equation of the oracle's eventual
//! BIP-340 signature `(R_o, s_i)` on message `m_i`).
//!
//! # Why this module is a skeleton in MVP
//!
//! Implementing adaptor signatures *correctly* requires meticulous
//! handling of BIP-340's even-y constraint on R — both for the signer's
//! nonce and for the adapted nonce `R' = R + T`. Getting the parity
//! flips right is subtle, and a bug here breaks the entire DLC security
//! argument (counterparty can extract `t` without the oracle, or the
//! decrypted signature is invalid even though the adaptor verifies).
//!
//! The public API below is the shape we want to implement against. The
//! implementation bodies either delegate to a well-tested library
//! (`secp256kfun::adaptor`) or will be filled in with careful test
//! vectors. Landing the shape first lets the rest of the ceremony
//! (session, cet, cli) compile and be reviewed as a whole.

use crate::announcement::{outcome_message, Announcement};
use crate::bucket::BucketIndex;
use bitcoin::hashes::{sha256t_hash_newtype, Hash};
use secp256k1::{scalar::Scalar, PublicKey, Secp256k1, XOnlyPublicKey};

sha256t_hash_newtype! {
    pub struct Bip340ChallengeTag = hash_str("BIP0340/challenge");
    #[hash_newtype(forward)]
    pub struct Bip340Challenge(_);
}

/// Compute the BIP-340 challenge scalar `e = H(R || P || m)` tagged per spec.
pub fn bip340_challenge(r_xonly: &XOnlyPublicKey, p_xonly: &XOnlyPublicKey, m: &[u8]) -> Scalar {
    let mut eng = Bip340Challenge::engine();
    use bitcoin::hashes::HashEngine;
    eng.input(&r_xonly.serialize());
    eng.input(&p_xonly.serialize());
    eng.input(m);
    let h = Bip340Challenge::from_engine(eng);
    // Scalar::from_be_bytes performs the mod-n reduction check; on the
    // wildly-unlikely overflow we fall back to zero, which is safe (the
    // adaptor sig would fail to verify — not a silent break).
    Scalar::from_be_bytes(h.to_byte_array()).unwrap_or(Scalar::ZERO)
}

/// Compute the anticipation point for a given outcome bucket.
///
/// ```text
/// T_i = R_o + e_i · P_o
/// ```
///
/// This is the "public adaptor key" used to encrypt the counterparty's
/// adaptor signature for CET `i`.
pub fn anticipation_point<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    ann: &Announcement,
    bucket: BucketIndex,
) -> anyhow::Result<PublicKey> {
    let m = outcome_message(&ann.contract_id, ann.maturity_height, bucket);
    let e = bip340_challenge(&ann.nonce_xonly, &ann.oracle_xonly, &m);
    let p_o = ann.oracle_xonly.public_key(secp256k1::Parity::Even);
    let e_p = p_o.mul_tweak(secp, &e)?;
    let r_pt = ann.nonce_xonly.public_key(secp256k1::Parity::Even);
    let t = r_pt.combine(&e_p)?;
    Ok(t)
}

/// An adaptor signature, ready to be transmitted in an Offer/Accept.
///
/// Encodes the pre-signature nonce point (33-byte SEC1) and the
/// pre-signature scalar (32-byte big-endian). The full BIP-340
/// signature is reconstructed as `(R + T, s_pre + s_oracle)`.
#[derive(Clone, Debug)]
pub struct AdaptorSignature {
    pub r_pre: PublicKey,
    pub s_pre: Scalar,
}

impl AdaptorSignature {
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..33].copy_from_slice(&self.r_pre.serialize());
        out[33..].copy_from_slice(&self.s_pre.to_be_bytes());
        out
    }

    pub fn from_bytes(b: &[u8; 65]) -> anyhow::Result<Self> {
        let r_pre = PublicKey::from_slice(&b[..33])?;
        let s_pre = Scalar::from_be_bytes(b[33..].try_into().unwrap())
            .map_err(|e| anyhow::anyhow!("bad scalar: {e:?}"))?;
        Ok(Self { r_pre, s_pre })
    }
}

/// Produce an adaptor signature under signer key `signer_sk` on message
/// digest `sighash`, keyed to anticipation point `t`.
///
/// **Not implemented in MVP skeleton.** See module docs for rationale.
pub fn sign_adaptor(
    _secp: &Secp256k1<secp256k1::All>,
    _signer_sk: &secp256k1::SecretKey,
    _t: &PublicKey,
    _sighash: &[u8; 32],
) -> anyhow::Result<AdaptorSignature> {
    anyhow::bail!("sign_adaptor: not yet implemented — adaptor crypto is v0 stub")
}

/// Verify an adaptor signature without knowing the oracle scalar.
pub fn verify_adaptor<C: secp256k1::Verification>(
    _secp: &Secp256k1<C>,
    _signer_xonly: &XOnlyPublicKey,
    _t: &PublicKey,
    _sighash: &[u8; 32],
    _sig: &AdaptorSignature,
) -> anyhow::Result<()> {
    anyhow::bail!("verify_adaptor: not yet implemented")
}

/// Decrypt an adaptor signature using the oracle's revealed scalar.
/// Returns a standard BIP-340 schnorr signature.
pub fn decrypt_adaptor(
    _sig: &AdaptorSignature,
    _oracle_s: &Scalar,
) -> anyhow::Result<secp256k1::schnorr::Signature> {
    anyhow::bail!("decrypt_adaptor: not yet implemented")
}

/// Recover the oracle's scalar given both the adaptor sig and the
/// decrypted (on-chain) signature. Enables cross-contract oracle-key
/// leakage if the oracle ever double-signs — a "punitive" property that
/// motivates honest behaviour.
pub fn extract_oracle_scalar(
    _sig: &AdaptorSignature,
    _full: &secp256k1::schnorr::Signature,
) -> anyhow::Result<Scalar> {
    anyhow::bail!("extract_oracle_scalar: not yet implemented")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announcement::sign_announcement;
    use secp256k1::{Keypair, SecretKey};

    #[test]
    fn anticipation_point_is_deterministic() {
        let secp = Secp256k1::new();
        let oracle_sk = SecretKey::from_slice(&[0x55; 32]).unwrap();
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let nonce_sk = SecretKey::from_slice(&[0x66; 32]).unwrap();
        let nonce_kp = Keypair::from_secret_key(&secp, &nonce_sk);

        let mut ann = Announcement {
            contract_id: [0x12; 32],
            maturity_height: 900_000,
            bucket_count: 8,
            oracle_xonly: oracle_kp.x_only_public_key().0,
            nonce_xonly: nonce_kp.x_only_public_key().0,
            sig: secp256k1::schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
        };
        ann.sig = sign_announcement(&secp, &oracle_kp, ann.body_hash());

        let t0 = anticipation_point(&secp, &ann, 0).unwrap();
        let t0_again = anticipation_point(&secp, &ann, 0).unwrap();
        let t1 = anticipation_point(&secp, &ann, 1).unwrap();
        assert_eq!(t0, t0_again);
        assert_ne!(t0, t1);
    }
}
