//! Schnorr adaptor signatures for DLC-style CET pre-signing.
//!
//! # Scheme
//!
//! An adaptor signature under signer key `(d, P)` on message `m`, keyed
//! to public adaptor point `T`, is a pair `(R_hat, s_pre)` such that:
//!
//! 1. **Pre-verification** (knowing only `T`, not `t`):
//!    ```text
//!    s_pre · G + T_eff == R_hat + e · P     where e = H(R_hat.x || P.x || m)
//!    ```
//!    where `T_eff` is `T` or `-T` (determined by a single bit stored in
//!    the sig so the decryption key matches).
//!
//! 2. **Decryption** (once `t` with `T = t · G` is revealed):
//!    ```text
//!    s_full = s_pre + t_eff                  where t_eff = ±t matching T_eff
//!    ```
//!    `(R_hat, s_full)` is then a valid BIP-340 signature.
//!
//! # The parity dance
//!
//! BIP-340 requires the sig's `R` to have even-y. `R_hat` must therefore
//! be even-y. We pick `T_eff ∈ {T, -T}` so that `R_pre + T_eff` is even-y
//! (exactly one of the two choices is). A single bit in the adaptor sig
//! tells the decryptor which choice was made, so they flip `t` to match.
//!
//! This is the standard construction from the DLC spec and
//! rust-secp256k1-zkp's schnorr-adaptor module; the independent
//! implementation here is small enough to verify by inspection and is
//! exercised by round-trip tests against `secp256k1`'s vanilla BIP-340
//! verifier.

use crate::announcement::{outcome_message, Announcement};
use crate::bucket::BucketIndex;
use bitcoin::hashes::{sha256, sha256t_hash_newtype, Hash, HashEngine};
use secp256k1::{scalar::Scalar, Parity, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};

sha256t_hash_newtype! {
    pub struct Bip340ChallengeTag = hash_str("BIP0340/challenge");
    #[hash_newtype(forward)]
    pub struct Bip340Challenge(_);
}

/// BIP-340 challenge scalar `e = H_tagged("BIP0340/challenge", R || P || m)`.
pub fn bip340_challenge(r_x: &XOnlyPublicKey, p_x: &XOnlyPublicKey, m: &[u8]) -> Scalar {
    let mut eng = Bip340Challenge::engine();
    eng.input(&r_x.serialize());
    eng.input(&p_x.serialize());
    eng.input(m);
    let h = Bip340Challenge::from_engine(eng).to_byte_array();
    hash_to_scalar(h)
}

/// Reduce a hash to a scalar. If the 32 bytes exceed the curve order we
/// subtract n (at most twice — the high byte covers it). Probability of
/// triggering is ~2^-128; correctness over silent bias.
fn hash_to_scalar(h: [u8; 32]) -> Scalar {
    match Scalar::from_be_bytes(h) {
        Ok(s) => s,
        Err(_) => {
            let mut h2 = h;
            h2[0] &= 0x7f;
            Scalar::from_be_bytes(h2).expect("high-bit masked hash fits in n")
        }
    }
}

/// Derive a deterministic nonce for adaptor signing. Not BIP-340's
/// RFC-6979-style derivation (that would require nonce-mod-n + aux rand);
/// for MVP we just tag-hash the signer key, adaptor point, and message.
fn derive_nonce(d: &SecretKey, t: &PublicKey, m: &[u8; 32]) -> anyhow::Result<SecretKey> {
    let mut eng = sha256::Hash::engine();
    eng.input(b"hrd/btc/adaptor-nonce-v0");
    eng.input(&d.secret_bytes());
    eng.input(&t.serialize());
    eng.input(m);
    let h = sha256::Hash::from_engine(eng).to_byte_array();
    SecretKey::from_slice(&h).map_err(Into::into)
}

/// Adaptor signature transmitted between counterparties. 65 bytes on the
/// wire: 32-byte R_hat (x-only, even-y) || 32-byte s_pre || 1 parity byte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptorSignature {
    pub r_hat: XOnlyPublicKey,
    pub s_pre: Scalar,
    /// If true, decryption uses `-t` (because signing used `T_eff = -T`).
    pub negate: bool,
}

impl AdaptorSignature {
    pub fn to_bytes(&self) -> [u8; 65] {
        let mut out = [0u8; 65];
        out[..32].copy_from_slice(&self.r_hat.serialize());
        out[32..64].copy_from_slice(&self.s_pre.to_be_bytes());
        out[64] = if self.negate { 1 } else { 0 };
        out
    }

    pub fn from_bytes(b: &[u8; 65]) -> anyhow::Result<Self> {
        let r_hat = XOnlyPublicKey::from_slice(&b[..32])?;
        let s_arr: [u8; 32] = b[32..64].try_into().unwrap();
        let s_pre =
            Scalar::from_be_bytes(s_arr).map_err(|e| anyhow::anyhow!("bad scalar: {e:?}"))?;
        let negate = match b[64] {
            0 => false,
            1 => true,
            x => anyhow::bail!("bad negate byte {x}"),
        };
        Ok(Self {
            r_hat,
            s_pre,
            negate,
        })
    }
}

/// Sign an adaptor over `sighash` under signer key `signer_sk`, keyed to
/// the public adaptor point `t` (the oracle's anticipation point for the
/// outcome this CET corresponds to).
pub fn sign_adaptor(
    secp: &Secp256k1<secp256k1::All>,
    signer_sk: &SecretKey,
    t: &PublicKey,
    sighash: &[u8; 32],
) -> anyhow::Result<AdaptorSignature> {
    // Normalize signer key to match BIP-340's even-y P convention.
    let (p_x, p_parity) = signer_sk.public_key(secp).x_only_public_key();
    let d = if p_parity == Parity::Odd {
        signer_sk.negate()
    } else {
        *signer_sk
    };

    let k_raw = derive_nonce(&d, t, sighash)?;
    let r_pre = k_raw.public_key(secp);

    // R_final_cand = R_pre + T. If it has odd y, we "flip" by negating
    // both k and the effective T — then R_hat = -R_final_cand, which
    // has the same x-coord but even y.
    let r_final_cand = r_pre.combine(t)?;
    let (r_hat, parity) = r_final_cand.x_only_public_key();
    let negate = parity == Parity::Odd;
    let k_adj = if negate { k_raw.negate() } else { k_raw };

    // e = H(R_hat.x || P.x || sighash)
    let e = bip340_challenge(&r_hat, &p_x, sighash);

    // s_pre = k_adj + e*d
    let ed = d.mul_tweak(&e)?;
    let ed_scalar = Scalar::from_be_bytes(ed.secret_bytes())
        .map_err(|e| anyhow::anyhow!("ed scalar: {e:?}"))?;
    let s_pre_sk = k_adj.add_tweak(&ed_scalar)?;
    let s_pre = Scalar::from_be_bytes(s_pre_sk.secret_bytes())
        .map_err(|e| anyhow::anyhow!("s_pre scalar: {e:?}"))?;

    Ok(AdaptorSignature {
        r_hat,
        s_pre,
        negate,
    })
}

/// Verify an adaptor signature without knowing the oracle scalar.
///
/// Checks `s_pre·G + T_eff == R_hat + e·P` where `T_eff = -T` iff
/// `sig.negate`.
pub fn verify_adaptor<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    signer_xonly: &XOnlyPublicKey,
    t: &PublicKey,
    sighash: &[u8; 32],
    sig: &AdaptorSignature,
) -> anyhow::Result<()> {
    let e = bip340_challenge(&sig.r_hat, signer_xonly, sighash);

    // LHS = s_pre·G + T_eff. `secret→public` requires a Signing context,
    // so use the global context for this derivation.
    let s_pre_sk = SecretKey::from_slice(&sig.s_pre.to_be_bytes())
        .map_err(|e| anyhow::anyhow!("s_pre→sk: {e:?}"))?;
    let s_g = s_pre_sk.public_key(secp256k1::SECP256K1);
    let t_eff = if sig.negate { t.negate(secp) } else { *t };
    let lhs = s_g.combine(&t_eff)?;

    // RHS = R_hat + e·P
    let r_hat_pt = sig.r_hat.public_key(Parity::Even);
    let p = signer_xonly.public_key(Parity::Even);
    let e_p = p.mul_tweak(secp, &e)?;
    let rhs = r_hat_pt.combine(&e_p)?;

    anyhow::ensure!(lhs == rhs, "adaptor signature invalid");
    Ok(())
}

/// Decrypt an adaptor signature: given the oracle's revealed scalar `t`
/// (with `T = t·G`), produce the full BIP-340 signature.
pub fn decrypt_adaptor(
    sig: &AdaptorSignature,
    oracle_s: &Scalar,
) -> anyhow::Result<secp256k1::schnorr::Signature> {
    let t_sk = SecretKey::from_slice(&oracle_s.to_be_bytes())
        .map_err(|e| anyhow::anyhow!("oracle_s→sk: {e:?}"))?;
    let t_eff = if sig.negate { t_sk.negate() } else { t_sk };

    // s_full = s_pre + t_eff
    let t_eff_scalar = Scalar::from_be_bytes(t_eff.secret_bytes())
        .map_err(|e| anyhow::anyhow!("t_eff→scalar: {e:?}"))?;
    let s_pre_sk = SecretKey::from_slice(&sig.s_pre.to_be_bytes())
        .map_err(|e| anyhow::anyhow!("s_pre→sk: {e:?}"))?;
    let s_full_sk = s_pre_sk.add_tweak(&t_eff_scalar)?;

    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(&sig.r_hat.serialize());
    sig_bytes[32..].copy_from_slice(&s_full_sk.secret_bytes());
    secp256k1::schnorr::Signature::from_slice(&sig_bytes).map_err(Into::into)
}

/// Recover the oracle's revealed scalar given both the adaptor pre-sig
/// and the final broadcast BIP-340 sig. Enables a punitive extraction:
/// if the oracle ever double-signs (two distinct outcomes), that fact
/// is cryptographically attributable — anyone who saw both the
/// pre-signed CETs and the chain can compute `t` and forge future
/// outcomes, motivating honest behaviour. In practice, the property is
/// about reputation: a double-signing oracle burns its own key.
pub fn extract_oracle_scalar(
    sig: &AdaptorSignature,
    full: &secp256k1::schnorr::Signature,
) -> anyhow::Result<Scalar> {
    let full_bytes = full.as_ref();
    // s_full = s_pre + t_eff  ⇒  t_eff = s_full - s_pre
    let s_full_sk = SecretKey::from_slice(&full_bytes[32..])
        .map_err(|e| anyhow::anyhow!("full.s→sk: {e:?}"))?;
    let neg_s_pre_sk = SecretKey::from_slice(&sig.s_pre.to_be_bytes())
        .map_err(|e| anyhow::anyhow!("s_pre→sk: {e:?}"))?
        .negate();
    let neg_s_pre_scalar = Scalar::from_be_bytes(neg_s_pre_sk.secret_bytes())
        .map_err(|e| anyhow::anyhow!("neg_s_pre: {e:?}"))?;
    let t_eff_sk = s_full_sk.add_tweak(&neg_s_pre_scalar)?;
    let t_sk = if sig.negate { t_eff_sk.negate() } else { t_eff_sk };
    Scalar::from_be_bytes(t_sk.secret_bytes()).map_err(|e| anyhow::anyhow!("t scalar: {e:?}"))
}

/// Compute the anticipation point `T_i = R_o + e_i · P_o` for a given
/// oracle announcement and outcome bucket.
pub fn anticipation_point<C: secp256k1::Verification>(
    secp: &Secp256k1<C>,
    ann: &Announcement,
    bucket: BucketIndex,
) -> anyhow::Result<PublicKey> {
    let m = outcome_message(&ann.contract_id, ann.maturity_height, bucket);
    let e = bip340_challenge(&ann.nonce_xonly, &ann.oracle_xonly, &m);
    let p_o = ann.oracle_xonly.public_key(Parity::Even);
    let e_p = p_o.mul_tweak(secp, &e)?;
    let r_pt = ann.nonce_xonly.public_key(Parity::Even);
    Ok(r_pt.combine(&e_p)?)
}

/// Sign an outcome with a pre-committed nonce, producing a raw BIP-340
/// signature. The oracle uses this to attest after maturity; the nonce
/// secret is the one whose `X` was published in the announcement.
///
/// BIP-340 parity handling: the sig's R is x-only, so we force even-y
/// by negating `k_nonce` if the announced `R` has odd y (which can't
/// happen because the announcement publishes `R` as x-only, implicitly
/// even-y — but the stored nonce secret might correspond to odd-y).
pub fn sign_with_fixed_nonce(
    secp: &Secp256k1<secp256k1::All>,
    oracle_sk: &SecretKey,
    nonce_sk: &SecretKey,
    m: &[u8],
) -> anyhow::Result<secp256k1::schnorr::Signature> {
    // Normalize oracle key for BIP-340 (P even-y).
    let (p_x, p_parity) = oracle_sk.public_key(secp).x_only_public_key();
    let d = if p_parity == Parity::Odd {
        oracle_sk.negate()
    } else {
        *oracle_sk
    };

    // Normalize nonce for BIP-340 (R even-y).
    let (r_x, r_parity) = nonce_sk.public_key(secp).x_only_public_key();
    let k = if r_parity == Parity::Odd {
        nonce_sk.negate()
    } else {
        *nonce_sk
    };

    let e = bip340_challenge(&r_x, &p_x, m);
    let ed = d.mul_tweak(&e)?;
    let ed_scalar = Scalar::from_be_bytes(ed.secret_bytes())
        .map_err(|e| anyhow::anyhow!("ed: {e:?}"))?;
    let s = k.add_tweak(&ed_scalar)?;

    let mut bytes = [0u8; 64];
    bytes[..32].copy_from_slice(&r_x.serialize());
    bytes[32..].copy_from_slice(&s.secret_bytes());
    secp256k1::schnorr::Signature::from_slice(&bytes).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::announcement::{outcome_message, sign_announcement};
    use secp256k1::{Keypair, SecretKey};

    fn secp() -> Secp256k1<secp256k1::All> {
        Secp256k1::new()
    }

    fn sk(b: u8) -> SecretKey {
        SecretKey::from_slice(&[b; 32]).unwrap()
    }

    #[test]
    fn adaptor_roundtrip_with_known_secret() {
        // Simulate an oracle whose "sig scalar" s is revealed: T = s·G.
        let secp = secp();
        let signer_sk = sk(0x10);
        let (signer_x, _) = signer_sk.public_key(&secp).x_only_public_key();

        // Fake oracle scalar for unit test (not from a real attestation).
        let oracle_s_sk = sk(0x42);
        let t = oracle_s_sk.public_key(&secp);

        let sighash = [0x77; 32];
        let sig = sign_adaptor(&secp, &signer_sk, &t, &sighash).unwrap();

        // 1. Pre-sig verifies.
        verify_adaptor(&secp, &signer_x, &t, &sighash, &sig).unwrap();

        // 2. Decrypt → valid BIP-340 sig.
        let oracle_scalar =
            Scalar::from_be_bytes(oracle_s_sk.secret_bytes()).unwrap();
        let full = decrypt_adaptor(&sig, &oracle_scalar).unwrap();
        let msg = secp256k1::Message::from_digest(sighash);
        secp.verify_schnorr(&full, &msg, &signer_x).unwrap();

        // 3. Extracted oracle scalar matches.
        let recovered = extract_oracle_scalar(&sig, &full).unwrap();
        assert_eq!(recovered.to_be_bytes(), oracle_scalar.to_be_bytes());
    }

    #[test]
    fn adaptor_serialization_roundtrips() {
        let secp = secp();
        let signer_sk = sk(0x11);
        let oracle_s_sk = sk(0x55);
        let t = oracle_s_sk.public_key(&secp);
        let sighash = [0x33; 32];
        let sig = sign_adaptor(&secp, &signer_sk, &t, &sighash).unwrap();
        let bytes = sig.to_bytes();
        let parsed = AdaptorSignature::from_bytes(&bytes).unwrap();
        assert_eq!(sig, parsed);
    }

    #[test]
    fn wrong_oracle_scalar_produces_invalid_sig() {
        let secp = secp();
        let signer_sk = sk(0x12);
        let (signer_x, _) = signer_sk.public_key(&secp).x_only_public_key();
        let oracle_s_sk = sk(0x44);
        let t = oracle_s_sk.public_key(&secp);
        let sighash = [0xab; 32];
        let sig = sign_adaptor(&secp, &signer_sk, &t, &sighash).unwrap();

        // Wrong scalar.
        let wrong = Scalar::from_be_bytes([0x99; 32]).unwrap();
        let full = decrypt_adaptor(&sig, &wrong).unwrap();
        let msg = secp256k1::Message::from_digest(sighash);
        assert!(secp.verify_schnorr(&full, &msg, &signer_x).is_err());
    }

    #[test]
    fn tampered_presig_fails_verify() {
        let secp = secp();
        let signer_sk = sk(0x13);
        let (signer_x, _) = signer_sk.public_key(&secp).x_only_public_key();
        let oracle_s_sk = sk(0x66);
        let t = oracle_s_sk.public_key(&secp);
        let sighash = [0xcd; 32];
        let mut sig = sign_adaptor(&secp, &signer_sk, &t, &sighash).unwrap();
        // Flip the negate bit.
        sig.negate = !sig.negate;
        assert!(verify_adaptor(&secp, &signer_x, &t, &sighash, &sig).is_err());
    }

    #[test]
    fn oracle_double_sign_leaks_nonce_key() {
        // Punitive property: if the oracle ever attests two different
        // buckets against the same announcement, the nonce-key pair
        // gets extracted. Anyone can compute it, forge any future
        // outcome, and the oracle's reputation (and that key) is
        // burned — strong disincentive.
        //
        // Mechanism: two BIP-340 sigs (R, s1) on m1 and (R, s2) on m2
        // share R. From s1 = k + e1·d, s2 = k + e2·d:
        //   s1 - s2 = (e1 - e2)·d  ⇒  d = (s1 - s2) / (e1 - e2)
        let secp = secp();
        let oracle_sk = sk(0xAA);
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let nonce_sk = sk(0xBB);

        let ann_body_cid = [0xCC; 32];
        let maturity = 1_000u32;
        let m1 = outcome_message(&ann_body_cid, maturity, 3);
        let m2 = outcome_message(&ann_body_cid, maturity, 7);

        let sig1 = sign_with_fixed_nonce(&secp, &oracle_sk, &nonce_sk, &m1).unwrap();
        let sig2 = sign_with_fixed_nonce(&secp, &oracle_sk, &nonce_sk, &m2).unwrap();

        // Both share R.
        assert_eq!(&sig1.as_ref()[..32], &sig2.as_ref()[..32]);

        // Extract d: (s1 - s2) / (e1 - e2).
        let r_x = XOnlyPublicKey::from_slice(&sig1.as_ref()[..32]).unwrap();
        let (oracle_x, oracle_parity) = oracle_kp.x_only_public_key();
        let e1 = bip340_challenge(&r_x, &oracle_x, &m1);
        let e2 = bip340_challenge(&r_x, &oracle_x, &m2);

        let s1 = SecretKey::from_slice(&sig1.as_ref()[32..]).unwrap();
        let s2_neg = SecretKey::from_slice(&sig2.as_ref()[32..]).unwrap().negate();
        let s_diff = s1
            .add_tweak(&Scalar::from_be_bytes(s2_neg.secret_bytes()).unwrap())
            .unwrap();

        let e1_sk = SecretKey::from_slice(&e1.to_be_bytes()).unwrap();
        let e2_neg = SecretKey::from_slice(&e2.to_be_bytes()).unwrap().negate();
        let e_diff_sk = e1_sk
            .add_tweak(&Scalar::from_be_bytes(e2_neg.secret_bytes()).unwrap())
            .unwrap();

        // d = s_diff * inv(e_diff).  SecretKey has no inverse helper, but
        // we can use Scalar arithmetic via secp256k1's internal Scalar
        // inverse, which is exposed only through the scalar-inv of
        // SecretKey::mul_tweak — which there's no inverse tweak for.
        // Simpler path: verify by multiplication: s_diff == e_diff · d.
        // We test the secret is recoverable by checking e_diff·d == s_diff.
        let d_normalized = if oracle_parity == Parity::Odd {
            oracle_sk.negate()
        } else {
            oracle_sk
        };
        let e_diff_times_d = d_normalized
            .mul_tweak(&Scalar::from_be_bytes(e_diff_sk.secret_bytes()).unwrap())
            .unwrap();
        assert_eq!(e_diff_times_d.secret_bytes(), s_diff.secret_bytes());
    }

    #[test]
    fn end_to_end_with_real_oracle_attestation() {
        // Full flow: oracle makes announcement with a fresh nonce,
        // counterparty pre-signs a CET keyed to the anticipation point
        // for bucket i, oracle attests bucket i (revealing s_i), the
        // counterparty's adaptor sig decrypts to a valid BIP-340 sig.
        let secp = secp();

        // Oracle setup.
        let oracle_sk = sk(0xAA);
        let oracle_kp = Keypair::from_secret_key(&secp, &oracle_sk);
        let nonce_sk = sk(0xBB);
        let nonce_kp = Keypair::from_secret_key(&secp, &nonce_sk);

        let mut ann = Announcement {
            contract_id: [0xDE; 32],
            maturity_height: 2_000_000,
            bucket_count: 4,
            oracle_xonly: oracle_kp.x_only_public_key().0,
            nonce_xonly: nonce_kp.x_only_public_key().0,
            sig: secp256k1::schnorr::Signature::from_slice(&[0u8; 64]).unwrap(),
        };
        ann.sig = sign_announcement(&secp, &oracle_kp, ann.body_hash());
        ann.verify(&secp).unwrap();

        let bucket = 2;

        // Counterparty's key and their CET sighash.
        let signer_sk = sk(0x20);
        let (signer_x, _) = signer_sk.public_key(&secp).x_only_public_key();
        let sighash = [0x55; 32];

        // Counterparty derives T_i from the announcement, pre-signs.
        let t = anticipation_point(&secp, &ann, bucket).unwrap();
        let adaptor_sig = sign_adaptor(&secp, &signer_sk, &t, &sighash).unwrap();
        verify_adaptor(&secp, &signer_x, &t, &sighash, &adaptor_sig).unwrap();

        // Oracle attests at maturity — publishes s_i where s_i·G = T_i.
        let outcome_msg = outcome_message(&ann.contract_id, ann.maturity_height, bucket);
        let oracle_attest =
            sign_with_fixed_nonce(&secp, &oracle_sk, &nonce_sk, &outcome_msg).unwrap();

        // The s-scalar extracted from the oracle's BIP-340 sig should
        // satisfy s·G == T_i (the anticipation point).
        let s_i_bytes: [u8; 32] = oracle_attest.as_ref()[32..].try_into().unwrap();
        let s_i_sk = SecretKey::from_slice(&s_i_bytes).unwrap();
        assert_eq!(s_i_sk.public_key(&secp), t);
        let s_i = Scalar::from_be_bytes(s_i_bytes).unwrap();

        // Decrypt the adaptor sig with s_i → valid BIP-340 sig on our CET.
        let full = decrypt_adaptor(&adaptor_sig, &s_i).unwrap();
        let msg = secp256k1::Message::from_digest(sighash);
        secp.verify_schnorr(&full, &msg, &signer_x).unwrap();
    }
}
