//! Oracle attestation format.
//!
//! The oracle signs a fixed-length message:
//!
//! ```text
//!   msg = contract_id (32 bytes) || maturity_height (4 bytes BE) || realized (8 bytes BE)
//! ```
//!
//! The signature is a BIP-340 schnorr sig over `SHA256(msg)`.
//!
//! Keeping the message format fixed-width is deliberate: the settlement
//! tapscript rebuilds the same byte-string on-stack with OP_CAT and
//! verifies the signature via OP_CHECKSIGFROMSTACKVERIFY.

use bitcoin_hashes::{sha256, Hash};
use secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

pub const ATTESTATION_MSG_LEN: usize = 32 + 4 + 8;

/// The unsigned attestation message committing to a contract outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationMessage {
    pub contract_id: [u8; 32],
    pub maturity_height: u32,
    pub realized: i64,
}

impl AttestationMessage {
    /// Serialize to the fixed 44-byte wire format.
    pub fn to_bytes(&self) -> [u8; ATTESTATION_MSG_LEN] {
        let mut out = [0u8; ATTESTATION_MSG_LEN];
        out[..32].copy_from_slice(&self.contract_id);
        out[32..36].copy_from_slice(&self.maturity_height.to_be_bytes());
        out[36..].copy_from_slice(&self.realized.to_be_bytes());
        out
    }

    pub fn sighash(&self) -> [u8; 32] {
        sha256::Hash::hash(&self.to_bytes()).to_byte_array()
    }

    pub fn sign(&self, secp: &Secp256k1<secp256k1::All>, kp: &Keypair) -> schnorr::Signature {
        let msg = Message::from_digest(self.sighash());
        secp.sign_schnorr(&msg, kp)
    }
}

/// An attestation message paired with the oracle's signature. Signed
/// attestations are what the CLI feeds into the settlement tx witness.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Attestation {
    #[serde(with = "hex::serde")]
    pub contract_id: [u8; 32],
    pub maturity_height: u32,
    pub realized: i64,
    #[serde(with = "sig_hex")]
    pub signature: schnorr::Signature,
}

impl Attestation {
    pub fn message(&self) -> AttestationMessage {
        AttestationMessage {
            contract_id: self.contract_id,
            maturity_height: self.maturity_height,
            realized: self.realized,
        }
    }

    pub fn verify(
        &self,
        secp: &Secp256k1<secp256k1::All>,
        pubkey: &XOnlyPublicKey,
    ) -> Result<(), secp256k1::Error> {
        let m = Message::from_digest(self.message().sighash());
        secp.verify_schnorr(&self.signature, &m, pubkey)
    }
}

mod sig_hex {
    use secp256k1::schnorr::Signature;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(sig: &Signature, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(sig.as_ref()))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
        let hex_str = String::deserialize(d)?;
        let bytes = hex::decode(&hex_str).map_err(serde::de::Error::custom)?;
        Signature::from_slice(&bytes).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, SecretKey};

    #[test]
    fn sign_and_verify_roundtrip() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let kp = Keypair::from_secret_key(&secp, &sk);
        let (xonly, _) = kp.x_only_public_key();

        let msg = AttestationMessage {
            contract_id: [0xAB; 32],
            maturity_height: 1_000_000,
            realized: 123_456_789,
        };
        let sig = msg.sign(&secp, &kp);
        let att = Attestation {
            contract_id: msg.contract_id,
            maturity_height: msg.maturity_height,
            realized: msg.realized,
            signature: sig,
        };
        att.verify(&secp, &xonly).unwrap();
    }

    #[test]
    fn tampering_with_realized_fails_verify() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
        let kp = Keypair::from_secret_key(&secp, &sk);
        let (xonly, _) = kp.x_only_public_key();

        let msg = AttestationMessage {
            contract_id: [0xAB; 32],
            maturity_height: 100,
            realized: 120,
        };
        let sig = msg.sign(&secp, &kp);
        let tampered = Attestation {
            contract_id: msg.contract_id,
            maturity_height: msg.maturity_height,
            realized: 999,
            signature: sig,
        };
        assert!(tampered.verify(&secp, &xonly).is_err());
    }

    #[test]
    fn wire_format_is_44_bytes() {
        let msg = AttestationMessage {
            contract_id: [0; 32],
            maturity_height: 0,
            realized: 0,
        };
        assert_eq!(msg.to_bytes().len(), ATTESTATION_MSG_LEN);
    }
}
