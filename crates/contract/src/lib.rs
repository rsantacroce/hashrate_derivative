//! Hashrate-derivative contract primitives: params, payoff math, oracle
//! attestation format, and Liquid tapscript construction.
//!
//! This crate is pure — no network, no wallet. It builds the building blocks
//! that the `cli` crate stitches together against a live Liquid node.

pub mod attestation;
pub mod escrow;
pub mod params;
pub mod payoff;
pub mod script;
pub mod settlement;

pub use attestation::{Attestation, AttestationMessage};
pub use escrow::Escrow;
pub use params::ContractParams;
pub use payoff::{compute_split, PayoffSplit};
pub use settlement::build_settlement_tx;
