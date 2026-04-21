//! Difficulty oracle for hashrate-derivative contracts.
//!
//! Fetches Bitcoin network difficulty (and at retargeting heights, the
//! historical difficulty at a given height) from a public REST endpoint
//! (default: mempool.space). Signs schnorr attestations in the format
//! defined by `hrd_contract::AttestationMessage`.
//!
//! For the MVP the oracle is a single trusted party. v1 should move to a
//! federation and per-outcome nonce commitments (proper DLC).

pub mod difficulty;
pub mod key;
pub mod server;

pub use difficulty::{DifficultySource, MempoolSpace, StubSource};
pub use key::OracleKey;
pub use server::{serve, AttestRequest, ServerState};
