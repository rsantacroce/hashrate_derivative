//! Bitcoin DLC oracle: publishes a per-contract announcement (fixed nonce,
//! outcome enumeration, oracle signature), and later publishes the
//! attestation scalar for exactly one outcome at maturity.
//!
//! Persistence is a simple JSON file keyed by contract_id. Production
//! would want a proper datastore and a HSM for the secret key + nonce.

pub mod difficulty;
pub mod key;
pub mod server;
pub mod store;

pub use key::OracleKey;
pub use server::{serve, ServerState};
pub use store::Store;
