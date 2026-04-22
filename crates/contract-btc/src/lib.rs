//! Bitcoin-only hashrate-derivative primitives (DLC pattern).
//!
//! No covenants: the payout split is encoded in a pre-signed set of
//! Contract Execution Transactions, each unlockable only by the oracle's
//! attestation for that outcome.
//!
//! See ARCHITECTURE-BITCOIN.md for the design narrative.

pub mod adaptor;
pub mod announcement;
pub mod bucket;
pub mod ceremony;
pub mod cet;
pub mod funding;
pub mod params;
pub mod payoff;
pub mod refund;
pub mod session;

pub use announcement::{Announcement, Attestation};
pub use bucket::{BucketGrid, BucketIndex};
pub use params::ContractParams;
pub use payoff::{compute_split, PayoffSplit};
