//! The Speculor agent.
//!
//! [`posture`] reports what an attacker can reach; [`learn`] watches what the
//! host really uses and proposes allow rules; [`policy`] reads them back.

pub mod learn;
pub mod policy;
pub mod posture;
