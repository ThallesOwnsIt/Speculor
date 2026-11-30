//! The Speculor agent.
//!
//! [`posture`] reports what an attacker can reach; [`learn`] watches what the
//! host really uses and proposes allow rules; [`policy`] reads them back;
//! [`enforce`] applies a policy in the foreground.

pub mod brand;
mod brand_marks;
pub mod control;
pub mod enforce;
pub mod fetch;
pub mod journal;
pub mod learn;
pub mod policy;
pub mod posture;
pub mod report;
pub mod review;
pub mod sdnotify;
pub mod shield;
