//! Shared plumbing for Speculor.
//!
//! Everything in this crate is userspace-only and independent of the kernel.
//! The modules were ported from the legacy prototype; each module's
//! documentation lists what was fixed on the way and why.

pub mod backoff;
pub mod config;
pub mod digest;
pub mod spool;
