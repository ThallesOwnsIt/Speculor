//! Shared plumbing for Speculor.
//!
//! Everything in this crate is userspace-only and independent of the kernel.
//! See `docs/adr/0001-fresh-workspace-selective-port.md` for what was ported
//! from the legacy repository, what was fixed on the way, and why.

pub mod backoff;
pub mod config;
pub mod digest;
pub mod spool;
