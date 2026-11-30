//! Shields (M3): the signed feed that carries them to hosts, and how a
//! host decides to trust it (D25).
//!
//! Three roles, each with its own keys, TUF-style:
//!
//! - **root** (offline, hardware tokens): says which keys hold each role.
//!   The agent embeds a root; a newer root is trusted only when the
//!   current root's threshold and the new root's own both signed it.
//! - **shields** (a hardware token used at publication): signs the feed,
//!   the list of shields with their hashes and their status (active or
//!   withdrawn). Each feed carries the hash of the previous one.
//! - **timestamp** (online): signs which feed is the latest, with a short
//!   validity, so a host notices when it is kept on an old feed.
//!
//! Every document is a DSSE envelope over the exact payload bytes (no JSON
//! canonicalisation); keys are Ed25519, verified strictly, and named by
//! the algorithm so it can change later. Versions only grow; validity is
//! checked against the host's clock.

pub mod envelope;
pub mod hex;
pub mod keys;
pub mod metadata;
pub mod time;
pub mod trust;
