//! The three signed documents (D25) and the checks each must pass on its
//! own. How they chain together is in [`crate::trust`].

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::envelope::Envelope;
use crate::keys::{PublicKey, SecretKey};

pub const ROOT_TYPE: &str = "application/vnd.speculor.root+json";
pub const FEED_TYPE: &str = "application/vnd.speculor.feed+json";
pub const TIMESTAMP_TYPE: &str = "application/vnd.speculor.timestamp+json";

/// The format version this code reads.
pub const SPEC: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub keyids: Vec<String>,
    pub threshold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Roles {
    pub root: Role,
    pub shields: Role,
    pub timestamp: Role,
}

/// Which keys hold which role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    pub spec: u32,
    pub version: u64,
    pub expires: String,
    pub keys: BTreeMap<String, PublicKey>,
    pub roles: Roles,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Active,
    /// Pulled: hosts stop applying it (it broke something, or was wrong).
    Withdrawn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedEntry {
    /// The shield's file name in the bundle (`shields/<name>`).
    pub name: String,
    pub sha256: String,
    pub length: u64,
    pub status: Status,
    /// Why it was withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The shields, signed by the shields role. Each version names the hash of
/// the previous feed file, so the published history is a chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Feed {
    pub spec: u32,
    pub version: u64,
    pub expires: String,
    /// SHA-256 of the previous feed file; `None` for the first.
    pub prev: Option<String>,
    pub shields: Vec<FeedEntry>,
}

/// Which feed is the latest, signed often with a short validity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    pub spec: u32,
    pub version: u64,
    pub expires: String,
    pub feed_version: u64,
    /// SHA-256 of the feed file.
    pub feed_sha256: String,
}

/// A shield file name: letters, digits, `.`, `_`, `-`; no paths.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Root {
    /// Internal consistency: key ids match their keys, every role names
    /// known keys and a reachable threshold.
    pub fn check(&self) -> Result<(), String> {
        if self.spec != SPEC {
            return Err(format!(
                "root: format {} (this agent reads {SPEC})",
                self.spec
            ));
        }
        crate::time::parse(&self.expires)
            .ok_or_else(|| format!("root: bad expiry {:?}", self.expires))?;
        for (id, key) in &self.keys {
            if key.keyid() != *id {
                return Err(format!("root: key id {id} does not match its key"));
            }
        }
        for (name, role) in [
            ("root", &self.roles.root),
            ("shields", &self.roles.shields),
            ("timestamp", &self.roles.timestamp),
        ] {
            let mut ids = role.keyids.clone();
            ids.sort();
            ids.dedup();
            if ids.len() != role.keyids.len() {
                return Err(format!("root: role {name} names a key twice"));
            }
            if let Some(id) = ids.iter().find(|id| !self.keys.contains_key(*id)) {
                return Err(format!("root: role {name} names unknown key {id}"));
            }
            if role.threshold == 0 || role.threshold as usize > ids.len() {
                return Err(format!(
                    "root: role {name} threshold {} of {} keys",
                    role.threshold,
                    ids.len()
                ));
            }
        }
        Ok(())
    }
}

impl Feed {
    pub fn check(&self) -> Result<(), String> {
        if self.spec != SPEC {
            return Err(format!(
                "feed: format {} (this agent reads {SPEC})",
                self.spec
            ));
        }
        crate::time::parse(&self.expires)
            .ok_or_else(|| format!("feed: bad expiry {:?}", self.expires))?;
        let mut names: Vec<&str> = self.shields.iter().map(|s| s.name.as_str()).collect();
        if let Some(bad) = names.iter().find(|n| !valid_name(n)) {
            return Err(format!("feed: bad shield name {bad:?}"));
        }
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err("feed: a shield is listed twice".into());
        }
        Ok(())
    }
}

/// Signs `doc` as a DSSE envelope of `payload_type` with every key given.
pub fn sign<T: Serialize>(
    payload_type: &str,
    doc: &T,
    keys: &[&SecretKey],
) -> Result<Envelope, String> {
    let payload = serde_json::to_vec_pretty(doc).map_err(|e| e.to_string())?;
    let mut e = Envelope::new(payload_type, &payload);
    for k in keys {
        e.sign(k)?;
    }
    Ok(e)
}

/// The document inside an envelope of `payload_type`, unverified.
pub fn open<T: DeserializeOwned>(e: &Envelope, payload_type: &str) -> Result<T, String> {
    if e.payload_type != payload_type {
        return Err(format!(
            "expected a {payload_type} document, found {}",
            e.payload_type
        ));
    }
    serde_json::from_slice(&e.payload()?).map_err(|e| format!("{payload_type}: {e}"))
}
