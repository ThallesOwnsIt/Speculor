//! How a host decides what to trust in a bundle: a directory holding the
//! feed's files as published (`root.<N>.json` for every newer root,
//! `timestamp.json`, `feed.json`, optionally `feed.<N>.json` for earlier
//! versions, and `shields/<name>`), fetched or carried by hand to a host
//! without internet (D25g).
//!
//! Order of checks (TUF's, simplified):
//! 1. the trusted root (the agent's, or a newer one remembered) proves
//!    itself; each newer root in the bundle is accepted only one version at
//!    a time, signed by the threshold of the old root role and of its own;
//!    the final root must not have expired;
//! 2. the timestamp, signed by the timestamp role, not older than the one
//!    seen, not expired;
//! 3. the feed, whose file hash the timestamp names, signed by the shields
//!    role, of the version the timestamp names, not older than the one seen
//!    and never the same version with other contents, not expired;
//! 4. the chain: each feed since the last one seen names the previous
//!    one's hash;
//! 5. each shield file against its hash and length in the feed.
//!
//! On any failure nothing changes: the caller keeps the last verified
//! shields in force and reports itself degraded (D25f).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::envelope::Envelope;
use crate::hex;
use crate::keys::PublicKey;
use crate::metadata::{
    self, FEED_TYPE, Feed, FeedEntry, ROOT_TYPE, Role, Root, SPEC, Status, TIMESTAMP_TYPE,
    Timestamp,
};

/// What a host remembers between updates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// The newest root trusted; `None`: the one the agent embeds.
    pub root: Option<Envelope>,
    pub timestamp_version: u64,
    pub feed_version: u64,
    /// Hash of the last feed file accepted.
    pub feed_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("{0}")]
    Invalid(String),
    #[error("{what}: {have} valid signature(s) from the {role} role, {need} needed")]
    Signatures {
        what: String,
        role: &'static str,
        have: usize,
        need: u32,
    },
    #[error("{what} expired at {at}")]
    Expired { what: String, at: String },
    #[error("{what}: version {got} is older than version {seen}, already seen (rollback)")]
    Rollback { what: String, seen: u64, got: u64 },
    #[error("{what}: version {version} was seen before with other contents")]
    Equivocation { what: String, version: u64 },
    #[error("{what}: its hash does not match {against}")]
    Hash { what: String, against: String },
    #[error("{what}: {detail}")]
    Mismatch { what: String, detail: String },
    #[error("{0}")]
    Io(String),
}

impl From<String> for Error {
    fn from(s: String) -> Self {
        Error::Invalid(s)
    }
}

/// A bundle that passed every check.
#[derive(Debug, Clone)]
pub struct Verified {
    pub root: Root,
    pub timestamp: Timestamp,
    pub feed: Feed,
    pub feed_sha256: String,
    /// What held but could not be checked in full (a gap in the chain).
    pub notes: Vec<String>,
    dir: PathBuf,
}

impl Verified {
    pub fn active(&self) -> impl Iterator<Item = &FeedEntry> {
        self.feed
            .shields
            .iter()
            .filter(|s| s.status == Status::Active)
    }

    pub fn withdrawn(&self) -> impl Iterator<Item = &FeedEntry> {
        self.feed
            .shields
            .iter()
            .filter(|s| s.status == Status::Withdrawn)
    }

    /// A shield's bytes, checked against the feed's hash and length.
    pub fn shield(&self, entry: &FeedEntry) -> Result<Vec<u8>, Error> {
        if !metadata::valid_name(&entry.name) {
            return Err(Error::Invalid(format!("bad shield name {:?}", entry.name)));
        }
        let path = self.dir.join("shields").join(&entry.name);
        let bytes =
            std::fs::read(&path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
        if bytes.len() as u64 != entry.length || hex::sha256(&bytes) != entry.sha256 {
            return Err(Error::Hash {
                what: format!("shield {}", entry.name),
                against: "the feed".into(),
            });
        }
        Ok(bytes)
    }
}

fn read_envelope(path: &Path) -> Result<(Vec<u8>, Envelope), Error> {
    let bytes = std::fs::read(path).map_err(|e| Error::Io(format!("{}: {e}", path.display())))?;
    let env = serde_json::from_slice(&bytes)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
    Ok((bytes, env))
}

fn signed_by(
    e: &Envelope,
    keys: &BTreeMap<String, PublicKey>,
    role: &Role,
    what: &str,
    role_name: &'static str,
) -> Result<(), Error> {
    let have = e.valid_signers(keys, &role.keyids)?.len();
    if have < role.threshold as usize {
        return Err(Error::Signatures {
            what: what.into(),
            role: role_name,
            have,
            need: role.threshold,
        });
    }
    Ok(())
}

/// Refuses what has expired, or with `stale_ok` (a bundle accepted
/// earlier, read again) notes it.
fn fresh(
    what: &str,
    expires: &str,
    now: u64,
    stale_ok: bool,
    notes: &mut Vec<String>,
) -> Result<(), Error> {
    let at = crate::time::parse(expires)
        .ok_or_else(|| Error::Invalid(format!("{what}: bad expiry {expires:?}")))?;
    if now >= at {
        if stale_ok {
            notes.push(format!("stale: {what} expired at {expires}"));
            return Ok(());
        }
        return Err(Error::Expired {
            what: what.into(),
            at: expires.into(),
        });
    }
    Ok(())
}

/// Checks the bundle in `dir` against the root the agent embeds
/// (`anchor`) and what was accepted before (`state`), at time `now`.
/// Returns what it holds and the state to remember.
pub fn verify(
    anchor: &Envelope,
    state: &State,
    dir: &Path,
    now: u64,
) -> Result<(Verified, State), Error> {
    verify_with(anchor, state, dir, now, false)
}

/// [`verify`] for a bundle this host accepted before and keeps: what has
/// expired since is noted (`stale: ...` in the notes), not refused, so the
/// last verified shields stay in force while no newer feed arrives (D25f).
/// Everything else is checked as strictly.
pub fn verify_stored(
    anchor: &Envelope,
    state: &State,
    dir: &Path,
    now: u64,
) -> Result<(Verified, State), Error> {
    verify_with(anchor, state, dir, now, true)
}

fn verify_with(
    anchor: &Envelope,
    state: &State,
    dir: &Path,
    now: u64,
    stale_ok: bool,
) -> Result<(Verified, State), Error> {
    let mut notes = Vec::new();
    // 1. The trusted root: the newer of the embedded and the remembered.
    let anchor_root: Root = metadata::open(anchor, ROOT_TYPE)?;
    let (mut env, mut root) = match &state.root {
        Some(e) => {
            let r: Root = metadata::open(e, ROOT_TYPE)?;
            if r.version >= anchor_root.version {
                (e.clone(), r)
            } else {
                (anchor.clone(), anchor_root)
            }
        }
        None => (anchor.clone(), anchor_root),
    };
    root.check()?;
    signed_by(&env, &root.keys, &root.roles.root, "trusted root", "root")?;
    loop {
        let next = root.version + 1;
        let path = dir.join(format!("root.{next}.json"));
        if !path.exists() {
            break;
        }
        let (_, new_env) = read_envelope(&path)?;
        let new: Root = metadata::open(&new_env, ROOT_TYPE)?;
        new.check()?;
        let what = format!("root {next}");
        if new.version != next {
            return Err(Error::Mismatch {
                what,
                detail: format!("says it is version {}", new.version),
            });
        }
        signed_by(
            &new_env,
            &root.keys,
            &root.roles.root,
            &what,
            "previous root",
        )?;
        signed_by(&new_env, &new.keys, &new.roles.root, &what, "new root")?;
        root = new;
        env = new_env;
    }
    fresh(
        &format!("root {}", root.version),
        &root.expires,
        now,
        stale_ok,
        &mut notes,
    )?;

    // 2. The timestamp.
    let (_, ts_env) = read_envelope(&dir.join("timestamp.json"))?;
    signed_by(
        &ts_env,
        &root.keys,
        &root.roles.timestamp,
        "timestamp",
        "timestamp",
    )?;
    let ts: Timestamp = metadata::open(&ts_env, TIMESTAMP_TYPE)?;
    if ts.spec != SPEC {
        return Err(Error::Invalid(format!("timestamp: format {}", ts.spec)));
    }
    if ts.version < state.timestamp_version {
        return Err(Error::Rollback {
            what: "timestamp".into(),
            seen: state.timestamp_version,
            got: ts.version,
        });
    }
    fresh("timestamp", &ts.expires, now, stale_ok, &mut notes)?;

    // 3. The feed.
    let (feed_bytes, feed_env) = read_envelope(&dir.join("feed.json"))?;
    let feed_sha256 = hex::sha256(&feed_bytes);
    if feed_sha256 != ts.feed_sha256 {
        return Err(Error::Hash {
            what: "feed".into(),
            against: "the timestamp".into(),
        });
    }
    signed_by(
        &feed_env,
        &root.keys,
        &root.roles.shields,
        "feed",
        "shields",
    )?;
    let feed: Feed = metadata::open(&feed_env, FEED_TYPE)?;
    feed.check()?;
    if feed.version != ts.feed_version {
        return Err(Error::Mismatch {
            what: "feed".into(),
            detail: format!(
                "is version {}, the timestamp names {}",
                feed.version, ts.feed_version
            ),
        });
    }
    if feed.version < state.feed_version {
        return Err(Error::Rollback {
            what: "feed".into(),
            seen: state.feed_version,
            got: feed.version,
        });
    }
    if feed.version == state.feed_version
        && state
            .feed_sha256
            .as_ref()
            .is_some_and(|h| *h != feed_sha256)
    {
        return Err(Error::Equivocation {
            what: "feed".into(),
            version: feed.version,
        });
    }
    fresh("feed", &feed.expires, now, stale_ok, &mut notes)?;

    // 4. The chain since the last feed seen.
    if let Some(seen) = &state.feed_sha256
        && feed.version > state.feed_version
    {
        let mut prev = seen.clone();
        for v in state.feed_version + 1..=feed.version {
            let (bytes, f) = if v == feed.version {
                (feed_bytes.clone(), feed.clone())
            } else {
                let path = dir.join(format!("feed.{v}.json"));
                if !path.exists() {
                    notes.push(format!(
                        "feed chain: version {v} is not in the bundle, so the link from \
                         version {} to {} was not checked",
                        state.feed_version, feed.version
                    ));
                    break;
                }
                let (b, e) = read_envelope(&path)?;
                signed_by(
                    &e,
                    &root.keys,
                    &root.roles.shields,
                    &format!("feed {v}"),
                    "shields",
                )?;
                let f: Feed = metadata::open(&e, FEED_TYPE)?;
                if f.version != v {
                    return Err(Error::Mismatch {
                        what: format!("feed.{v}.json"),
                        detail: format!("is version {}", f.version),
                    });
                }
                (b, f)
            };
            if f.prev.as_deref() != Some(prev.as_str()) {
                return Err(Error::Mismatch {
                    what: format!("feed {v}"),
                    detail: "does not continue the feed seen before (its prev hash differs)".into(),
                });
            }
            prev = hex::sha256(&bytes);
        }
    }

    let state = State {
        root: Some(env),
        timestamp_version: ts.version,
        feed_version: feed.version,
        feed_sha256: Some(feed_sha256.clone()),
    };
    Ok((
        Verified {
            root,
            timestamp: ts,
            feed,
            feed_sha256,
            notes,
            dir: dir.to_path_buf(),
        },
        state,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SecretKey;
    use crate::metadata::{Roles, sign};
    use crate::time;

    const DAY: u64 = 86_400;

    fn now() -> u64 {
        time::parse("2026-11-30T00:00:00Z").unwrap()
    }

    fn key() -> SecretKey {
        SecretKey::generate().unwrap()
    }

    fn id(k: &SecretKey) -> String {
        k.public().keyid()
    }

    fn root(
        version: u64,
        roots: &[&SecretKey],
        threshold: u32,
        shields: &SecretKey,
        ts: &SecretKey,
    ) -> Root {
        let mut keys = BTreeMap::new();
        for k in roots.iter().copied().chain([shields, ts]) {
            keys.insert(id(k), k.public());
        }
        Root {
            spec: SPEC,
            version,
            expires: time::format(now() + 365 * DAY),
            keys,
            roles: Roles {
                root: Role {
                    keyids: roots.iter().map(|k| id(k)).collect(),
                    threshold,
                },
                shields: Role {
                    keyids: vec![id(shields)],
                    threshold: 1,
                },
                timestamp: Role {
                    keyids: vec![id(ts)],
                    threshold: 1,
                },
            },
        }
    }

    fn write(dir: &Path, name: &str, e: &Envelope) -> Vec<u8> {
        let bytes = serde_json::to_vec_pretty(e).unwrap();
        std::fs::write(dir.join(name), &bytes).unwrap();
        bytes
    }

    /// Publishes feed `version` (also as feed.<version>.json) and a
    /// timestamp for it. Returns the feed file's hash.
    fn publish(
        dir: &Path,
        version: u64,
        prev: Option<String>,
        shields: &[(&str, &[u8], Status)],
        shields_key: &SecretKey,
        ts_key: &SecretKey,
    ) -> String {
        std::fs::create_dir_all(dir.join("shields")).unwrap();
        let entries = shields
            .iter()
            .map(|(name, body, status)| {
                std::fs::write(dir.join("shields").join(name), body).unwrap();
                FeedEntry {
                    name: (*name).into(),
                    sha256: hex::sha256(body),
                    length: body.len() as u64,
                    status: *status,
                    reason: None,
                }
            })
            .collect();
        let feed = Feed {
            spec: SPEC,
            version,
            expires: time::format(now() + 90 * DAY),
            prev,
            shields: entries,
        };
        let bytes = write(
            dir,
            "feed.json",
            &sign(FEED_TYPE, &feed, &[shields_key]).unwrap(),
        );
        std::fs::write(dir.join(format!("feed.{version}.json")), &bytes).unwrap();
        let sha = hex::sha256(&bytes);
        timestamp(dir, version, version, &sha, now() + 7 * DAY, ts_key);
        sha
    }

    fn timestamp(
        dir: &Path,
        version: u64,
        feed_version: u64,
        sha: &str,
        expires: u64,
        k: &SecretKey,
    ) {
        let ts = Timestamp {
            spec: SPEC,
            version,
            expires: time::format(expires),
            feed_version,
            feed_sha256: sha.into(),
        };
        write(
            dir,
            "timestamp.json",
            &sign(TIMESTAMP_TYPE, &ts, &[k]).unwrap(),
        );
    }

    struct World {
        root_key: SecretKey,
        shields: SecretKey,
        ts: SecretKey,
        anchor: Envelope,
        dir: tempfile::TempDir,
    }

    fn world() -> World {
        let (root_key, shields, ts) = (key(), key(), key());
        let anchor = sign(
            ROOT_TYPE,
            &root(1, &[&root_key], 1, &shields, &ts),
            &[&root_key],
        )
        .unwrap();
        World {
            root_key,
            shields,
            ts,
            anchor,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    #[test]
    fn a_published_bundle_verifies_and_shields_check_their_hash() {
        let w = world();
        let d = w.dir.path();
        publish(
            d,
            1,
            None,
            &[
                ("copy-fail", b"cut af_alg", Status::Active),
                ("old", b"x", Status::Withdrawn),
            ],
            &w.shields,
            &w.ts,
        );
        let (v, state) = verify(&w.anchor, &State::default(), d, now()).unwrap();
        assert_eq!(v.active().count(), 1);
        assert_eq!(v.withdrawn().next().unwrap().name, "old");
        let entry = v.active().next().unwrap().clone();
        assert_eq!(v.shield(&entry).unwrap(), b"cut af_alg");
        assert_eq!(state.feed_version, 1);
        std::fs::write(d.join("shields/copy-fail"), b"cut nothing").unwrap();
        assert!(matches!(v.shield(&entry), Err(Error::Hash { .. })));
        // The same bundle again is fine (re-import).
        assert!(verify(&w.anchor, &state, d, now()).is_ok());
    }

    #[test]
    fn tampering_wrong_role_and_expiry_are_refused() {
        let w = world();
        let d = w.dir.path();
        publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        // A feed edited after publication no longer matches the timestamp.
        let mut text = std::fs::read_to_string(d.join("feed.json")).unwrap();
        text.push(' ');
        std::fs::write(d.join("feed.json"), &text).unwrap();
        assert!(matches!(
            verify(&w.anchor, &State::default(), d, now()),
            Err(Error::Hash { .. })
        ));
        // A feed signed with the root key instead of the shields key.
        publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.root_key,
            &w.ts,
        );
        assert!(matches!(
            verify(&w.anchor, &State::default(), d, now()),
            Err(Error::Signatures {
                role: "shields",
                ..
            })
        ));
        // An expired timestamp: the host is being kept on an old feed.
        let sha = publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        timestamp(d, 1, 1, &sha, now() - 1, &w.ts);
        assert!(matches!(
            verify(&w.anchor, &State::default(), d, now()),
            Err(Error::Expired { .. })
        ));
        // An expired root.
        assert!(matches!(
            verify(&w.anchor, &State::default(), d, now() + 400 * DAY),
            Err(Error::Expired { .. })
        ));
    }

    #[test]
    fn a_stored_bundle_past_its_validity_is_noted_not_refused() {
        let w = world();
        let d = w.dir.path();
        let sha = publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        let (_, state) = verify(&w.anchor, &State::default(), d, now()).unwrap();
        timestamp(d, 1, 1, &sha, now() + DAY, &w.ts);
        let later = now() + 2 * DAY;
        assert!(matches!(
            verify(&w.anchor, &state, d, later),
            Err(Error::Expired { .. })
        ));
        let (v, _) = verify_stored(&w.anchor, &state, d, later).unwrap();
        assert!(
            v.notes.iter().any(|n| n.starts_with("stale: timestamp")),
            "{:?}",
            v.notes
        );
        // Tampering is still refused.
        std::fs::write(d.join("feed.json"), b"{}").unwrap();
        assert!(verify_stored(&w.anchor, &state, d, later).is_err());
    }

    #[test]
    fn rollback_and_equivocation_are_refused() {
        let w = world();
        let d = w.dir.path();
        let h1 = publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        let (_, s1) = verify(&w.anchor, &State::default(), d, now()).unwrap();
        publish(
            d,
            2,
            Some(h1),
            &[("a", b"a", Status::Active), ("b", b"b", Status::Active)],
            &w.shields,
            &w.ts,
        );
        let (_, s2) = verify(&w.anchor, &s1, d, now()).unwrap();
        // Back to version 1: refused.
        let old = tempfile::tempdir().unwrap();
        publish(
            old.path(),
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        assert!(matches!(
            verify(&w.anchor, &s2, old.path(), now()),
            Err(Error::Rollback { .. })
        ));
        // Another version 2 (a fork): refused.
        let fork = tempfile::tempdir().unwrap();
        let mut forked = s2.clone();
        forked.timestamp_version = 0;
        publish(
            fork.path(),
            2,
            None,
            &[("evil", b"e", Status::Active)],
            &w.shields,
            &w.ts,
        );
        assert!(matches!(
            verify(&w.anchor, &forked, fork.path(), now()),
            Err(Error::Equivocation { .. })
        ));
    }

    #[test]
    fn the_feed_chain_is_checked_and_gaps_are_noted() {
        let w = world();
        let d = w.dir.path();
        let h1 = publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        let (_, s1) = verify(&w.anchor, &State::default(), d, now()).unwrap();
        let h2 = publish(
            d,
            2,
            Some(h1.clone()),
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        publish(
            d,
            3,
            Some(h2),
            &[("a", b"a", Status::Withdrawn)],
            &w.shields,
            &w.ts,
        );
        let (v, _) = verify(&w.anchor, &s1, d, now()).unwrap();
        assert!(v.notes.is_empty(), "{:?}", v.notes);
        // Without feed.2.json the link cannot be checked: noted, not refused.
        std::fs::remove_file(d.join("feed.2.json")).unwrap();
        let (v, _) = verify(&w.anchor, &s1, d, now()).unwrap();
        assert_eq!(v.notes.len(), 1);
        // A version 2 that does not continue version 1: refused.
        let other = tempfile::tempdir().unwrap();
        publish(
            other.path(),
            2,
            Some("00".repeat(32)),
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        assert!(matches!(
            verify(&w.anchor, &s1, other.path(), now()),
            Err(Error::Mismatch { .. })
        ));
    }

    #[test]
    fn root_rotation_needs_both_roots_and_moves_the_roles() {
        let w = world();
        let d = w.dir.path();
        let (new_root, new_shields) = (key(), key());
        let r2 = root(2, &[&new_root], 1, &new_shields, &w.ts);
        // Signed only by the new root, or only by the old one: refused.
        for signers in [vec![&new_root], vec![&w.root_key]] {
            write(d, "root.2.json", &sign(ROOT_TYPE, &r2, &signers).unwrap());
            publish(
                d,
                1,
                None,
                &[("a", b"a", Status::Active)],
                &new_shields,
                &w.ts,
            );
            assert!(
                matches!(
                    verify(&w.anchor, &State::default(), d, now()),
                    Err(Error::Signatures { .. })
                ),
                "{signers:?}"
            );
        }
        // Both: accepted; the new shields key signs, the old one no longer does.
        write(
            d,
            "root.2.json",
            &sign(ROOT_TYPE, &r2, &[&w.root_key, &new_root]).unwrap(),
        );
        let (v, state) = verify(&w.anchor, &State::default(), d, now()).unwrap();
        assert_eq!(v.root.version, 2);
        publish(
            d,
            1,
            None,
            &[("a", b"a", Status::Active)],
            &w.shields,
            &w.ts,
        );
        assert!(
            matches!(
                verify(&w.anchor, &state, d, now()),
                Err(Error::Signatures {
                    role: "shields",
                    ..
                })
            ),
            "the revoked shields key is refused"
        );
        // The remembered root outlives the anchor: the bundle no longer needs root.2.json.
        std::fs::remove_file(d.join("root.2.json")).unwrap();
        publish(
            d,
            2,
            None,
            &[("a", b"a", Status::Active)],
            &new_shields,
            &w.ts,
        );
        let mut s = state.clone();
        s.feed_sha256 = None;
        assert_eq!(verify(&w.anchor, &s, d, now()).unwrap().0.root.version, 2);
    }

    #[test]
    fn thresholds_count_distinct_keys() {
        let (a, b, c, shields, ts) = (key(), key(), key(), key(), key());
        let r1 = root(1, &[&a, &b, &c], 2, &shields, &ts);
        let one = sign(ROOT_TYPE, &r1, &[&a]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        publish(
            dir.path(),
            1,
            None,
            &[("x", b"x", Status::Active)],
            &shields,
            &ts,
        );
        assert!(matches!(
            verify(&one, &State::default(), dir.path(), now()),
            Err(Error::Signatures {
                have: 1,
                need: 2,
                ..
            })
        ));
        let mut twice = one.clone();
        twice.signatures.push(twice.signatures[0].clone());
        assert!(matches!(
            verify(&twice, &State::default(), dir.path(), now()),
            Err(Error::Signatures { have: 1, .. })
        ));
        let two = sign(ROOT_TYPE, &r1, &[&a, &c]).unwrap();
        assert!(verify(&two, &State::default(), dir.path(), now()).is_ok());
    }

    #[test]
    fn names_that_are_paths_are_refused() {
        assert!(metadata::valid_name("copy-fail_2026.1"));
        for bad in ["", "../etc/passwd", "a/b", ".hidden", "a b"] {
            assert!(!metadata::valid_name(bad), "{bad}");
        }
    }
}
