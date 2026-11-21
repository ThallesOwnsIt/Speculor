//! Strict TOML configuration loading with lock-free, last-known-good sharing.
//!
//! Ported pattern from the legacy `config` module (TOML + arc-swap), changed to:
//! - reject invalid configuration instead of silently "correcting" it;
//! - keep the last known-good value when a reload fails;
//! - never search implicit locations (the legacy agent read `./config.toml`
//!   from its working directory before `/etc`); callers pass an explicit path.
//!
//! Configuration structs loaded through this module should be annotated with
//! `#[serde(deny_unknown_fields)]` so that a typo fails loudly instead of
//! silently falling back to a default.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::de::DeserializeOwned;

/// A configuration type that can check its own invariants.
pub trait Validate {
    /// Returns a human-readable reason when an invariant does not hold.
    fn validate(&self) -> Result<(), String>;
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot parse config file {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("invalid config in {path}: {reason}")]
    Invalid { path: PathBuf, reason: String },
}

/// Reads, parses and validates the TOML file at `path`.
pub fn load<T: DeserializeOwned + Validate>(path: &Path) -> Result<T, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let value: T = toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    value.validate().map_err(|reason| ConfigError::Invalid {
        path: path.to_path_buf(),
        reason,
    })?;
    Ok(value)
}

/// A configuration value shared across tasks and replaced atomically.
///
/// Readers never block: [`Shared::get`] is a single atomic load. A reader
/// holding an older `Arc<T>` keeps a consistent snapshot until it drops it.
#[derive(Debug)]
pub struct Shared<T> {
    inner: Arc<ArcSwap<T>>,
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Shared<T> {
    pub fn new(value: T) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(value)),
        }
    }

    /// Current snapshot.
    pub fn get(&self) -> Arc<T> {
        self.inner.load_full()
    }

    /// Replaces the value for all holders of this handle.
    pub fn replace(&self, value: T) {
        self.inner.store(Arc::new(value));
    }
}

impl<T: DeserializeOwned + Validate> Shared<T> {
    /// Reloads from `path`. On any error the current value is kept and the
    /// error is returned, so a broken edit never downgrades a running agent.
    pub fn reload_from(&self, path: &Path) -> Result<Arc<T>, ConfigError> {
        let value = Arc::new(load::<T>(path)?);
        self.inner.store(Arc::clone(&value));
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::io::Write;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct Sample {
        interval_secs: u64,
        #[serde(default)]
        paths: Vec<String>,
    }

    impl Validate for Sample {
        fn validate(&self) -> Result<(), String> {
            if self.interval_secs < 5 {
                return Err(format!(
                    "interval_secs must be >= 5, got {}",
                    self.interval_secs
                ));
            }
            Ok(())
        }
    }

    fn write_config(text: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(text.as_bytes()).unwrap();
        file
    }

    #[test]
    fn loads_a_valid_file() {
        let file = write_config("interval_secs = 30\npaths = [\"/etc\"]\n");
        let cfg: Sample = load(file.path()).unwrap();
        assert_eq!(
            cfg,
            Sample {
                interval_secs: 30,
                paths: vec!["/etc".into()]
            }
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let file = write_config("interval_secs = 30\nintervl = 5\n");
        let err = load::<Sample>(file.path()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }), "{err}");
    }

    #[test]
    fn rejects_invalid_values_instead_of_correcting_them() {
        let file = write_config("interval_secs = 1\n");
        let err = load::<Sample>(file.path()).unwrap_err();
        match err {
            ConfigError::Invalid { reason, .. } => assert!(reason.contains(">= 5"), "{reason}"),
            other => panic!("expected Invalid, got {other}"),
        }
    }

    #[test]
    fn missing_file_is_a_read_error() {
        let err = load::<Sample>(Path::new("/nonexistent/speculor/config.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }), "{err}");
    }

    #[test]
    fn failed_reload_keeps_last_known_good() {
        let shared = Shared::new(Sample {
            interval_secs: 30,
            paths: vec![],
        });
        let broken = write_config("interval_secs = \"thirty\"\n");
        assert!(shared.reload_from(broken.path()).is_err());
        assert_eq!(shared.get().interval_secs, 30);

        let invalid = write_config("interval_secs = 2\n");
        assert!(shared.reload_from(invalid.path()).is_err());
        assert_eq!(shared.get().interval_secs, 30);
    }

    #[test]
    fn successful_reload_swaps_while_old_snapshots_stay_valid() {
        let shared = Shared::new(Sample {
            interval_secs: 30,
            paths: vec![],
        });
        let reader = shared.clone();
        let before = reader.get();

        let file = write_config("interval_secs = 60\n");
        shared.reload_from(file.path()).unwrap();

        assert_eq!(reader.get().interval_secs, 60);
        assert_eq!(before.interval_secs, 30);
    }
}
