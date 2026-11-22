//! Read-only access to a filesystem root.
//!
//! Every probe reads through [`SysRoot`] so tests can point it at a fake tree
//! of `/proc`, `/sys`, `/etc` and `/lib/modules`.

use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct SysRoot {
    base: PathBuf,
}

impl SysRoot {
    /// The real root of the running host.
    pub fn host() -> Self {
        Self::at("/")
    }

    pub fn at(base: impl Into<PathBuf>) -> Self {
        Self { base: base.into() }
    }

    /// Absolute path of `rel` under this root.
    pub fn path(&self, rel: &str) -> PathBuf {
        self.base.join(rel.trim_start_matches('/'))
    }

    pub fn read(&self, rel: &str) -> Option<String> {
        fs::read_to_string(self.path(rel)).ok()
    }

    pub fn read_bytes(&self, rel: &str) -> Option<Vec<u8>> {
        fs::read(self.path(rel)).ok()
    }

    pub fn read_trimmed(&self, rel: &str) -> Option<String> {
        self.read(rel).map(|s| s.trim().to_string())
    }

    pub fn exists(&self, rel: &str) -> bool {
        self.path(rel).exists()
    }

    pub fn is_dir(&self, rel: &str) -> bool {
        self.path(rel).is_dir()
    }

    /// Entry names of a directory, sorted. Empty when unreadable.
    pub fn list(&self, rel: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.path(rel))
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    pub fn read_link(&self, rel: &str) -> Option<String> {
        fs::read_link(self.path(rel))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    /// Value of a sysctl such as `kernel.io_uring_disabled`.
    pub fn sysctl(&self, name: &str) -> Option<String> {
        self.read_trimmed(&format!("proc/sys/{}", name.replace('.', "/")))
    }
}

#[cfg(test)]
pub(crate) mod fake {
    //! Builder for fake roots used across posture tests.

    use super::SysRoot;
    use std::path::Path;

    pub struct FakeRoot {
        dir: tempfile::TempDir,
    }

    impl FakeRoot {
        pub fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        pub fn file(self, rel: &str, contents: &str) -> Self {
            let path = self.dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
            self
        }

        pub fn dir(self, rel: &str) -> Self {
            std::fs::create_dir_all(self.dir.path().join(rel)).unwrap();
            self
        }

        pub fn sysctl(self, name: &str, value: &str) -> Self {
            let rel = format!("proc/sys/{}", name.replace('.', "/"));
            self.file(&rel, &format!("{value}\n"))
        }

        pub fn root(&self) -> SysRoot {
            SysRoot::at(self.dir.path())
        }

        #[allow(dead_code)]
        pub fn base(&self) -> &Path {
            self.dir.path()
        }
    }
}
