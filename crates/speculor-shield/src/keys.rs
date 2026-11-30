//! Keys. Public keys name their algorithm (only Ed25519 today) and are
//! identified by the SHA-256 of `alg:public`, so a key id never stands for
//! the same bytes under another algorithm.
//!
//! Secret keys in files are for development and tests; real roles keep
//! theirs on hardware tokens (D25), and `speculor-sign` takes signatures
//! from an external command for those.

use std::io::{Read, Write};
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::hex;

pub const ED25519: &str = "ed25519";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub alg: String,
    /// The key, hex.
    pub public: String,
}

impl PublicKey {
    pub fn ed25519(vk: &VerifyingKey) -> Self {
        Self {
            alg: ED25519.into(),
            public: hex::encode(vk.as_bytes()),
        }
    }

    pub fn keyid(&self) -> String {
        hex::sha256(format!("{}:{}", self.alg, self.public).as_bytes())
    }

    /// Whether `sig` is this key's signature of `msg`. Unknown algorithms,
    /// malformed keys and weak (small-order) keys never verify.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if self.alg != ED25519 {
            return false;
        }
        let Some(Ok(bytes)) = hex::decode(&self.public).map(<[u8; 32]>::try_from) else {
            return false;
        };
        let (Ok(vk), Ok(sig)) = (VerifyingKey::from_bytes(&bytes), Signature::from_slice(sig))
        else {
            return false;
        };
        !vk.is_weak() && vk.verify_strict(msg, &sig).is_ok()
    }
}

/// A secret key in a file (development, tests).
pub struct SecretKey {
    signing: SigningKey,
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretKey")
            .field("keyid", &self.public().keyid())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretFile {
    alg: String,
    secret: String,
    public: String,
}

impl SecretKey {
    /// A new key from the kernel's random source.
    pub fn generate() -> std::io::Result<Self> {
        let mut seed = [0u8; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
        let signing = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(Self { signing })
    }

    pub fn public(&self) -> PublicKey {
        PublicKey::ed25519(&self.signing.verifying_key())
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).to_bytes().to_vec()
    }

    /// Writes the key owner-only; refuses to overwrite a file.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let text = serde_json::to_string_pretty(&SecretFile {
            alg: ED25519.into(),
            secret: hex::encode(self.signing.as_bytes()),
            public: self.public().public,
        })?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file: SecretFile =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if file.alg != ED25519 {
            return Err(format!(
                "{}: unknown algorithm {:?}",
                path.display(),
                file.alg
            ));
        }
        let bytes: [u8; 32] = hex::decode(&file.secret)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| format!("{}: malformed secret key", path.display()))?;
        let key = Self {
            signing: SigningKey::from_bytes(&bytes),
        };
        if key.public().public != file.public {
            return Err(format!(
                "{}: the public key does not match the secret one",
                path.display()
            ));
        }
        Ok(key)
    }
}

/// A public key from a file: a public key (`{"alg", "public"}`) or a
/// secret key file, whose public half is taken.
pub fn load_public(path: &Path) -> Result<PublicKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Ok(k) = serde_json::from_str::<PublicKey>(&text) {
        return Ok(k);
    }
    SecretKey::load(path).map(|k| k.public())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_files() {
        let k = SecretKey::generate().unwrap();
        let p = k.public();
        let sig = k.sign(b"msg");
        assert!(p.verify(b"msg", &sig));
        assert!(!p.verify(b"msh", &sig));
        let other = PublicKey {
            alg: "rsa".into(),
            ..p.clone()
        };
        assert!(!other.verify(b"msg", &sig), "unknown algorithm");
        assert_ne!(other.keyid(), p.keyid(), "the id binds the algorithm");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k.json");
        k.save(&path).unwrap();
        assert!(k.save(&path).is_err(), "never overwrites");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(SecretKey::load(&path).unwrap().public(), p);
        assert_eq!(load_public(&path).unwrap(), p);
        assert!(!format!("{k:?}").contains(&hex::encode(k.signing.as_bytes())));
    }
}
