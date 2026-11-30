//! DSSE envelopes (the in-toto/Sigstore signing envelope): signatures over
//! `"DSSEv1" SP len(type) SP type SP len(payload) SP payload`, so the
//! payload's type is signed too and its bytes are taken as they are.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::keys::{PublicKey, SecretKey};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// The payload, base64.
    pub payload: String,
    pub signatures: Vec<Sig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sig {
    pub keyid: String,
    /// The signature, base64.
    pub sig: String,
}

/// The bytes a signature covers.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    v.extend_from_slice(payload);
    v
}

impl Envelope {
    pub fn new(payload_type: &str, payload: &[u8]) -> Self {
        Self {
            payload_type: payload_type.into(),
            payload: STANDARD.encode(payload),
            signatures: Vec::new(),
        }
    }

    /// The bytes to sign (for an external signer, e.g. a hardware token).
    pub fn to_sign(&self) -> Result<Vec<u8>, String> {
        Ok(pae(&self.payload_type, &self.payload()?))
    }

    pub fn sign(&mut self, key: &SecretKey) -> Result<(), String> {
        let sig = key.sign(&self.to_sign()?);
        self.add_signature(&key.public(), &sig);
        Ok(())
    }

    /// Adds a signature made elsewhere.
    pub fn add_signature(&mut self, key: &PublicKey, sig: &[u8]) {
        let keyid = key.keyid();
        self.signatures.retain(|s| s.keyid != keyid);
        self.signatures.push(Sig {
            keyid,
            sig: STANDARD.encode(sig),
        });
    }

    pub fn payload(&self) -> Result<Vec<u8>, String> {
        STANDARD
            .decode(&self.payload)
            .map_err(|e| format!("payload is not base64: {e}"))
    }

    /// The ids among `allowed` whose signature verifies, each counted once
    /// however many times it appears.
    pub fn valid_signers(
        &self,
        keys: &BTreeMap<String, PublicKey>,
        allowed: &[String],
    ) -> Result<BTreeSet<String>, String> {
        let msg = self.to_sign()?;
        let mut ok = BTreeSet::new();
        for s in &self.signatures {
            if !allowed.contains(&s.keyid) || ok.contains(&s.keyid) {
                continue;
            }
            let (Some(key), Ok(sig)) = (keys.get(&s.keyid), STANDARD.decode(&s.sig)) else {
                continue;
            };
            if key.keyid() == s.keyid && key.verify(&msg, &sig) {
                ok.insert(s.keyid.clone());
            }
        }
        Ok(ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_cover_type_and_payload() {
        let k = SecretKey::generate().unwrap();
        let keys = BTreeMap::from([(k.public().keyid(), k.public())]);
        let ids = vec![k.public().keyid()];
        let mut e = Envelope::new("application/x-test", b"hello");
        e.sign(&k).unwrap();
        e.sign(&k).unwrap();
        assert_eq!(e.signatures.len(), 1, "one signature per key");
        assert_eq!(e.valid_signers(&keys, &ids).unwrap().len(), 1);
        let mut other_type = e.clone();
        other_type.payload_type = "application/x-other".into();
        assert!(other_type.valid_signers(&keys, &ids).unwrap().is_empty());
        let mut other_payload = e.clone();
        other_payload.payload = STANDARD.encode(b"hellO");
        assert!(other_payload.valid_signers(&keys, &ids).unwrap().is_empty());
        assert!(
            e.valid_signers(&keys, &[]).unwrap().is_empty(),
            "a key outside the role does not count"
        );
        assert_eq!(pae("t", b"ab"), b"DSSEv1 1 t 2 ab".to_vec());
    }
}
