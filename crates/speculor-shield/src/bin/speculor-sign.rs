//! `speculor-sign`: the publisher's tool for the signed feed (D25). It never
//! runs on hosts.
//!
//! Keys in files are for development and tests. For the real roles, whose
//! keys live on hardware tokens, pass `--external-pub <public key file>
//! --external-cmd <command>`: the command gets the bytes to sign on stdin
//! and prints the raw 64-byte Ed25519 signature on stdout (a PKCS#11 tool
//! for the token, for instance). A root rotation needs the old and the new
//! root to sign: sign with one, then `cosign` with the other.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use clap::{Args, Parser, Subcommand};

use speculor_shield::envelope::Envelope;
use speculor_shield::keys::{self, PublicKey, SecretKey};
use speculor_shield::metadata::{
    self, FEED_TYPE, Feed, FeedEntry, ROOT_TYPE, Role, Roles, Root, SPEC, Status, TIMESTAMP_TYPE,
    Timestamp,
};
use speculor_shield::{hex, time, trust};

#[derive(Debug, Parser)]
#[command(
    name = "speculor-sign",
    version,
    about = "Sign Speculor's shield feed (publisher side)."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Args)]
struct Signers {
    /// A secret key file to sign with (repeatable).
    #[arg(long = "sign")]
    sign: Vec<PathBuf>,
    /// Public key of a key held elsewhere (a hardware token).
    #[arg(long, requires = "external_cmd")]
    external_pub: Option<PathBuf>,
    /// Command that signs stdin with that key and prints the raw signature.
    #[arg(long, requires = "external_pub")]
    external_cmd: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Make a key: <out> (secret, owner-only) and <out>.pub.
    Keygen { out: PathBuf },
    /// Write a root: which keys hold which role.
    Root {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        version: u64,
        /// `+365d` or `YYYY-MM-DDTHH:MM:SSZ`.
        #[arg(long, default_value = "+365d")]
        expires: String,
        #[arg(long = "root-key", required = true)]
        root_keys: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        root_threshold: u32,
        #[arg(long = "shields-key", required = true)]
        shields_keys: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        shields_threshold: u32,
        #[arg(long = "timestamp-key", required = true)]
        timestamp_keys: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        timestamp_threshold: u32,
        #[command(flatten)]
        signers: Signers,
    },
    /// Write feed <version> into a bundle from a directory of shield files;
    /// it names the hash of the bundle's previous feed.json.
    Feed {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        version: u64,
        #[arg(long, default_value = "+90d")]
        expires: String,
        /// Directory of shield files to publish (copied into the bundle).
        #[arg(long)]
        shields: PathBuf,
        /// Withdraw a shield: NAME or NAME=reason (repeatable).
        #[arg(long)]
        withdraw: Vec<String>,
        #[command(flatten)]
        signers: Signers,
    },
    /// Write the bundle's timestamp for its feed.json.
    Timestamp {
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        version: u64,
        #[arg(long, default_value = "+7d")]
        expires: String,
        #[command(flatten)]
        signers: Signers,
    },
    /// Add signatures to a signed document (a root rotation's second root).
    Cosign {
        file: PathBuf,
        #[command(flatten)]
        signers: Signers,
    },
    /// Sign stdin with a key file and print the raw signature: what an
    /// external signer (a hardware token's tool) must do. For tests.
    #[command(hide = true)]
    RawSign {
        #[arg(long)]
        key: PathBuf,
    },
    /// Check a bundle as a host would, against a root it trusts.
    Verify {
        #[arg(long)]
        anchor: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("speculor-sign: {e}");
            ExitCode::from(1)
        }
    }
}

fn run(cmd: Cmd) -> Result<(), String> {
    let now = time::now();
    let expiry = |s: &str| {
        time::parse_expiry(s, now)
            .map(time::format)
            .ok_or_else(|| format!("bad expiry {s:?}: use +<days>d or YYYY-MM-DDTHH:MM:SSZ"))
    };
    match cmd {
        Cmd::Keygen { out } => {
            let k = SecretKey::generate().map_err(|e| e.to_string())?;
            k.save(&out)
                .map_err(|e| format!("{}: {e}", out.display()))?;
            let pub_path = PathBuf::from(format!("{}.pub", out.display()));
            let text = serde_json::to_string_pretty(&k.public()).map_err(|e| e.to_string())?;
            std::fs::write(&pub_path, text + "\n")
                .map_err(|e| format!("{}: {e}", pub_path.display()))?;
            println!("{} ({})", k.public().keyid(), pub_path.display());
            Ok(())
        }
        Cmd::Root {
            out,
            version,
            expires,
            root_keys,
            root_threshold,
            shields_keys,
            shields_threshold,
            timestamp_keys,
            timestamp_threshold,
            signers,
        } => {
            let mut keys = std::collections::BTreeMap::new();
            let mut role = |paths: &[PathBuf], threshold: u32| -> Result<Role, String> {
                let mut ids = Vec::new();
                for p in paths {
                    let k = keys::load_public(p)?;
                    ids.push(k.keyid());
                    keys.insert(k.keyid(), k);
                }
                Ok(Role {
                    keyids: ids,
                    threshold,
                })
            };
            let roles = Roles {
                root: role(&root_keys, root_threshold)?,
                shields: role(&shields_keys, shields_threshold)?,
                timestamp: role(&timestamp_keys, timestamp_threshold)?,
            };
            let root = Root {
                spec: SPEC,
                version,
                expires: expiry(&expires)?,
                keys,
                roles,
            };
            root.check()?;
            let env = signed(ROOT_TYPE, &root, &signers)?;
            write_new(&out, &env)
        }
        Cmd::Feed {
            bundle,
            version,
            expires,
            shields,
            withdraw,
            signers,
        } => {
            let current = bundle.join("feed.json");
            let (prev, previous): (Option<String>, Option<Feed>) = if current.exists() {
                let bytes = std::fs::read(&current).map_err(|e| e.to_string())?;
                let env: Envelope = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
                (
                    Some(hex::sha256(&bytes)),
                    Some(metadata::open(&env, FEED_TYPE)?),
                )
            } else {
                (None, None)
            };
            if let Some(p) = &previous
                && version <= p.version
            {
                return Err(format!("version {version} is not after {}", p.version));
            }
            std::fs::create_dir_all(bundle.join("shields")).map_err(|e| e.to_string())?;
            let mut entries = Vec::new();
            let mut names: Vec<_> = std::fs::read_dir(&shields)
                .map_err(|e| format!("{}: {e}", shields.display()))?
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            for name in names {
                if !metadata::valid_name(&name) {
                    return Err(format!("{name:?}: shield names are letters, digits, . _ -"));
                }
                let body = std::fs::read(shields.join(&name)).map_err(|e| e.to_string())?;
                std::fs::write(bundle.join("shields").join(&name), &body)
                    .map_err(|e| e.to_string())?;
                entries.push(FeedEntry {
                    name,
                    sha256: hex::sha256(&body),
                    length: body.len() as u64,
                    status: Status::Active,
                    reason: None,
                });
            }
            // Withdrawn shields stay listed, so hosts learn to drop them.
            for w in withdraw {
                let (name, reason) = match w.split_once('=') {
                    Some((n, r)) => (n.to_string(), Some(r.to_string())),
                    None => (w.clone(), None),
                };
                let old = previous
                    .as_ref()
                    .and_then(|p| p.shields.iter().find(|s| s.name == name))
                    .ok_or_else(|| format!("cannot withdraw {name}: not in the previous feed"))?;
                entries.retain(|e| e.name != name);
                entries.push(FeedEntry {
                    status: Status::Withdrawn,
                    reason,
                    ..old.clone()
                });
            }
            let feed = Feed {
                spec: SPEC,
                version,
                expires: expiry(&expires)?,
                prev,
                shields: entries,
            };
            feed.check()?;
            let env = signed(FEED_TYPE, &feed, &signers)?;
            let bytes = pretty(&env)?;
            std::fs::write(bundle.join(format!("feed.{version}.json")), &bytes)
                .map_err(|e| e.to_string())?;
            std::fs::write(&current, &bytes).map_err(|e| e.to_string())?;
            println!(
                "feed {version}: {} shields, sha256 {}",
                feed.shields.len(),
                hex::sha256(&bytes)
            );
            Ok(())
        }
        Cmd::Timestamp {
            bundle,
            version,
            expires,
            signers,
        } => {
            let bytes = std::fs::read(bundle.join("feed.json")).map_err(|e| e.to_string())?;
            let env: Envelope = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            let feed: Feed = metadata::open(&env, FEED_TYPE)?;
            let ts = Timestamp {
                spec: SPEC,
                version,
                expires: expiry(&expires)?,
                feed_version: feed.version,
                feed_sha256: hex::sha256(&bytes),
            };
            let env = signed(TIMESTAMP_TYPE, &ts, &signers)?;
            std::fs::write(bundle.join("timestamp.json"), pretty(&env)?).map_err(|e| e.to_string())
        }
        Cmd::Cosign { file, signers } => {
            let text = std::fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let mut env: Envelope = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
            add_signatures(&mut env, &signers)?;
            std::fs::write(&file, pretty(&env)?).map_err(|e| e.to_string())
        }
        Cmd::RawSign { key } => {
            use std::io::Read;
            let k = SecretKey::load(&key)?;
            let mut msg = Vec::new();
            std::io::stdin()
                .read_to_end(&mut msg)
                .map_err(|e| e.to_string())?;
            std::io::stdout()
                .write_all(&k.sign(&msg))
                .map_err(|e| e.to_string())
        }
        Cmd::Verify { anchor, bundle } => {
            let text = std::fs::read(&anchor).map_err(|e| format!("{}: {e}", anchor.display()))?;
            let anchor: Envelope = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
            let (v, _) = trust::verify(&anchor, &trust::State::default(), &bundle, now)
                .map_err(|e| e.to_string())?;
            println!(
                "ok: root {} (expires {}), timestamp {} (expires {}), feed {} (expires {})",
                v.root.version,
                v.root.expires,
                v.timestamp.version,
                v.timestamp.expires,
                v.feed.version,
                v.feed.expires
            );
            for s in &v.feed.shields {
                let state = match s.status {
                    Status::Active => {
                        v.shield(s).map_err(|e| e.to_string())?;
                        "active".to_string()
                    }
                    Status::Withdrawn => format!(
                        "withdrawn{}",
                        s.reason
                            .as_ref()
                            .map(|r| format!(": {r}"))
                            .unwrap_or_default()
                    ),
                };
                println!("  {} {state}", s.name);
            }
            for n in &v.notes {
                println!("  note: {n}");
            }
            Ok(())
        }
    }
}

fn pretty(env: &Envelope) -> Result<Vec<u8>, String> {
    let mut b = serde_json::to_vec_pretty(env).map_err(|e| e.to_string())?;
    b.push(b'\n');
    Ok(b)
}

fn write_new(path: &Path, env: &Envelope) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(&pretty(env)?).map_err(|e| e.to_string())
}

fn signed<T: serde::Serialize>(
    payload_type: &str,
    doc: &T,
    s: &Signers,
) -> Result<Envelope, String> {
    let mut env = metadata::sign(payload_type, doc, &[])?;
    add_signatures(&mut env, s)?;
    Ok(env)
}

fn add_signatures(env: &mut Envelope, s: &Signers) -> Result<(), String> {
    if s.sign.is_empty() && s.external_pub.is_none() {
        return Err("no signer: give --sign <key file> or --external-pub/--external-cmd".into());
    }
    for p in &s.sign {
        env.sign(&SecretKey::load(p)?)?;
    }
    if let (Some(pub_path), Some(cmd)) = (&s.external_pub, &s.external_cmd) {
        let key: PublicKey = keys::load_public(pub_path)?;
        let msg = env.to_sign()?;
        let sig = external_sign(cmd, &msg)?;
        if !key.verify(&msg, &sig) {
            return Err(format!(
                "the signature from {cmd:?} does not verify with {}",
                pub_path.display()
            ));
        }
        env.add_signature(&key, &sig);
    }
    Ok(())
}

fn external_sign(cmd: &str, msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{cmd:?}: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(msg)
        .map_err(|e| format!("{cmd:?}: {e}"))?;
    let out = child
        .wait_with_output()
        .map_err(|e| format!("{cmd:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{cmd:?} failed ({})", out.status));
    }
    Ok(out.stdout)
}
