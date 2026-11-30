//! `speculor shield update`: the published shield bundle, fetched over HTTPS
//! into a scratch directory and then imported like a bundle carried by hand.
//! Fetching trusts nothing: the import verifies every file against the root
//! of trust, and on any failure nothing changes.

use std::path::Path;
use std::process::{Command, Stdio};

use speculor_shield::envelope::Envelope;
use speculor_shield::metadata::{self, FEED_TYPE, Feed, Status};

/// Where shields are published while there is no fleet server: a directory
/// of the public repository.
pub const DEFAULT_URL: &str =
    "https://raw.githubusercontent.com/ThallesOwnsIt/Speculor/main/shields";

/// Largest file fetched: shields and metadata are small.
const MAX_BYTES: &str = "4194304";
/// Newer roots probed for (`root.2.json` ...): rotations are rare.
const MAX_ROOT: u32 = 9;

/// A base URL fetching may use: HTTPS, or a local directory (`file://`, for
/// offline mirrors). Plain HTTP is refused: the signatures would still hold,
/// but what a host asks for would be seen and could be held back.
pub fn check_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://") || url.starts_with("file:///") {
        Ok(())
    } else {
        Err(format!(
            "{url}: shields are fetched over https:// (or from file:///)"
        ))
    }
}

/// Fetches into `into` what a bundle needs: the timestamp, the feed, every
/// active shield it lists, and any newer root. Returns the feed's version.
pub fn fetch_bundle(url: &str, into: &Path) -> Result<u64, String> {
    check_url(url)?;
    let base = url.trim_end_matches('/');
    std::fs::create_dir_all(into.join("shields"))
        .map_err(|e| format!("{}: {e}", into.display()))?;
    get(
        &format!("{base}/timestamp.json"),
        &into.join("timestamp.json"),
    )?;
    get(&format!("{base}/feed.json"), &into.join("feed.json"))?;
    let feed = read_feed(&into.join("feed.json"))?;
    for e in feed.shields.iter().filter(|e| e.status == Status::Active) {
        if !metadata::valid_name(&e.name) {
            return Err(format!("the feed names a shield {:?}", e.name));
        }
        get(
            &format!("{base}/shields/{}", e.name),
            &into.join("shields").join(&e.name),
        )?;
    }
    for n in 2..=MAX_ROOT {
        // A missing root ends the probe; the import says if one was needed.
        if get(
            &format!("{base}/root.{n}.json"),
            &into.join(format!("root.{n}.json")),
        )
        .is_err()
        {
            let _ = std::fs::remove_file(into.join(format!("root.{n}.json")));
            break;
        }
    }
    Ok(feed.version)
}

fn read_feed(path: &Path) -> Result<Feed, String> {
    let text = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let env: Envelope = serde_json::from_slice(&text).map_err(|e| format!("feed.json: {e}"))?;
    metadata::open(&env, FEED_TYPE)
}

/// Whether what was fetched is what the store holds already (same timestamp
/// and feed, byte for byte).
pub fn same_as(fetched: &Path, stored: &Path) -> bool {
    ["timestamp.json", "feed.json"].iter().all(|f| {
        matches!(
            (std::fs::read(fetched.join(f)), std::fs::read(stored.join(f))),
            (Ok(a), Ok(b)) if a == b
        )
    })
}

fn get(url: &str, dest: &Path) -> Result<(), String> {
    let out = Command::new("curl")
        .env_remove("NOTIFY_SOCKET")
        .args([
            "--proto",
            "=https,file",
            "--tlsv1.2",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-time",
            "60",
            "--max-filesize",
            MAX_BYTES,
            "--output",
        ])
        .arg(dest)
        .arg(url)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{url}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_or_a_local_directory() {
        assert!(check_url(DEFAULT_URL).is_ok());
        assert!(check_url("file:///srv/mirror/shields").is_ok());
        for bad in [
            "http://example.com/shields",
            "ftp://x/y",
            "/srv/mirror",
            "file://host/x",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_published_bundle_is_fetched_active_shields_only() {
        use speculor_shield::metadata::FeedEntry;
        let src = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(src.path().join("shields")).unwrap();
        std::fs::write(src.path().join("timestamp.json"), b"{}").unwrap();
        std::fs::write(src.path().join("shields/lab"), b"cut").unwrap();
        let entry = |name: &str, status| FeedEntry {
            name: name.into(),
            sha256: String::new(),
            length: 3,
            status,
            reason: None,
        };
        let feed = Feed {
            spec: metadata::SPEC,
            version: 7,
            expires: "2027-01-01T00:00:00Z".into(),
            prev: None,
            shields: vec![
                entry("lab", Status::Active),
                entry("gone", Status::Withdrawn),
            ],
        };
        let env = metadata::sign(FEED_TYPE, &feed, &[]).unwrap();
        std::fs::write(
            src.path().join("feed.json"),
            serde_json::to_vec(&env).unwrap(),
        )
        .unwrap();
        let into = tempfile::tempdir().unwrap();
        let url = format!("file://{}", src.path().display());
        assert_eq!(fetch_bundle(&url, into.path()).unwrap(), 7);
        assert!(into.path().join("shields/lab").exists());
        assert!(
            !into.path().join("shields/gone").exists(),
            "a withdrawn shield is not fetched"
        );
        assert!(!into.path().join("root.2.json").exists());
        assert!(same_as(into.path(), src.path()));
        std::fs::write(src.path().join("timestamp.json"), b"{\"new\": 1}").unwrap();
        assert!(!same_as(into.path(), src.path()), "a new timestamp is news");
        let missing = format!("file://{}/nowhere", src.path().display());
        assert!(fetch_bundle(&missing, &into.path().join("x")).is_err());
    }
}
