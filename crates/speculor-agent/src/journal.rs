//! Where the agent's lines go: journald's native protocol when the service's
//! output is the journal (every decision then carries searchable fields:
//! `journalctl -u speculor SPECULOR_VERDICT=DENY`), JSON lines when asked
//! (`--log-format json`, for log shippers), plain lines otherwise.

use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::time::SystemTime;

/// journald's socket for native entries.
const JOURNAL_SOCKET: &str = "/run/systemd/journal/socket";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Format {
    /// Lines for people; native journal entries under systemd.
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// Syslog priorities the agent uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Priority {
    /// A hook stopped working.
    Crit = 2,
    /// Denials and warnings.
    Warning = 4,
    /// What the operator did, and how to undo a denial.
    Notice = 5,
    /// Everything else.
    Info = 6,
}

/// The journal, reached over its native socket.
#[derive(Debug)]
pub struct Journal {
    sock: UnixDatagram,
    path: PathBuf,
}

impl Journal {
    /// The journal, when standard output is connected to it: systemd then
    /// sets `JOURNAL_STREAM` to that stream's device and inode.
    /// `SPECULOR_JOURNAL_SOCKET` names another socket (labs only).
    pub fn detect() -> Option<Self> {
        let want = std::env::var("JOURNAL_STREAM").ok()?;
        let (dev, ino) = want.split_once(':')?;
        let meta = std::fs::metadata("/proc/self/fd/1").ok()?;
        if meta.dev().to_string() != dev || meta.ino().to_string() != ino {
            return None;
        }
        let path = std::env::var_os("SPECULOR_JOURNAL_SOCKET")
            .map_or_else(|| PathBuf::from(JOURNAL_SOCKET), PathBuf::from);
        Some(Self {
            sock: UnixDatagram::unbound().ok()?,
            path,
        })
    }

    /// Sends one entry. Field names are upper case (`MESSAGE`,
    /// `SPECULOR_VERDICT`); values may hold newlines.
    pub fn send(&self, fields: &[(&str, String)]) -> io::Result<()> {
        self.sock.send_to(&encode(fields), &self.path).map(drop)
    }
}

/// journald's native format: `KEY=value\n`, or for a value with a newline
/// `KEY\n`, its length as 64-bit little endian, the value, `\n`.
pub fn encode(fields: &[(&str, String)]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (k, v) in fields {
        buf.extend_from_slice(k.as_bytes());
        if v.contains('\n') {
            buf.push(b'\n');
            buf.extend_from_slice(&(v.len() as u64).to_le_bytes());
            buf.extend_from_slice(v.as_bytes());
        } else {
            buf.push(b'=');
            buf.extend_from_slice(v.as_bytes());
        }
        buf.push(b'\n');
    }
    buf
}

/// The agent's log.
pub struct Log<'a> {
    out: &'a mut dyn Write,
    journal: Option<Journal>,
    format: Format,
}

impl std::fmt::Debug for Log<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Log")
            .field("journal", &self.journal)
            .field("format", &self.format)
            .finish_non_exhaustive()
    }
}

impl<'a> Log<'a> {
    pub fn new(out: &'a mut dyn Write, format: Format) -> Self {
        let journal = match format {
            Format::Text => Journal::detect(),
            Format::Json => None,
        };
        Self {
            out,
            journal,
            format,
        }
    }

    /// Whether entries go to the journal natively.
    pub fn to_journal(&self) -> bool {
        self.journal.is_some()
    }

    /// One entry: a message for people and fields for machines (upper-case
    /// `SPECULOR_*` names; JSON uses them lower case without the prefix).
    pub fn entry(&mut self, priority: Priority, message: &str, fields: &[(&str, String)]) {
        if let Some(j) = &self.journal {
            let mut all: Vec<(&str, String)> = vec![
                ("MESSAGE", message.to_string()),
                ("PRIORITY", (priority as u8).to_string()),
                ("SYSLOG_IDENTIFIER", "speculor".into()),
            ];
            all.extend(fields.iter().cloned());
            if j.send(&all).is_ok() {
                return;
            }
            // Too large or the journal is gone: the plain line still counts.
        }
        let line = match self.format {
            Format::Text => message.to_string(),
            Format::Json => json_line(priority, message, fields),
        };
        let _ = writeln!(self.out, "{line}");
        let _ = self.out.flush();
    }

    pub fn info(&mut self, message: &str) {
        self.entry(Priority::Info, message, &[]);
    }

    pub fn notice(&mut self, message: &str) {
        self.entry(Priority::Notice, message, &[]);
    }

    pub fn warning(&mut self, message: &str) {
        self.entry(Priority::Warning, message, &[]);
    }

    pub fn crit(&mut self, message: &str) {
        self.entry(Priority::Crit, message, &[]);
    }
}

fn json_line(priority: Priority, message: &str, fields: &[(&str, String)]) -> String {
    let mut m = serde_json::Map::new();
    m.insert(
        "time".into(),
        crate::learn::names::utc(SystemTime::now()).into(),
    );
    m.insert("priority".into(), (priority as u8).into());
    m.insert("message".into(), message.into());
    for (k, v) in fields {
        let key = k
            .strip_prefix("SPECULOR_")
            .unwrap_or(k)
            .to_ascii_lowercase();
        let value = v
            .parse::<u64>()
            .map_or_else(|_| serde_json::Value::from(v.as_str()), Into::into);
        m.insert(key, value);
    }
    serde_json::Value::Object(m).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_format_handles_newlines() {
        let b = encode(&[
            ("MESSAGE", "one line".into()),
            ("SPECULOR_VERDICT", "DENY".into()),
            ("REPLY", "a\nb".into()),
        ]);
        let mut want = b"MESSAGE=one line\nSPECULOR_VERDICT=DENY\nREPLY\n".to_vec();
        want.extend_from_slice(&3u64.to_le_bytes());
        want.extend_from_slice(b"a\nb\n");
        assert_eq!(b, want);
    }

    #[test]
    fn json_lines_drop_the_prefix_and_keep_numbers() {
        let mut out = Vec::new();
        {
            let mut log = Log {
                out: &mut out,
                journal: None,
                format: Format::Json,
            };
            log.entry(
                Priority::Warning,
                "DENY  socket_create AF_ALG (38)",
                &[
                    ("SPECULOR_VERDICT", "DENY".into()),
                    ("SPECULOR_UID", "1000".into()),
                ],
            );
        }
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["verdict"], "DENY");
        assert_eq!(v["uid"], 1000);
        assert_eq!(v["priority"], 4);
        assert_eq!(v["message"], "DENY  socket_create AF_ALG (38)");
    }

    #[test]
    fn entries_reach_a_journal_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal");
        let server = UnixDatagram::bind(&path).unwrap();
        let j = Journal {
            sock: UnixDatagram::unbound().unwrap(),
            path,
        };
        let mut out = Vec::new();
        {
            let mut log = Log {
                out: &mut out,
                journal: Some(j),
                format: Format::Text,
            };
            log.entry(
                Priority::Notice,
                "hello",
                &[("SPECULOR_EVENT", "test".into())],
            );
        }
        assert!(out.is_empty(), "nothing on stdout when the journal took it");
        let mut buf = [0u8; 512];
        let n = server.recv(&mut buf).unwrap();
        let got = String::from_utf8_lossy(&buf[..n]);
        assert!(got.contains("MESSAGE=hello\n"), "{got}");
        assert!(got.contains("PRIORITY=5\n"), "{got}");
        assert!(got.contains("SPECULOR_EVENT=test\n"), "{got}");
    }
}
