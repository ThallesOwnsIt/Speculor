//! `speculor review`: the allow rules of a host, reviewed with checkboxes.
//!
//! This module is the model, with no terminal in it: what the policy allows
//! now, what learning saw, grouped by operation with what each surface is;
//! which rules are checked; and the new policy text. The policy is rewritten
//! only where its `[[allow]]` tables are: the cut, kernel approvals, shield
//! settings and comments stay as they were.

pub mod ui;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use speculor_bpf::allowlist::AllowSpec;
use speculor_bpf::guard::Hook;

use crate::learn::{self, Candidate, Learner, Operation, names};
use crate::policy::{self, Cut};
use crate::posture::risk::{self, SurfaceInfo};

/// What learning saw of one rule's operation and program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    pub count: u64,
    pub first: SystemTime,
    pub last: SystemTime,
    pub comms: Vec<String>,
    pub euids: Vec<u32>,
}

/// One allow rule, checked or not.
#[derive(Debug, Clone)]
pub struct Item {
    pub spec: AllowSpec,
    /// In the policy being written.
    pub checked: bool,
    /// In the policy on disk (or, with none, in the candidate file).
    pub was: bool,
    pub seen: Option<Seen>,
    /// Why learning would not enable it by itself (a coarse rule...).
    pub note: Option<String>,
}

/// The rules for one operation.
#[derive(Debug, Clone)]
pub struct Group {
    pub op: Operation,
    pub title: String,
    pub surface: Option<SurfaceInfo>,
    /// The policy cuts this operation: without a rule it is denied.
    pub cut: bool,
    pub items: Vec<Item>,
}

#[derive(Debug, Clone)]
pub struct Review {
    pub groups: Vec<Group>,
    /// The policy (or candidate) file, split around its `[[allow]]` tables.
    pieces: Vec<Piece>,
    pub cut: Cut,
    /// A policy file existed; otherwise the candidate file is the base.
    pub had_policy: bool,
    pub policy_path: PathBuf,
    /// Something the screen should say first (learning unreadable...).
    pub warning: Option<String>,
}

/// Where the review reads from.
#[derive(Debug, Clone)]
pub struct Sources {
    pub policy: PathBuf,
    pub learned: PathBuf,
    pub state: PathBuf,
}

impl Review {
    /// Reads the policy, the candidate file and the learning state.
    pub fn load(src: &Sources) -> Result<Self, String> {
        let read = |p: &Path| match std::fs::read_to_string(p) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", p.display())),
        };
        let policy = read(&src.policy)?;
        let learned = read(&src.learned)?;
        // Without the learning state the policy can still be reviewed.
        let (candidates, warning) = match learn::state::load(&src.state) {
            Ok(Some(earlier)) => (Learner::with_prior(earlier.observations).candidates(), None),
            Ok(None) => (Vec::new(), None),
            Err(e) => (
                Vec::new(),
                Some(format!("what learning saw is unreadable ({e}): rules only")),
            ),
        };
        let mut r = Self::build(
            policy.as_deref(),
            learned.as_deref(),
            candidates,
            &src.policy,
        )?;
        r.warning = warning;
        Ok(r)
    }

    /// The review of `policy` (or, without one, of the candidate file) and of
    /// what learning proposes.
    pub fn build(
        policy: Option<&str>,
        learned: Option<&str>,
        candidates: Vec<Candidate>,
        policy_path: &Path,
    ) -> Result<Self, String> {
        let (text, had_policy) = match (policy, learned) {
            (Some(p), _) => (p, true),
            (None, Some(l)) => (l, false),
            (None, None) => {
                return Err(
                    "nothing to review yet: no policy, and learning has written no candidates \
                     (is the speculor service running?)"
                        .into(),
                );
            }
        };
        let parsed = policy::parse_policy(text).map_err(|e| {
            format!(
                "{}: {e}",
                if had_policy {
                    "the policy"
                } else {
                    "the candidate file"
                }
            )
        })?;
        let cut = parsed.cut.clone().unwrap_or_else(Cut::none);
        let mut items: Vec<Item> = Vec::new();
        for spec in &parsed.allow {
            if !items.iter().any(|i| i.spec == *spec) {
                items.push(Item {
                    spec: spec.clone(),
                    checked: true,
                    was: true,
                    seen: None,
                    note: None,
                });
            }
        }
        for c in candidates {
            let seen = Seen {
                count: c.count,
                first: c.first_seen,
                last: c.last_seen,
                comms: c.comms.iter().cloned().collect(),
                euids: c.euids.iter().copied().collect(),
            };
            let note = c.disabled_because(cut.userns).map(str::to_string);
            match items.iter_mut().find(|i| i.spec == c.spec) {
                Some(i) => {
                    i.seen = Some(seen);
                    i.note = note;
                }
                None => items.push(Item {
                    spec: c.spec,
                    checked: false,
                    was: false,
                    seen: Some(seen),
                    note,
                }),
            }
        }
        let mut by_op: BTreeMap<Operation, Vec<Item>> = BTreeMap::new();
        for i in items {
            by_op
                .entry(Operation::of_spec(&i.spec))
                .or_default()
                .push(i);
        }
        let groups = by_op
            .into_iter()
            .map(|(op, mut items)| {
                items.sort_by(|a, b| {
                    let n = |i: &Item| i.seen.as_ref().map_or(0, |s| s.count);
                    n(b).cmp(&n(a)).then_with(|| a.spec.exe.cmp(&b.spec.exe))
                });
                Group {
                    title: op.describe(),
                    surface: surface_of(&op),
                    cut: crate::shield::uses(&cut, &op),
                    op,
                    items,
                }
            })
            .collect();
        Ok(Self {
            groups,
            pieces: split(text),
            cut,
            had_policy,
            policy_path: policy_path.to_path_buf(),
            warning: None,
        })
    }

    pub fn toggle(&mut self, group: usize, item: usize) {
        if let Some(i) = self
            .groups
            .get_mut(group)
            .and_then(|g| g.items.get_mut(item))
        {
            i.checked = !i.checked;
        }
    }

    /// Rules the new policy adds and drops, compared with the one on disk.
    pub fn changes(&self) -> (Vec<&Item>, Vec<&Item>) {
        let all = self.groups.iter().flat_map(|g| g.items.iter());
        let added = all
            .clone()
            .filter(|i| i.checked && !(i.was && self.had_policy))
            .collect();
        let dropped = all
            .filter(|i| !i.checked && i.was && self.had_policy)
            .collect();
        (added, dropped)
    }

    /// Whether a box was changed on this screen.
    pub fn touched(&self) -> bool {
        self.groups
            .iter()
            .flat_map(|g| g.items.iter())
            .any(|i| i.checked != i.was)
    }

    /// Whether writing would change anything.
    pub fn dirty(&self) -> bool {
        let (a, d) = self.changes();
        !a.is_empty() || !d.is_empty() || !self.had_policy
    }

    /// The new policy: the file as it was, its `[[allow]]` tables kept in
    /// place (comments too) while their rule stays checked, dropped
    /// otherwise; newly checked rules at the end, with what learning saw as a
    /// comment inside each.
    pub fn render(&self) -> String {
        let checked = |spec: &AllowSpec| {
            self.groups
                .iter()
                .flat_map(|g| g.items.iter())
                .any(|i| i.checked && i.spec == *spec)
        };
        let mut out = String::new();
        let mut kept: Vec<&AllowSpec> = Vec::new();
        for p in &self.pieces {
            match p {
                Piece::Text(t) => out += t,
                Piece::Allow {
                    text,
                    spec: Some(s),
                } => {
                    if checked(s) {
                        out += text;
                        kept.push(s);
                    }
                }
                // A table that does not stand alone: kept as written.
                Piece::Allow { text, spec: None } => out += text,
            }
        }
        let mut out = out.trim_end().to_string();
        out.push('\n');
        for g in &self.groups {
            for i in g
                .items
                .iter()
                .filter(|i| i.checked && !kept.contains(&&i.spec))
            {
                let Some(table) = policy::render_spec(&i.spec) else {
                    continue;
                };
                let mut lines = table.lines();
                if let Some(head) = lines.next() {
                    out.push('\n');
                    out += head;
                    out.push('\n');
                    if let Some(s) = &i.seen {
                        out += &format!(
                            "# {}: seen {} times, last {}{}\n",
                            g.title,
                            s.count,
                            names::utc(s.last),
                            if s.comms.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", s.comms.join(", "))
                            }
                        );
                    }
                    for l in lines {
                        out += l;
                        out.push('\n');
                    }
                }
            }
        }
        out
    }
}

/// What the catalogue knows about an operation's surface.
fn surface_of(op: &Operation) -> Option<SurfaceInfo> {
    match op.hook {
        Hook::SocketCreate => op.family.and_then(|f| risk::socket_surface(f, op.protocol)),
        Hook::KernelModuleRequest | Hook::KernelReadFile => {
            op.module.as_deref().and_then(risk::module_surface)
        }
        Hook::FileIoctl => risk::surface("ldisc"),
        Hook::IoUring => risk::surface("io_uring"),
        Hook::NetlinkSend => risk::surface("net_sched"),
        Hook::SocketSetsockopt if op.module.as_deref() == Some("tcp-ulp") => risk::surface("ktls"),
        Hook::SocketSetsockopt => risk::surface("xtables"),
        Hook::FsContextParseParam => match op.module.as_deref() {
            Some("cgroup") => risk::surface("cgroup_v1"),
            Some(fs) => {
                risk::module_surface(&format!("fs-{fs}")).or_else(|| risk::surface("fs_params"))
            }
            None => risk::surface("fs_params"),
        },
        Hook::UsernsCreate | Hook::BprmCheck => None,
    }
}

/// A piece of a policy file: text that stays as it is, or one `[[allow]]`
/// table, kept with its comments while its rule stays allowed.
#[derive(Debug, Clone)]
enum Piece {
    Text(String),
    Allow {
        text: String,
        spec: Option<AllowSpec>,
    },
}

/// Splits a policy into its `[[allow]]` tables and the rest. A table runs
/// from its header to its last key: comments and blank lines after that
/// belong to what follows (they usually introduce it).
fn split(text: &str) -> Vec<Piece> {
    fn close(out: &mut Vec<Piece>, table: &mut Vec<&str>, trailing: &mut Vec<&str>) {
        if table.is_empty() {
            return;
        }
        let text: String = table.iter().map(|l| format!("{l}\n")).collect();
        let spec = policy::parse_policy(&text)
            .ok()
            .and_then(|p| p.allow.into_iter().next());
        out.push(Piece::Allow { text, spec });
        table.clear();
        out.push(Piece::Text(
            trailing.drain(..).map(|l| format!("{l}\n")).collect(),
        ));
    }
    let mut out = Vec::new();
    let (mut table, mut trailing): (Vec<&str>, Vec<&str>) = (Vec::new(), Vec::new());
    let mut rest = String::new();
    for line in text.lines() {
        let t = line.trim_start();
        let header = t.starts_with('[');
        if header || table.is_empty() {
            if !table.is_empty() {
                close(&mut out, &mut table, &mut trailing);
            }
            if header && t.starts_with("[[allow]]") {
                out.push(Piece::Text(std::mem::take(&mut rest)));
                table.push(line);
            } else {
                rest += line;
                rest.push('\n');
            }
        } else if t.is_empty() || t.starts_with('#') {
            trailing.push(line);
        } else {
            table.append(&mut trailing);
            table.push(line);
        }
    }
    close(&mut out, &mut table, &mut trailing);
    out.push(Piece::Text(rest));
    out.retain(|p| !matches!(p, Piece::Text(t) if t.is_empty()));
    out
}

/// What writing the policy did.
#[derive(Debug)]
pub struct Written {
    /// The previous policy, kept beside it.
    pub backup: Option<PathBuf>,
    /// Rules that match nothing on this host now (a missing program or
    /// unit): speculor takes the policy and denies as if they were absent.
    pub problems: Vec<String>,
}

/// Writes `text` as the policy, after the checks speculor makes on reload (a
/// policy it would refuse is never written): the old one kept beside it
/// first, then a new file renamed into place, so a reader never sees half of
/// one. An existing policy keeps its mode; a new one is 0600, like the
/// candidate file (both list programs).
pub fn write_policy(path: &Path, text: &str) -> Result<Written, String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parsed = policy::parse_policy(text)
        .map_err(|e| format!("the new policy does not parse, nothing written: {e}"))?;
    let mut resolver = speculor_bpf::allowlist::Resolver::new(parsed.allow)
        .map_err(|e| format!("speculor would refuse the new policy, nothing written: {e}"))?;
    let problems = resolver
        .resolve()
        .problems
        .into_iter()
        .map(|(i, p)| format!("rule {}: {p}", i + 1))
        .collect();
    let mode = std::fs::metadata(path).map_or(0o600, |m| m.permissions().mode() & 0o7777);
    let backup = if path.exists() {
        let stamp: String = names::utc(SystemTime::now())
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let b = path.with_extension(format!("toml.{stamp}.bak"));
        std::fs::copy(path, &b).map_err(|e| format!("{}: {e}", b.display()))?;
        Some(b)
    } else {
        None
    };
    let tmp = path.with_extension("toml.new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))
        .and_then(|()| f.write_all(text.as_bytes()))
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(dir) = path.parent().and_then(|d| std::fs::File::open(d).ok()) {
        let _ = dir.sync_all();
    }
    Ok(Written { backup, problems })
}

#[cfg(test)]
mod tests;
