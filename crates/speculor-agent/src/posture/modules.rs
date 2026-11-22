//! Kernel module inventory: loaded, built in, loadable, or blocked by modprobe
//! configuration.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use super::sysroot::SysRoot;

const MODPROBE_DIRS: &[&str] = &[
    "etc/modprobe.d",
    "run/modprobe.d",
    "usr/local/lib/modprobe.d",
    "usr/lib/modprobe.d",
    "lib/modprobe.d",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    /// Already in the running kernel.
    Loaded,
    /// Compiled into the kernel; modprobe configuration cannot block it.
    Builtin,
    /// Available on disk and loadable on demand (autoload).
    Loadable,
    /// `install <module> /bin/false` (or `true`): every load is refused.
    Blocked,
    /// Autoload is refused: `blacklist <module>`, or every alias the kernel
    /// would request is redirected in modprobe configuration (Ubuntu's
    /// `alias net-pf-3 off` style).
    AutoloadBlocked,
    /// Not present for this kernel.
    Absent,
}

impl ModuleState {
    /// Whether an unprivileged process can get this code into the kernel.
    pub fn reachable(self) -> bool {
        matches!(
            self,
            ModuleState::Loaded | ModuleState::Builtin | ModuleState::Loadable
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            ModuleState::Loaded => "loaded",
            ModuleState::Builtin => "built in",
            ModuleState::Loadable => "loadable on demand",
            ModuleState::Blocked => "blocked (install override)",
            ModuleState::AutoloadBlocked => "autoload blocked (blacklist or alias override)",
            ModuleState::Absent => "absent",
        }
    }
}

/// What the module tree and modprobe configuration say about this kernel.
#[derive(Debug, Default)]
pub struct Inventory {
    /// `None` when the module directory of the running kernel is missing.
    pub available: Option<HashSet<String>>,
    pub builtin: HashSet<String>,
    pub loaded: HashSet<String>,
    pub blocked: HashSet<String>,
    pub blacklisted: HashSet<String>,
    /// Module → its own aliases, from `modules.alias`.
    pub module_aliases: HashMap<String, Vec<String>>,
    /// Alias → target, from modprobe configuration. libkmod resolves these
    /// before `modules.alias`, so they override a module's own aliases.
    pub config_aliases: HashMap<String, String>,
    pub modules_disabled: bool,
}

impl Inventory {
    pub fn load(root: &SysRoot, release: &str) -> Self {
        let dir = ["lib/modules", "usr/lib/modules"]
            .iter()
            .map(|base| format!("{base}/{release}"))
            .find(|d| root.is_dir(d));

        let (available, builtin) = match &dir {
            Some(d) => (
                Some(names_from_index(
                    &root.read(&format!("{d}/modules.dep")).unwrap_or_default(),
                )),
                names_from_index(
                    &root
                        .read(&format!("{d}/modules.builtin"))
                        .unwrap_or_default(),
                ),
            ),
            None => (None, HashSet::new()),
        };
        let module_aliases = dir
            .as_ref()
            .map(|d| {
                parse_modules_alias(&root.read(&format!("{d}/modules.alias")).unwrap_or_default())
            })
            .unwrap_or_default();

        let loaded = root
            .read("proc/modules")
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split_whitespace().next())
            .map(normalize)
            .collect();

        let mut inv = Self {
            available,
            builtin,
            loaded,
            module_aliases,
            modules_disabled: root.sysctl("kernel.modules_disabled").as_deref() == Some("1"),
            ..Self::default()
        };
        for dir in MODPROBE_DIRS {
            for name in root.list(dir).iter().filter(|n| n.ends_with(".conf")) {
                if let Some(text) = root.read(&format!("{dir}/{name}")) {
                    inv.apply_modprobe_conf(&text);
                }
            }
        }
        inv
    }

    fn apply_modprobe_conf(&mut self, text: &str) {
        for line in text.lines().map(str::trim) {
            let mut words = line.split_whitespace();
            match (words.next(), words.next(), words.next()) {
                (Some("install"), Some(module), Some(command)) => {
                    let program = command.rsplit('/').next().unwrap_or(command);
                    if program == "false" || program == "true" {
                        self.blocked.insert(normalize(module));
                    }
                }
                (Some("blacklist"), Some(module), _) => {
                    self.blacklisted.insert(normalize(module));
                }
                (Some("alias"), Some(alias), Some(target)) => {
                    self.config_aliases
                        .insert(normalize(alias), normalize(target));
                }
                _ => {}
            }
        }
    }

    /// Autoload goes through a module's aliases (`net-pf-38`, `algif-aead`…).
    /// It is blocked when the module is blacklisted, or when every one of its
    /// aliases is redirected elsewhere by configuration. A module whose
    /// aliases are unknown is assumed loadable.
    fn autoload_blocked(&self, module: &str) -> bool {
        if self.blacklisted.contains(module) {
            return true;
        }
        match self.module_aliases.get(module) {
            Some(aliases) if !aliases.is_empty() => aliases.iter().all(|a| {
                self.config_aliases
                    .get(a)
                    .is_some_and(|target| target != module)
            }),
            _ => false,
        }
    }

    pub fn state(&self, module: &str) -> Option<ModuleState> {
        let m = normalize(module);
        if self.loaded.contains(&m) {
            return Some(ModuleState::Loaded);
        }
        if self.builtin.contains(&m) {
            return Some(ModuleState::Builtin);
        }
        let available = self.available.as_ref()?;
        if !available.contains(&m) {
            return Some(ModuleState::Absent);
        }
        Some(if self.blocked.contains(&m) || self.modules_disabled {
            ModuleState::Blocked
        } else if self.autoload_blocked(&m) {
            ModuleState::AutoloadBlocked
        } else {
            ModuleState::Loadable
        })
    }
}

/// Module names from `modules.dep` / `modules.builtin`
/// (`kernel/crypto/algif_aead.ko.zst: deps…`).
fn names_from_index(text: &str) -> HashSet<String> {
    text.lines()
        .filter_map(|line| line.split(':').next())
        .filter_map(|path| path.rsplit('/').next())
        .filter_map(|file| file.split(".ko").next())
        .filter(|name| !name.is_empty())
        .map(normalize)
        .collect()
}

/// `alias <alias> <module>` lines from `modules.alias`, grouped by module.
fn parse_modules_alias(text: &str) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if let (Some("alias"), Some(alias), Some(module)) =
            (words.next(), words.next(), words.next())
        {
            map.entry(normalize(module))
                .or_default()
                .push(normalize(alias));
        }
    }
    map
}

/// The kernel treats `-` and `_` in module names as equivalent; libkmod
/// normalizes aliases the same way.
pub fn normalize(name: &str) -> String {
    name.replace('-', "_")
}

/// A group of modules that share an attack surface.
#[derive(Debug, Clone, Copy)]
pub struct RiskyFamily {
    pub slug: &'static str,
    pub title: &'static str,
    pub modules: &'static [&'static str],
    pub high: bool,
    pub why: &'static str,
}

/// Rarely needed on servers and with a record of privilege-escalation bugs.
/// First pass, to be reviewed together with the shield catalog.
pub const RISKY_FAMILIES: &[RiskyFamily] = &[
    RiskyFamily {
        slug: "af_alg",
        title: "AF_ALG crypto sockets",
        modules: &["af_alg", "algif_aead", "algif_skcipher", "algif_hash"],
        high: true,
        why: "Any user can open AF_ALG sockets, which autoload these modules. Copy Fail (CVE-2026-31431) writes to the page cache through algif_aead.",
    },
    RiskyFamily {
        slug: "nf_tables",
        title: "nf_tables",
        modules: &["nf_tables"],
        high: true,
        why: "Reachable without privileges through user namespaces; source of a long series of LPEs, including CVE-2024-1086 (used by ransomware).",
    },
    RiskyFamily {
        slug: "rare_protocols",
        title: "Rare network protocols",
        modules: &["sctp", "dccp", "tipc", "rds", "can_bcm"],
        high: false,
        why: "Protocols rarely used on servers, autoloaded by any user's socket() call, with known LPEs (e.g. CVE-2017-6074 in DCCP, CVE-2021-43267 in TIPC, CVE-2010-3904 in RDS, CVE-2021-3609 in CAN BCM).",
    },
    RiskyFamily {
        slug: "legacy_protocols",
        title: "Legacy radio and network protocols",
        modules: &["ax25", "netrom", "rose", "x25", "appletalk"],
        high: false,
        why: "Obsolete protocol stacks with recurring use-after-free bugs and no place on a server.",
    },
    RiskyFamily {
        slug: "n_hdlc",
        title: "HDLC line discipline",
        modules: &["n_hdlc"],
        high: false,
        why: "Selectable by any user with a terminal; CVE-2017-2636 gave local root.",
    },
];

/// States of every module in a family.
/// `None` for a module means its state is unknown (module tree missing and
/// the module not loaded).
pub fn family_states(
    inv: &Inventory,
    family: &RiskyFamily,
) -> Vec<(&'static str, Option<ModuleState>)> {
    family.modules.iter().map(|m| (*m, inv.state(m))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::posture::sysroot::fake::FakeRoot;

    const REL: &str = "6.8.0-45-generic";

    fn fake() -> FakeRoot {
        FakeRoot::new()
            .file(
                &format!("lib/modules/{REL}/modules.dep"),
                "kernel/crypto/af_alg.ko.zst:\nkernel/crypto/algif_aead.ko.zst: kernel/crypto/af_alg.ko.zst\nkernel/net/sctp/sctp.ko.zst:\nkernel/net/dccp/dccp.ko:\nkernel/drivers/tty/n_hdlc.ko.xz:\n",
            )
            .file(&format!("lib/modules/{REL}/modules.builtin"), "kernel/net/netfilter/nf_tables.ko\n")
            .file("proc/modules", "sctp 425984 2 - Live 0x0000000000000000\n")
            .file(
                "etc/modprobe.d/hardening.conf",
                "# CIS\ninstall dccp /bin/false\nblacklist n-hdlc\ninstall algif_aead /usr/bin/true\n",
            )
    }

    #[test]
    fn classifies_module_states() {
        let f = fake();
        let inv = Inventory::load(&f.root(), REL);
        assert_eq!(inv.state("sctp"), Some(ModuleState::Loaded));
        assert_eq!(inv.state("nf_tables"), Some(ModuleState::Builtin));
        assert_eq!(inv.state("af_alg"), Some(ModuleState::Loadable));
        assert_eq!(inv.state("algif_aead"), Some(ModuleState::Blocked));
        assert_eq!(inv.state("dccp"), Some(ModuleState::Blocked));
        assert_eq!(inv.state("n_hdlc"), Some(ModuleState::AutoloadBlocked));
        assert_eq!(inv.state("tipc"), Some(ModuleState::Absent));
    }

    #[test]
    fn loaded_beats_blacklist() {
        let f = fake().file("etc/modprobe.d/x.conf", "blacklist sctp\n");
        let inv = Inventory::load(&f.root(), REL);
        assert_eq!(inv.state("sctp"), Some(ModuleState::Loaded));
    }

    #[test]
    fn modules_disabled_blocks_everything_not_loaded() {
        let f = fake().file("proc/sys/kernel/modules_disabled", "1\n");
        let inv = Inventory::load(&f.root(), REL);
        assert_eq!(inv.state("af_alg"), Some(ModuleState::Blocked));
        assert_eq!(inv.state("sctp"), Some(ModuleState::Loaded));
    }

    #[test]
    fn missing_module_directory_is_unknown_not_absent() {
        let f = FakeRoot::new().file("proc/modules", "");
        let inv = Inventory::load(&f.root(), REL);
        assert!(inv.available.is_none());
        assert_eq!(inv.state("af_alg"), None);
    }

    #[test]
    fn index_parsing_handles_compression_suffixes_and_dashes() {
        let names = names_from_index("a/b/foo-bar.ko.zst: x\nc/baz.ko\nd/qux.ko.gz:\n");
        let expected: HashSet<String> = ["foo_bar", "baz", "qux"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(names, expected);
    }

    fn with_aliases(conf: &str) -> Inventory {
        let f = FakeRoot::new()
            .file(
                &format!("lib/modules/{REL}/modules.dep"),
                "kernel/net/ax25/ax25.ko.zst:\nkernel/net/sctp/sctp.ko.zst:\nkernel/net/rose/rose.ko.zst:\n",
            )
            .file(
                &format!("lib/modules/{REL}/modules.alias"),
                "alias net-pf-3 ax25\nalias net-pf-2-proto-132 sctp\nalias net-pf-10-proto-132 sctp\n",
            )
            .file("etc/modprobe.d/blacklist-rare-network.conf", conf);
        Inventory::load(&f.root(), REL)
    }

    /// Ubuntu disables rare protocols with `alias net-pf-N off`.
    #[test]
    fn alias_override_blocks_autoload() {
        let inv = with_aliases("# ax25\nalias net-pf-3 off\n");
        assert_eq!(inv.state("ax25"), Some(ModuleState::AutoloadBlocked));
    }

    #[test]
    fn partial_alias_override_keeps_module_loadable() {
        let inv = with_aliases("alias net-pf-2-proto-132 off\n");
        assert_eq!(inv.state("sctp"), Some(ModuleState::Loadable));
        let inv = with_aliases("alias net_pf_2_proto_132 off\nalias net-pf-10-proto-132 off\n");
        assert_eq!(inv.state("sctp"), Some(ModuleState::AutoloadBlocked));
    }

    #[test]
    fn module_without_known_aliases_is_assumed_loadable() {
        let inv = with_aliases("alias net-pf-11 off\n");
        assert_eq!(inv.state("rose"), Some(ModuleState::Loadable));
    }

    #[test]
    fn alias_pointing_back_to_the_module_does_not_block() {
        let inv = with_aliases("alias net-pf-3 ax25\n");
        assert_eq!(inv.state("ax25"), Some(ModuleState::Loadable));
    }
}
