//! Kernel symbols from `/proc/kallsyms`, to name kernel functions in events
//! (kernel thread functions, the call chain behind a module request).
//!
//! Addresses are only shown to root (`kptr_restrict`); without them every
//! lookup fails and callers show raw addresses.

use std::io;
use std::path::Path;

/// Text symbols sorted by address.
#[derive(Debug, Default)]
pub struct Ksyms {
    syms: Vec<(u64, String)>,
}

impl Ksyms {
    pub fn load() -> io::Result<Self> {
        Self::load_from(Path::new("/proc/kallsyms"))
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    pub fn parse(text: &str) -> Self {
        let mut syms: Vec<(u64, String)> = text
            .lines()
            .filter_map(|l| {
                let mut f = l.split_whitespace();
                let addr = u64::from_str_radix(f.next()?, 16).ok()?;
                let kind = f.next()?;
                let name = f.next()?;
                (addr != 0 && matches!(kind, "t" | "T")).then(|| (addr, name.to_string()))
            })
            .collect();
        syms.sort_unstable_by_key(|(a, _)| *a);
        syms.dedup_by_key(|(a, _)| *a);
        Self { syms }
    }

    /// True when addresses are visible (running as root).
    pub fn usable(&self) -> bool {
        !self.syms.is_empty()
    }

    /// The function containing `addr`, and the offset into it.
    pub fn resolve(&self, addr: u64) -> Option<(&str, u64)> {
        let i = self
            .syms
            .partition_point(|(a, _)| *a <= addr)
            .checked_sub(1)?;
        let (start, name) = &self.syms[i];
        Some((name, addr - start))
    }

    /// Function name only, for policy and grouping.
    pub fn name(&self, addr: u64) -> Option<&str> {
        self.resolve(addr).map(|(n, _)| n)
    }

    /// `name+0x1f`, or the raw address when unknown.
    pub fn describe(&self, addr: u64) -> String {
        match self.resolve(addr) {
            Some((n, 0)) => n.to_string(),
            Some((n, off)) => format!("{n}+{off:#x}"),
            None => format!("{addr:#x}"),
        }
    }

    /// Address of a function by name (first match).
    pub fn address(&self, name: &str) -> Option<u64> {
        self.syms.iter().find(|(_, n)| n == name).map(|(a, _)| *a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
ffffffff81000000 T _stext
ffffffff81001000 t cryptomgr_probe
ffffffff81002000 T __request_module
ffffffff81003000 D some_data
0000000000000000 T hidden
ffffffff81004000 T security_kernel_module_request [kmod]
";

    #[test]
    fn resolves_addresses_to_functions() {
        let k = Ksyms::parse(SAMPLE);
        assert!(k.usable());
        assert_eq!(
            k.resolve(0xffff_ffff_8100_1000),
            Some(("cryptomgr_probe", 0))
        );
        assert_eq!(k.describe(0xffff_ffff_8100_2010), "__request_module+0x10");
        assert_eq!(
            k.name(0xffff_ffff_8100_3fff),
            Some("__request_module"),
            "data skipped"
        );
        assert_eq!(k.describe(0x10), "0x10");
        assert_eq!(k.address("cryptomgr_probe"), Some(0xffff_ffff_8100_1000));
    }

    #[test]
    fn hidden_addresses_are_unusable() {
        let k = Ksyms::parse("0000000000000000 T a\n0000000000000000 t b\n");
        assert!(!k.usable());
        assert_eq!(k.name(0xffff_ffff_8100_0000), None);
    }
}
