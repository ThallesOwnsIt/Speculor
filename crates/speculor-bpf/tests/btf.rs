//! Reads the running kernel's BTF (no root needed) and checks that the engine
//! finds the functions its programs attach to.

use libbpf_rs::btf::Btf;
use speculor_bpf::guard::{Hook, Tier, hook_in_kernel, kernel_target};

#[test]
fn attach_targets_are_found_in_the_running_kernel() {
    let Ok(btf) = Btf::from_vmlinux() else {
        eprintln!("no kernel BTF readable; skipping");
        return;
    };
    // socket_create exists on every kernel with the BPF LSM (5.7+).
    assert!(hook_in_kernel(&btf, Hook::SocketCreate, Tier::T1));
    assert!(hook_in_kernel(&btf, Hook::SocketCreate, Tier::T1b));
    for hook in Hook::ALL {
        for tier in [Tier::T1, Tier::T1b] {
            eprintln!(
                "{:<22} {:<4} {:<34} {}",
                hook.name(),
                tier.label(),
                kernel_target(&btf, hook, tier).unwrap_or_else(|| hook.attach_target(tier)),
                hook_in_kernel(&btf, hook, tier)
            );
        }
    }
}
