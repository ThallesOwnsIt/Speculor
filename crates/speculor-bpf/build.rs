//! Compiles the BPF programs and generates their Rust skeletons.
//!
//! Unlike the legacy prototype, a BPF compile error fails the build. There is
//! no stub fallback: a binary without its BPF programs must never ship.

use std::env;
use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const PROGRAMS: &[&str] = &["socket"];

fn main() {
    let arch = env::var("CARGO_CFG_TARGET_ARCH").expect("cargo sets CARGO_CFG_TARGET_ARCH");
    let include = PathBuf::from("src/bpf/include").join(&arch);
    if !include.join("vmlinux.h").exists() {
        panic!("no vmlinux.h for target arch {arch}; run scripts/gen-vmlinux.sh on a {arch} host");
    }
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR"));

    for name in PROGRAMS {
        let source = format!("src/bpf/{name}.bpf.c");
        SkeletonBuilder::new()
            .source(&source)
            .clang_args([
                "-I".as_ref(),
                include.as_os_str(),
                // Kernels since 6.19 embed tagged anonymous structs, and
                // bpftool's vmlinux.h reproduces them. Without this flag the
                // affected structs get a wrong layout.
                "-fms-extensions".as_ref(),
                "-Wno-microsoft-anon-tag".as_ref(),
                "-Wall".as_ref(),
                "-Werror".as_ref(),
            ])
            .build_and_generate(out_dir.join(format!("{name}.skel.rs")))
            .unwrap_or_else(|e| panic!("failed to build BPF program {source}: {e:#}"));
        println!("cargo:rerun-if-changed={source}");
    }
    println!("cargo:rerun-if-changed=src/bpf/include");
}
