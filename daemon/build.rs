//! libbpf-cargo ile eBPF nesnesini derler ve skeleton (`ptp_probe.skel.rs`) üretir.
//!
//! Yalnız Linux'ta çalışır (bkz. daemon/Cargo.toml notu). Önkoşul:
//!   ./scripts/gen-vmlinux.sh   (bpftool btf dump -> bpf/vmlinux.h)

use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;

const SRC: &str = "../bpf/ptp_probe.bpf.c";

fn main() {
    println!("cargo:rerun-if-changed={SRC}");
    println!("cargo:rerun-if-changed=../bpf/ptp_probe.h");
    println!("cargo:rerun-if-changed=../bpf/vmlinux.h");

    let out =
        PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR yok")).join("ptp_probe.skel.rs");

    SkeletonBuilder::new()
        .source(SRC)
        .clang_args(["-I../bpf", "-D__bpf__", "-Wall"])
        .build_and_generate(&out)
        .expect(
            "eBPF skeleton üretimi başarısız — Linux + clang + bpf/vmlinux.h gerekir \
             (./scripts/gen-vmlinux.sh çalıştırıldı mı?)",
        );
}
