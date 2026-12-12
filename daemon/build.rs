//! libbpf-cargo ile eBPF nesnesini derler ve skeleton (`ptp_probe.skel.rs`) üretir.
//!
//! Yalnız Linux'ta çalışır (bkz. daemon/Cargo.toml notu). Önkoşul:
//!   ./scripts/gen-vmlinux.sh   (bpftool btf dump -> bpf/vmlinux.h)

use std::path::PathBuf;

use libbpf_cargo::SkeletonBuilder;
use sha2::{Digest, Sha256};

const SRC: &str = "../bpf/ptp_probe.bpf.c";

fn main() {
    println!("cargo:rerun-if-changed={SRC}");
    println!("cargo:rerun-if-changed=../bpf/ptp_probe.h");
    println!("cargo:rerun-if-changed=../bpf/vmlinux.h");

    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR yok"));
    let obj = out_dir.join("ptp_probe.bpf.o");

    SkeletonBuilder::new()
        .source(SRC)
        .obj(&obj)
        .clang_args(["-I../bpf", "-D__bpf__", "-Wall"])
        .build_and_generate(out_dir.join("ptp_probe.skel.rs"))
        .expect(
            "eBPF skeleton üretimi başarısız — Linux + clang + bpf/vmlinux.h gerekir \
             (./scripts/gen-vmlinux.sh çalıştırıldı mı?)",
        );

    // Skeleton tam olarak bu nesnenin baytlarını gömer: özeti ikiliye yazılır
    // (`--bpf-hash` ve config `bpf_sha256` sabitlemesi).
    let bytes = std::fs::read(&obj).expect("eBPF nesnesi okunamadı");
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!("cargo:rustc-env=GC_BPF_SHA256={hex}");
}
