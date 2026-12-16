//! Builds the vendored mldsa-native ML-DSA-65 and the Palladin C binding.
//!
//! The vendored sources and the binding are pinned by SHA-256 so that this crate and
//! palladin-flutter-mobile compile byte-identical C. Any drift fails the build.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const VENDOR: &str = "third_party/mldsa-native";
/// `find mldsa LICENSE -type f | LC_ALL=C sort | xargs shasum -a 256 | shasum -a 256`
const VENDOR_SHA256: &str = "514c3a3cf183bf0de8218d49c8d5c1e847782af3721bb2a80604bfd58e224b70";
const BINDING: &str = "native/palladin_mldsa65.c";
const BINDING_SHA256: &str = "44089123af742945b3263e8826e13f1fa1d40b6c90436366967a797d6c9e84df";

const EXPANDED: &str = "native/palladin_mldsa65_expanded.c";
const EXPANDED_SHA256: &str = "5d7c9bf49d86a806f6e7f1d42d69dced49aeb5cf021b126ecde86c4d1ad9573d";

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    verify_vendor(&root.join(VENDOR));
    verify_file(&root.join(BINDING), BINDING_SHA256);
    verify_file(&root.join(EXPANDED), EXPANDED_SHA256);

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").expect("target arch");
    let os = std::env::var("CARGO_CFG_TARGET_OS").expect("target os");
    let mldsa = root.join(VENDOR).join("mldsa");

    let mut build = cc::Build::new();
    build
        .file(root.join(BINDING))
        .file(root.join(EXPANDED))
        .file(mldsa.join("mldsa_native.c"))
        .include(&mldsa)
        .define("MLD_CONFIG_PARAMETER_SET", "65")
        .define("MLD_CONFIG_NO_RANDOMIZED_API", None)
        .warnings(false);

    if arch == "wasm32" {
        require_wasm_clang(&build);
        build
            .include(root.join("native/wasm-shim"))
            .flag("-ffreestanding")
            .flag("-nostdlib");
    } else if arch == "aarch64" && os != "windows" {
        // The HOL-Light-proven AArch64 backend, as in the mobile build.
        build
            .file(mldsa.join("mldsa_native_asm.S"))
            .define("MLD_CONFIG_USE_NATIVE_BACKEND_ARITH", None)
            .define("MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202", None);
    }
    let compiler = build.get_compiler();
    if compiler.is_like_msvc() && !compiler.is_like_clang_cl() {
        panic!(
            "palladin-mldsa needs clang on Windows (MSVC cl.exe cannot compile the binding); \
             set CC to clang-cl, for example CC_x86_64_pc_windows_msvc=clang-cl"
        );
    }
    if !compiler.is_like_msvc() {
        build.flag("-fvisibility=hidden");
    }
    build.compile("palladin_mldsa65");

    println!("cargo:rerun-if-changed={VENDOR}");
    println!("cargo:rerun-if-changed={BINDING}");
    println!("cargo:rerun-if-changed={EXPANDED}");
    println!("cargo:rerun-if-changed=native/wasm-shim");
}

fn verify_vendor(vendor: &Path) {
    let mut files = Vec::new();
    collect(vendor, &vendor.join("mldsa"), &mut files);
    files.push("LICENSE".to_owned());
    files.sort();
    let mut listing = String::new();
    for file in &files {
        let digest = hex(&Sha256::digest(
            fs::read(vendor.join(file)).expect("read vendored file"),
        ));
        listing.push_str(&format!("{digest}  {file}\n"));
    }
    let actual = hex(&Sha256::digest(listing.as_bytes()));
    assert_eq!(
        actual, VENDOR_SHA256,
        "vendored mldsa-native does not match the pinned v2.1.0 digest"
    );
}

fn verify_file(path: &Path, expected: &str) {
    let actual = hex(&Sha256::digest(fs::read(path).expect("read binding")));
    assert_eq!(
        actual,
        expected,
        "{} does not match its pinned digest",
        path.display()
    );
}

fn collect(base: &Path, directory: &Path, files: &mut Vec<String>) {
    for entry in fs::read_dir(directory).expect("read vendored directory") {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect(base, &path, files);
        } else {
            let relative = path.strip_prefix(base).expect("vendored path");
            files.push(relative.to_str().expect("UTF-8 path").replace('\\', "/"));
        }
    }
}

/// Apple clang has no wasm32 backend; fail with a fix instead of an opaque linker error.
fn require_wasm_clang(build: &cc::Build) {
    let compiler = build.get_compiler();
    let output = Command::new(compiler.path()).arg("-print-targets").output();
    let supported = output
        .map(|output| String::from_utf8_lossy(&output.stdout).contains("wasm32"))
        .unwrap_or(false);
    assert!(
        supported,
        "{} cannot target wasm32; install LLVM clang and set \
         CC_wasm32_unknown_unknown and AR_wasm32_unknown_unknown (e.g. Homebrew llvm)",
        compiler.path().display()
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
