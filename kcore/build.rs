//! Links the static Knish.IO Crypto Core archive from an extracted release package.
//!
//! `KNISHIO_KCORE_DIR` names the package root (the directory holding `include/kcore.h` and
//! `lib/libkcore.a`, or `lib/libkcore_static.a` in the windows-x64 package). There is no fallback
//! search: a build that asked for kcore and cannot find it stops here instead of producing a binary
//! that silently runs another implementation. The package must be a 0.5.x release
//! (`KCORE_VERSION_MAJOR`/`MINOR` in `include/kcore.h`); its `KCORE_VERSION_STRING` becomes
//! `knishio_kcore::VERSION`.
//!
//! The 0.5.0 static archive carries OpenSSL libcrypto (AES-256-GCM), so Linux glibc targets also
//! link libpthread and Windows (x86_64-pc-windows-gnu) links advapi32 and user32.
use std::path::{Path, PathBuf};

const MISSING: &str =
    "KNISHIO_KCORE_DIR must point at an extracted Knish.IO Crypto Core 0.5.0 package \
     (lib/libkcore.a, or lib/libkcore_static.a for windows-x64)";

/// The value of `#define <name> <n>` in `header`, if present.
fn define(header: &str, name: &str) -> Option<u32> {
    define_word(header, name)?.parse().ok()
}

/// The first word after `#define <name>` in `header`, if present.
fn define_word<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("#define") && words.next() == Some(name))
            .then(|| words.next())
            .flatten()
    })
}

/// Checks that `dir` holds a 0.5.x package and returns its `KCORE_VERSION_STRING`.
fn check_version(dir: &Path) -> String {
    let path = dir.join("include").join("kcore.h");
    println!("cargo:rerun-if-changed={}", path.display());
    let header = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{MISSING}"));
    let found = (
        define(&header, "KCORE_VERSION_MAJOR"),
        define(&header, "KCORE_VERSION_MINOR"),
    );
    if found != (Some(0), Some(5)) {
        let shown = match found {
            (Some(major), Some(minor)) => format!("{major}.{minor}"),
            _ => "an unknown version".to_string(),
        };
        panic!("{MISSING}; {} is {shown}", path.display());
    }
    match define_word(&header, "KCORE_VERSION_STRING")
        .and_then(|word| word.strip_prefix('"')?.strip_suffix('"'))
    {
        Some(version) if version.starts_with("0.5.") => version.to_string(),
        _ => panic!(
            "{MISSING}; {} has no 0.5.x KCORE_VERSION_STRING",
            path.display()
        ),
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    // docs.rs builds documentation only and has no kcore package; skip linking there.
    if std::env::var_os("DOCS_RS").is_some() {
        println!(
            "cargo:rustc-env=KNISHIO_KCORE_VERSION={}",
            std::env::var("CARGO_PKG_VERSION").unwrap_or_default()
        );
        return;
    }
    println!("cargo:rerun-if-env-changed=KNISHIO_KCORE_DIR");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let windows = target_os == "windows";
    if windows && target_env != "gnu" {
        panic!("knishio-kcore supports x86_64-pc-windows-gnu only on Windows");
    }
    let (archive, name) = if windows {
        ("libkcore_static.a", "kcore_static")
    } else {
        ("libkcore.a", "kcore")
    };

    let dir = match std::env::var_os("KNISHIO_KCORE_DIR") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => panic!("{MISSING}"),
    };
    // Canonicalize so a relative KNISHIO_KCORE_DIR means the same directory to rustc's linker
    // invocation as it does here.
    let lib = match dir.join("lib").canonicalize() {
        Ok(lib) if lib.join(archive).is_file() => lib,
        _ => panic!("{MISSING}"),
    };
    let version = check_version(&dir);
    println!("cargo:rustc-env=KNISHIO_KCORE_VERSION={version}");

    // Link a copy of the archive from OUT_DIR: the package's lib/ also holds the shared library
    // (libkcore.so / libkcore.dylib), which the linker prefers over the archive for `-lkcore` when
    // rustc links this crate's own test binary directly.
    let source = lib.join(archive);
    println!("cargo:rerun-if-changed={}", source.display());
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    std::fs::copy(&source, out_dir.join(archive))
        .unwrap_or_else(|e| panic!("copying {} to OUT_DIR: {e}", source.display()));
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static={name}");
    if target_os == "linux" && target_env == "gnu" {
        println!("cargo:rustc-link-lib=dylib=pthread");
    }
    if windows {
        println!("cargo:rustc-link-lib=dylib=advapi32");
        println!("cargo:rustc-link-lib=dylib=user32");
    }
}
