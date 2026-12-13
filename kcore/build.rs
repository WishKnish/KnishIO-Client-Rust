// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! Provides the static Knish.IO Crypto Core (kcore) library, in one of two ways.
//!
//! - `KNISHIO_KCORE_DIR` set: link the static archive of an extracted kcore release package (the
//!   directory holding `include/kcore.h` and `lib/libkcore.a`, or `lib/libkcore_static.a` in the
//!   windows-x64 package). That archive carries OpenSSL libcrypto for AES-256-GCM, so Linux glibc
//!   targets also link libpthread and Windows (x86_64-pc-windows-gnu only) links advapi32 and
//!   user32.
//! - Unset: compile the kcore source vendored in `vendor/kcore` (written by
//!   `scripts/vendor-kcore.py` from the kcore release; `vendor/kcore/VENDOR.json` records its
//!   commit and file hashes) with the `cc` crate, following `vendor/kcore/BUILD`, the recipe that
//!   script reads from kcore's CMakeLists.txt: the same sources, definitions and include order as
//!   kcore's own build with its BearSSL AES-256-GCM backend (constant-time `aes_ct` and
//!   `ghash_ctmul32`, as in kcore's WebAssembly build). ML-KEM and ML-DSA use mlkem-native's and
//!   mldsa-native's assembly on x86_64 (AVX2, chosen at run time) and aarch64 with GCC or Clang,
//!   and their portable C with MSVC, on other architectures or when `KNISHIO_KCORE_PORTABLE` is set.
//!
//! Either way the kcore version must be 0.5.x (`KCORE_VERSION_MAJOR`/`MINOR` in `kcore.h`); its
//! `KCORE_VERSION_STRING` becomes `knishio_kcore::VERSION`. There is no fallback between the two:
//! a package that cannot be used stops the build.
use std::path::{Path, PathBuf};

const MISSING: &str =
    "KNISHIO_KCORE_DIR must point at an extracted Knish.IO Crypto Core 0.5.0 package \
     (lib/libkcore.a, or lib/libkcore_static.a for windows-x64)";

const MISSING_FIPS: &str =
    "KNISHIO_KCORE_FIPS_DIR must point at an installed Knish.IO Crypto Core FIPS package \
     (Linux only: include/kcore.h and lib/libkcore-fips.so)";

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

/// Checks that `dir/include/kcore.h` is a supported ABI-1 kcore version and returns its
/// `KCORE_VERSION_STRING`. When `allow_v06` is true (used for `libkcore-fips`, whose ABI 1 is
/// strictly additive), both 0.5.x and 0.6.x headers are accepted.
fn check_version(dir: &Path, missing: &str, allow_v06: bool) -> String {
    let path = dir.join("include").join("kcore.h");
    println!("cargo:rerun-if-changed={}", path.display());
    let header = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{missing}"));
    let found = (
        define(&header, "KCORE_VERSION_MAJOR"),
        define(&header, "KCORE_VERSION_MINOR"),
    );
    let ok_minor = found == (Some(0), Some(5)) || (allow_v06 && found == (Some(0), Some(6)));
    if !ok_minor {
        let shown = match found {
            (Some(major), Some(minor)) => format!("{major}.{minor}"),
            _ => "an unknown version".to_string(),
        };
        panic!("{missing}; {} is {shown}", path.display());
    }
    match define_word(&header, "KCORE_VERSION_STRING")
        .and_then(|word| word.strip_prefix('"')?.strip_suffix('"'))
    {
        Some(version)
            if version.starts_with("0.5.") || (allow_v06 && version.starts_with("0.6.")) =>
        {
            version.to_string()
        }
        _ => panic!(
            "{missing}; {} has an unsupported KCORE_VERSION_STRING",
            path.display()
        ),
    }
}

/// Links `libkcore-fips.so` dynamically from an installed FIPS package (Linux only).
fn link_fips_package(dir: &Path, target_os: &str) -> PathBuf {
    if target_os != "linux" {
        panic!("KNISHIO_KCORE_FIPS_DIR / feature 'fips' is supported on Linux only (target_os={target_os})");
    }
    let lib = match dir.join("lib").canonicalize() {
        Ok(lib)
            if lib.join("libkcore-fips.so").is_file()
                || lib.join("libkcore-fips.so.1").is_file() =>
        {
            lib
        }
        _ => panic!("{MISSING_FIPS}"),
    };
    let so = if lib.join("libkcore-fips.so.1").is_file() {
        lib.join("libkcore-fips.so.1")
    } else {
        lib.join("libkcore-fips.so")
    };
    println!("cargo:rerun-if-changed={}", so.display());
    println!("cargo:rustc-cfg=knishio_kcore_fips");
    println!("cargo:rustc-link-search=native={}", lib.display());
    println!("cargo:rustc-link-lib=dylib=kcore-fips");
    so
}

/// Links the static archive of the extracted package `dir`; returns the archive path.
fn link_package(dir: &Path, target_os: &str, target_env: &str, out_dir: &Path) -> PathBuf {
    let windows = target_os == "windows";
    if windows && target_env != "gnu" {
        panic!(
            "the kcore release package links only with x86_64-pc-windows-gnu on Windows; \
             unset KNISHIO_KCORE_DIR to build kcore from source"
        );
    }
    let (archive, name) = if windows {
        ("libkcore_static.a", "kcore_static")
    } else {
        ("libkcore.a", "kcore")
    };
    // Canonicalize so a relative KNISHIO_KCORE_DIR means the same directory to rustc's linker
    // invocation as it does here.
    let lib = match dir.join("lib").canonicalize() {
        Ok(lib) if lib.join(archive).is_file() => lib,
        _ => panic!("{MISSING}"),
    };
    // Link a copy of the archive from OUT_DIR: the package's lib/ also holds the shared library
    // (libkcore.so / libkcore.dylib), which the linker prefers over the archive for `-lkcore` when
    // rustc links this crate's own test binary directly.
    let source = lib.join(archive);
    println!("cargo:rerun-if-changed={}", source.display());
    let copy = out_dir.join(archive);
    std::fs::copy(&source, &copy)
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
    copy
}

/// Compiles the vendored kcore source (see the module comment); returns the archive path.
fn build_source(root: &Path, target_os: &str, target_arch: &str, out_dir: &Path) -> PathBuf {
    println!("cargo:rerun-if-changed={}", root.display());
    println!("cargo:rerun-if-env-changed=KNISHIO_KCORE_PORTABLE");
    if target_arch == "wasm32" {
        panic!(
            "knishio-kcore does not build for wasm32; use the WebAssembly build of \
             @wishknish/knishio-kcore"
        );
    }
    let recipe = std::fs::read_to_string(root.join("BUILD")).unwrap_or_else(|_| {
        panic!(
            "{} is missing: the vendored kcore source is incomplete; set KNISHIO_KCORE_DIR to \
             an extracted kcore 0.5.0 package instead",
            root.join("BUILD").display()
        )
    });
    let mut build = cc::Build::new();
    let msvc = build.get_compiler().is_like_msvc();
    let portable = msvc
        || !matches!(target_arch, "x86_64" | "aarch64")
        || std::env::var_os("KNISHIO_KCORE_PORTABLE").is_some_and(|v| !v.is_empty());
    let mut aes_info = None;
    for line in recipe.lines() {
        let (kind, value) = line.split_once(' ').unwrap_or((line, ""));
        let define = |build: &mut cc::Build| {
            match value.split_once('=') {
                Some((name, val)) => build.define(name, val),
                None => build.define(value, None),
            };
        };
        match kind {
            "aes-info" => aes_info = Some(value.to_string()),
            "source" => {
                build.file(root.join(value));
            }
            "asm" if !portable => {
                build.file(root.join(value));
            }
            "define" => {
                define(&mut build);
            }
            "native-define" if !portable => {
                define(&mut build);
            }
            "portable-define" if portable => {
                define(&mut build);
            }
            "include" => {
                build.include(root.join(value));
            }
            // An internal global (kcore's kb_* backend seam, BearSSL's br_*): a prebuilt kcore
            // archive keeps only kcore_* global, so the source build renames these to kcore_<name>
            // to keep them from colliding with other code in the program (tests/symbols.rs).
            "rename" => {
                build.define(value, format!("kcore_{value}").as_str());
            }
            "asm" | "native-define" | "portable-define" => {}
            _ => panic!("{}: unknown line {line:?}", root.join("BUILD").display()),
        }
    }
    let aes_info = aes_info.unwrap_or_else(|| panic!("{}: no aes-info", root.display()));
    build.define("KCORE_AES_INFO", format!("\"{aes_info}\"").as_str());
    if !msvc {
        build.flag("-fvisibility=hidden");
    }
    // kcore's CMake build adds these on Linux, Android and macOS (not on Windows: MinGW provides
    // no __stack_chk_fail); _FORTIFY_SOURCE needs an optimized build.
    if matches!(target_os, "linux" | "android" | "macos") {
        build.flag_if_supported("-fstack-protector-strong");
        if std::env::var("OPT_LEVEL").is_ok_and(|level| level != "0") {
            build.define("_FORTIFY_SOURCE", "2");
        }
    }
    build.warnings(false);
    build.compile("kcore");
    out_dir.join(if msvc { "kcore.lib" } else { "libkcore.a" })
}

fn main() {
    println!("cargo:rustc-check-cfg=cfg(knishio_kcore_source)");
    println!("cargo:rustc-check-cfg=cfg(knishio_kcore_fips)");
    println!("cargo:rerun-if-env-changed=DOCS_RS");
    // docs.rs builds documentation only; skip compiling and linking there.
    if std::env::var_os("DOCS_RS").is_some() {
        println!(
            "cargo:rustc-env=KNISHIO_KCORE_VERSION={}",
            std::env::var("CARGO_PKG_VERSION").unwrap_or_default()
        );
        return;
    }
    println!("cargo:rerun-if-env-changed=KNISHIO_KCORE_DIR");
    println!("cargo:rerun-if-env-changed=KNISHIO_KCORE_FIPS_DIR");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let fips_feature = std::env::var_os("CARGO_FEATURE_FIPS").is_some();

    let (version, archive) = match std::env::var_os("KNISHIO_KCORE_FIPS_DIR") {
        Some(dir) if !dir.is_empty() => {
            let dir = PathBuf::from(dir);
            let version = check_version(&dir, MISSING_FIPS, true);
            (version, link_fips_package(&dir, &target_os))
        }
        _ if fips_feature => {
            panic!("feature 'fips' is enabled, so {MISSING_FIPS}");
        }
        _ => match std::env::var_os("KNISHIO_KCORE_DIR") {
            Some(dir) if !dir.is_empty() => {
                let dir = PathBuf::from(dir);
                let version = check_version(&dir, MISSING, false);
                (
                    version,
                    link_package(&dir, &target_os, &target_env, &out_dir),
                )
            }
            _ => {
                let root = PathBuf::from(
                    std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
                )
                .join("vendor")
                .join("kcore");
                let version = check_version(
                    &root,
                    "the vendored kcore source (vendor/kcore) is missing or is not kcore 0.5.x; \
                     set KNISHIO_KCORE_DIR to an extracted kcore 0.5.0 package instead",
                    false,
                );
                println!("cargo:rustc-cfg=knishio_kcore_source");
                (
                    version,
                    build_source(&root, &target_os, &target_arch, &out_dir),
                )
            }
        },
    };
    println!("cargo:rustc-env=KNISHIO_KCORE_VERSION={version}");
    println!(
        "cargo:rustc-env=KNISHIO_KCORE_ARCHIVE={}",
        archive.display()
    );
}
