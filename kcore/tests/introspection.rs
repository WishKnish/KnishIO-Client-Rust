#![cfg(not(knishio_kcore_fips))]
// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T6: introspection of the linked default build.
use knishio_kcore::{
    abi_version, fips_mode, last_indicator, mlkem1024, module_info, random, VERSION,
};

#[test]
fn version_abi_and_mode() {
    assert_eq!(VERSION, "0.5.0");
    assert_eq!(abi_version(), 1);
    assert_eq!(fips_mode(), 0, "default build");
}

#[test]
fn last_indicator_is_minus_one_in_the_default_build() {
    let mut out = [0u8; 16];
    random(&mut out).unwrap();
    assert_eq!(last_indicator(), -1, "after random");
    let pair = mlkem1024::generate().unwrap();
    let sealed = mlkem1024::seal(&pair.public_key, b"m", b"").unwrap();
    assert_eq!(last_indicator(), -1, "after seal");
    mlkem1024::open(&pair.secret_key, &sealed, b"").unwrap();
    assert_eq!(last_indicator(), -1, "after open");
}

#[test]
fn module_info_names_the_implementations() {
    let info = module_info().unwrap();
    assert!(info.contains("mlkem-native"), "{info}");
    assert!(info.len() < 256, "{info}");
}

/// Built from the vendored source (KNISHIO_KCORE_DIR unset), kcore uses BearSSL for AES-256-GCM;
/// a release package uses OpenSSL libcrypto. Proves which of the two this test binary linked.
#[test]
fn module_info_names_the_aes_implementation_of_this_build() {
    let info = module_info().unwrap();
    if cfg!(knishio_kcore_source) {
        assert!(info.contains("AES-256-GCM BearSSL"), "{info}");
    } else {
        assert!(info.contains("AES-256-GCM OpenSSL"), "{info}");
    }
}
