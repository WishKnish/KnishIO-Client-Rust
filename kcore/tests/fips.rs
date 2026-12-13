// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! FIPS build verification: exercises every 0.5.0 operation through `libkcore-fips` and asserts
//! `fips_mode() == 1` and `last_indicator() == 1` on each approved service call.
#![cfg(knishio_kcore_fips)]

use knishio_kcore::{
    abi_version, aes256gcm, fips_mode, last_indicator, mldsa87, mlkem1024, mlkem768, module_info,
    random, shake256,
};

#[test]
fn fips_provider_reports_mode_and_approved_indicators() {
    assert_eq!(abi_version(), 1);
    assert_eq!(fips_mode(), 1, "expected shipped libkcore-fips (mode 1)");
    let info = module_info().unwrap();
    assert!(
        info.contains("OpenSSL FIPS Provider"),
        "unexpected module_info: {info}"
    );

    let mut rnd = [0u8; 32];
    random(&mut rnd).unwrap();
    assert_eq!(last_indicator(), 1, "random indicator");

    let mut digest = [0u8; 32];
    shake256(b"fips-check", &mut digest).unwrap();
    assert_eq!(last_indicator(), 1, "shake256 indicator");

    let sealed_aes = aes256gcm::seal(&rnd, b"secret-at-rest", b"aad").unwrap();
    assert_eq!(last_indicator(), 1, "aes256gcm::seal indicator");
    let opened_aes = aes256gcm::open(&rnd, &sealed_aes, b"aad").unwrap();
    assert_eq!(last_indicator(), 1, "aes256gcm::open indicator");
    assert_eq!(opened_aes, b"secret-at-rest");

    let k1024 = mlkem1024::generate().unwrap();
    assert_eq!(last_indicator(), 1, "mlkem1024::generate indicator");
    let box1024 = mlkem1024::seal(&k1024.public_key, b"pq-payload", b"ctx").unwrap();
    assert_eq!(last_indicator(), 1, "mlkem1024::seal indicator");
    let pt1024 = mlkem1024::open(&k1024.secret_key, &box1024, b"ctx").unwrap();
    assert_eq!(last_indicator(), 1, "mlkem1024::open indicator");
    assert_eq!(pt1024, b"pq-payload");

    let k768 = mlkem768::generate().unwrap();
    assert_eq!(last_indicator(), 1, "mlkem768::generate indicator");
    let box768 = mlkem768::seal(&k768.public_key, b"pq-768", b"ctx").unwrap();
    assert_eq!(last_indicator(), 1, "mlkem768::seal indicator");
    let pt768 = mlkem768::open(&k768.secret_key, &box768, b"ctx").unwrap();
    assert_eq!(last_indicator(), 1, "mlkem768::open indicator");
    assert_eq!(pt768, b"pq-768");

    let dsa = mldsa87::generate().unwrap();
    assert_eq!(last_indicator(), 1, "mldsa87::generate indicator");
    let sig = mldsa87::sign(&dsa.secret_key, b"record", b"doc-v1").unwrap();
    assert_eq!(last_indicator(), 1, "mldsa87::sign indicator");
    assert!(mldsa87::verify(&dsa.public_key, b"record", &sig, b"doc-v1").unwrap());
    assert_eq!(last_indicator(), 1, "mldsa87::verify indicator");
}
