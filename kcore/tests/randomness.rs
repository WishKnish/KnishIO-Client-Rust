// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T5: randomness comes from inside kcore on every call: two seals of the same input, two hedged
//! signatures, two key pairs and two `random` outputs all differ.
mod common;

use common::kem_sets;
use knishio_kcore::{aes256gcm, mldsa87, random};

#[test]
fn random_outputs_differ() {
    let mut first = [0u8; 32];
    let mut second = [0u8; 32];
    random(&mut first).unwrap();
    random(&mut second).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, [0u8; 32]);
}

#[test]
fn seals_and_key_pairs_differ() {
    for kem in kem_sets() {
        let name = kem.name;
        let a = (kem.generate)().unwrap();
        let b = (kem.generate)().unwrap();
        assert_ne!(a.public_key, b.public_key, "{name}: key pairs");
        let first = (kem.seal)(&a.public_key, b"same", b"").unwrap();
        let second = (kem.seal)(&a.public_key, b"same", b"").unwrap();
        assert_ne!(first, second, "{name}: seals");
        assert_ne!(
            first[..kem.ct_len],
            second[..kem.ct_len],
            "{name}: KEM ciphertexts"
        );
        assert_ne!(
            first[kem.ct_len..kem.ct_len + 12],
            second[kem.ct_len..kem.ct_len + 12],
            "{name}: IVs"
        );
    }
    let key = [9u8; 32];
    let first = aes256gcm::seal(&key, b"same", b"").unwrap();
    let second = aes256gcm::seal(&key, b"same", b"").unwrap();
    assert_ne!(first[..12], second[..12], "AES IVs");
}

#[test]
fn hedged_signatures_differ() {
    let a = mldsa87::generate().unwrap();
    let b = mldsa87::generate().unwrap();
    assert_ne!(a.public_key, b.public_key, "key pairs");
    let first = mldsa87::sign(&a.secret_key, b"same", b"").unwrap();
    let second = mldsa87::sign(&a.secret_key, b"same", b"").unwrap();
    assert_ne!(first, second);
    assert!(mldsa87::verify(&a.public_key, b"same", &first, b"").unwrap());
    assert!(mldsa87::verify(&a.public_key, b"same", &second, b"").unwrap());
}
