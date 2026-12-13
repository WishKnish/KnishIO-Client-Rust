// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T3: one flipped bit anywhere in a sealed message (KEM ciphertext, IV, body, tag), a changed or
//! missing aad, a truncation or another secret key makes `open` fail with `Rejected`; a changed
//! message or context makes `verify` return false.
mod common;

use common::{flipped, kem_sets};
use knishio_kcore::{aes256gcm, mldsa87, random, Error};

const AAD: &[u8] = b"kcore-matrix";
const PLAINTEXT: &[u8] = b"a plaintext of some length";

#[test]
fn mlkem_open_rejects_every_tampered_region() {
    for kem in kem_sets() {
        let name = kem.name;
        let pair = (kem.generate)().unwrap();
        let other = (kem.generate)().unwrap();
        let sealed = (kem.seal)(&pair.public_key, PLAINTEXT, AAD).unwrap();
        let regions = [
            ("KEM ciphertext", 0),
            ("KEM ciphertext end", kem.ct_len - 1),
            ("IV", kem.ct_len),
            ("body", kem.ct_len + 12),
            ("tag", sealed.len() - 1),
        ];
        for (region, index) in regions {
            assert_eq!(
                (kem.open)(&pair.secret_key, &flipped(&sealed, index), AAD),
                Err(Error::Rejected),
                "{name}: {region}"
            );
        }
        let rejected = [
            (
                "changed aad",
                (kem.open)(&pair.secret_key, &sealed, b"kcore-matriy"),
            ),
            ("missing aad", (kem.open)(&pair.secret_key, &sealed, b"")),
            (
                "truncated by one byte",
                (kem.open)(&pair.secret_key, &sealed[..sealed.len() - 1], AAD),
            ),
            (
                "other secret key",
                (kem.open)(&other.secret_key, &sealed, AAD),
            ),
        ];
        for (what, got) in rejected {
            assert_eq!(got, Err(Error::Rejected), "{name}: {what}");
        }
        assert_eq!(
            (kem.open)(&pair.secret_key, &sealed, AAD).unwrap(),
            PLAINTEXT,
            "{name}: control"
        );
    }
}

#[test]
fn aes256gcm_open_rejects_every_tampered_region() {
    let mut key = [0u8; 32];
    random(&mut key).unwrap();
    let mut other_key = key;
    other_key[31] ^= 1;
    let sealed = aes256gcm::seal(&key, PLAINTEXT, AAD).unwrap();
    for (region, index) in [("IV", 0), ("body", 12), ("tag", sealed.len() - 1)] {
        assert_eq!(
            aes256gcm::open(&key, &flipped(&sealed, index), AAD),
            Err(Error::Rejected),
            "{region}"
        );
    }
    assert_eq!(
        aes256gcm::open(&key, &sealed, b"kcore-matriy"),
        Err(Error::Rejected)
    );
    assert_eq!(
        aes256gcm::open(&key, &sealed[..sealed.len() - 1], AAD),
        Err(Error::Rejected)
    );
    assert_eq!(
        aes256gcm::open(&other_key, &sealed, AAD),
        Err(Error::Rejected)
    );
    assert_eq!(aes256gcm::open(&key, &sealed, AAD).unwrap(), PLAINTEXT);
}

#[test]
fn mldsa87_verify_is_false_for_changed_inputs() {
    let pair = mldsa87::generate().unwrap();
    let other = mldsa87::generate().unwrap();
    let signature = mldsa87::sign(&pair.secret_key, PLAINTEXT, AAD).unwrap();
    assert!(mldsa87::verify(&pair.public_key, PLAINTEXT, &signature, AAD).unwrap());
    let mut message = PLAINTEXT.to_vec();
    message[0] ^= 1;
    assert!(!mldsa87::verify(&pair.public_key, &message, &signature, AAD).unwrap());
    assert!(!mldsa87::verify(&pair.public_key, PLAINTEXT, &flipped(&signature, 100), AAD).unwrap());
    assert!(!mldsa87::verify(&pair.public_key, PLAINTEXT, &signature, b"").unwrap());
    assert!(!mldsa87::verify(&other.public_key, PLAINTEXT, &signature, AAD).unwrap());
}
