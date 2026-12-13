// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T2: round trips through both ML-KEM sets, ML-DSA-87 and AES-256-GCM, with empty and non-empty
//! associated data or context, empty inputs and a 1 MiB plaintext.
mod common;

use common::{kem_sets, pattern};
use knishio_kcore::advanced::{self, MlKemSet};
use knishio_kcore::{aes256gcm, mldsa87, random};

const MIB: usize = 1 << 20;

#[test]
fn mlkem_seal_open_round_trips() {
    for kem in kem_sets() {
        let name = kem.name;
        let pair = (kem.generate)().unwrap();
        assert_eq!(pair.public_key.len(), kem.pk_len, "{name}");
        assert_eq!(pair.secret_key.len(), kem.sk_len, "{name}");
        for aad in [&b""[..], b"kcore-matrix"] {
            for len in [0usize, 1, 32, 1000, MIB] {
                let plaintext = pattern(len);
                let sealed = (kem.seal)(&pair.public_key, &plaintext, aad).unwrap();
                assert_eq!(sealed.len(), len + kem.overhead, "{name} len {len}");
                let opened = (kem.open)(&pair.secret_key, &sealed, aad).unwrap();
                assert!(opened == plaintext, "{name} len {len} aad {aad:?}");
            }
        }
    }
}

#[test]
fn mldsa87_sign_verify_round_trips() {
    let pair = mldsa87::generate().unwrap();
    assert_eq!(pair.public_key.len(), mldsa87::PUBLIC_KEY_LEN);
    assert_eq!(pair.secret_key.len(), mldsa87::SECRET_KEY_LEN);
    let full_context = [0x5au8; mldsa87::CONTEXT_MAX];
    for context in [&b""[..], b"kcore-matrix", &full_context] {
        for message in [Vec::new(), b"hello".to_vec(), pattern(MIB)] {
            let signature = mldsa87::sign(&pair.secret_key, &message, context).unwrap();
            assert_eq!(signature.len(), mldsa87::SIGNATURE_LEN);
            assert!(mldsa87::verify(&pair.public_key, &message, &signature, context).unwrap());
        }
    }
}

#[test]
fn aes256gcm_seal_open_round_trips() {
    let mut key = [0u8; aes256gcm::KEY_LEN];
    random(&mut key).unwrap();
    for aad in [&b""[..], b"kcore-matrix"] {
        for len in [0usize, 1, 16, 1000, MIB] {
            let plaintext = pattern(len);
            let sealed = aes256gcm::seal(&key, &plaintext, aad).unwrap();
            assert_eq!(sealed.len(), len + aes256gcm::SEAL_OVERHEAD);
            assert!(aes256gcm::open(&key, &sealed, aad).unwrap() == plaintext);
        }
    }
}

#[test]
fn advanced_encaps_decaps_and_deterministic_sign() {
    for set in [MlKemSet::MlKem1024, MlKemSet::MlKem768] {
        let pair = advanced::mlkem_keypair(set, &[7u8; 64]).unwrap();
        let encapsulation = advanced::mlkem_encaps(set, &pair.public_key, &[9u8; 32]).unwrap();
        let again = advanced::mlkem_encaps(set, &pair.public_key, &[9u8; 32]).unwrap();
        assert_eq!(encapsulation.cipher_text, again.cipher_text, "{set:?}");
        let shared =
            advanced::mlkem_decaps(set, &encapsulation.cipher_text, &pair.secret_key).unwrap();
        assert_eq!(*shared, *encapsulation.shared_secret, "{set:?}");
    }
    let pair = advanced::mldsa87_keypair(&[3u8; 32]).unwrap();
    let first = advanced::mldsa87_sign(&pair.secret_key, b"msg", &[0u8; 32], b"ctx").unwrap();
    let second = advanced::mldsa87_sign(&pair.secret_key, b"msg", &[0u8; 32], b"ctx").unwrap();
    assert_eq!(first, second, "rnd = 0 is the deterministic variant");
    assert!(mldsa87::verify(&pair.public_key, b"msg", &first, b"ctx").unwrap());
}
