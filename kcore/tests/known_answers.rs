// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T1: known answers from the shared `crypto-core-vectors.json` (produced by an independent
//! implementation, never by kcore).
mod common;

use common::{hex, vectors};
use knishio_kcore::advanced::{self, MlKemSet};
use knishio_kcore::{aes256gcm, mldsa87, mlkem1024, mlkem768, shake256, Error};

fn set_of(case: &common::Json) -> MlKemSet {
    match case.get("set").int() {
        1024 => MlKemSet::MlKem1024,
        768 => MlKemSet::MlKem768,
        other => panic!("unknown set {other}"),
    }
}

#[test]
fn shake256_known_answers() {
    let cases = vectors("shake256");
    for case in &cases {
        let name = case.get("name").str();
        let len = usize::try_from(case.get("outLen").int()).unwrap();
        let mut out = vec![0u8; len];
        shake256(&case.bytes("in"), &mut out).unwrap();
        assert_eq!(hex(&out), case.get("out").str(), "{name}");
    }
    assert_eq!(cases.len(), 8);
}

#[test]
fn mlkem_seeded_key_pairs() {
    let cases = vectors("mlkemKeypair");
    for case in &cases {
        let name = case.get("name").str();
        let seed: [u8; 64] = case.bytes("seed").try_into().unwrap();
        let pair = advanced::mlkem_keypair(set_of(case), &seed).unwrap();
        assert_eq!(hex(&pair.public_key), case.get("publicKey").str(), "{name}");
        assert_eq!(hex(&pair.secret_key), case.get("secretKey").str(), "{name}");
    }
    assert_eq!(cases.len(), 8);
}

#[test]
fn mlkem_open_known_answers() {
    let cases = vectors("mlkemOpen");
    let (mut valid, mut invalid) = (0, 0);
    for case in &cases {
        let name = case.get("name").str();
        let open = match set_of(case) {
            MlKemSet::MlKem1024 => mlkem1024::open,
            MlKemSet::MlKem768 => mlkem768::open,
        };
        let got = open(
            &case.bytes("secretKey"),
            &case.bytes("sealed"),
            &case.bytes("aad"),
        );
        if case.get("valid").bool() {
            assert_eq!(hex(&got.unwrap()), case.get("plaintext").str(), "{name}");
            valid += 1;
        } else {
            assert_eq!(got, Err(Error::Rejected), "{name}");
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (12, 8));
}

#[test]
fn aes256gcm_open_known_answers() {
    let cases = vectors("aesOpen");
    let (mut valid, mut invalid) = (0, 0);
    for case in &cases {
        let name = case.get("name").str();
        let got = aes256gcm::open(
            &case.bytes("key"),
            &case.bytes("sealed"),
            &case.bytes("aad"),
        );
        if case.get("valid").bool() {
            assert_eq!(hex(&got.unwrap()), case.get("plaintext").str(), "{name}");
            valid += 1;
        } else {
            assert_eq!(got, Err(Error::Rejected), "{name}");
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (8, 4));
}

#[test]
fn mldsa87_seeded_key_pairs() {
    let cases = vectors("mldsaKeypair");
    for case in &cases {
        let name = case.get("name").str();
        let seed: [u8; 32] = case.bytes("seed").try_into().unwrap();
        let pair = advanced::mldsa87_keypair(&seed).unwrap();
        assert_eq!(hex(&pair.public_key), case.get("publicKey").str(), "{name}");
        assert_eq!(hex(&pair.secret_key), case.get("secretKey").str(), "{name}");
    }
    assert_eq!(cases.len(), 4);
}

#[test]
fn mldsa87_verify_known_answers() {
    let cases = vectors("mldsaVerify");
    let (mut valid, mut invalid) = (0, 0);
    for case in &cases {
        let name = case.get("name").str();
        let ok = mldsa87::verify(
            &case.bytes("publicKey"),
            &case.bytes("message"),
            &case.bytes("signature"),
            &case.bytes("context"),
        )
        .unwrap();
        let expected = case.get("valid").bool();
        assert_eq!(ok, expected, "{name}");
        if expected {
            valid += 1;
        } else {
            invalid += 1;
        }
    }
    assert_eq!((valid, invalid), (8, 6));
}
