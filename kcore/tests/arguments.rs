// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! T4: arguments the binding refuses itself with `BadArgument` before calling kcore: wrong key
//! lengths, inputs shorter than the overhead, inputs over 1 GiB, a 256-byte context and
//! out-of-range output lengths. `verify` instead returns false for a wrong key or signature length.
mod common;

use common::kem_sets;
use knishio_kcore::advanced::{self, MlKemSet};
use knishio_kcore::{aes256gcm, mldsa87, random, shake256, Error, AEAD_MAX, RANDOM_MAX};

const BAD: Result<Vec<u8>, Error> = Err(Error::BadArgument);

/// A zero-filled buffer; large ones are never touched, so the pages stay unmapped.
fn zeros(len: usize) -> Vec<u8> {
    vec![0u8; len]
}

#[test]
fn random_and_shake256_lengths() {
    assert_eq!(random(&mut []), Err(Error::BadArgument), "random(0)");
    assert_eq!(
        random(&mut zeros(RANDOM_MAX + 1)),
        Err(Error::BadArgument),
        "random(1048577)"
    );
    assert_eq!(random(&mut zeros(RANDOM_MAX)), Ok(()), "random(1048576)");
    assert_eq!(random(&mut [0u8; 1]), Ok(()), "random(1)");
    assert_eq!(shake256(b"x", &mut []), Err(Error::BadArgument), "outLen 0");
    assert_eq!(
        shake256(b"x", &mut zeros((1 << 20) + 1)),
        Err(Error::BadArgument),
        "outLen 1048577"
    );
}

#[test]
fn mlkem_key_and_length_errors() {
    for kem in kem_sets() {
        let name = kem.name;
        let pair = (kem.generate)().unwrap();
        let pk = &pair.public_key;
        let sk = &pair.secret_key;
        assert_eq!((kem.seal)(&pk[1..], b"m", b""), BAD, "{name}: short pk");
        assert_eq!(
            (kem.seal)(&zeros(kem.pk_len + 1), b"m", b""),
            BAD,
            "{name}: long pk"
        );
        assert_eq!((kem.seal)(sk, b"m", b""), BAD, "{name}: sk as pk");
        let sealed = (kem.seal)(pk, b"m", b"").unwrap();
        assert_eq!((kem.open)(&sk[1..], &sealed, b""), BAD, "{name}: short sk");
        assert_eq!((kem.open)(pk, &sealed, b""), BAD, "{name}: pk as sk");
        assert_eq!(
            (kem.open)(sk, &sealed[..kem.overhead - 1], b""),
            BAD,
            "{name}: shorter than the overhead"
        );
        assert_eq!((kem.open)(sk, b"", b""), BAD, "{name}: empty sealed");
        assert_eq!(
            (kem.seal)(pk, &zeros(AEAD_MAX + 1), b""),
            BAD,
            "{name}: plaintext over 1 GiB"
        );
        assert_eq!(
            (kem.seal)(pk, b"m", &zeros(AEAD_MAX + 1)),
            BAD,
            "{name}: aad over 1 GiB"
        );
        assert_eq!(
            (kem.open)(sk, &zeros(AEAD_MAX + kem.overhead + 1), b""),
            BAD,
            "{name}: sealed body over 1 GiB"
        );
        assert_eq!(
            (kem.open)(sk, &sealed, &zeros(AEAD_MAX + 1)),
            BAD,
            "{name}: open aad over 1 GiB"
        );
    }
}

#[test]
fn aes256gcm_key_and_length_errors() {
    let key = [7u8; 32];
    let sealed = aes256gcm::seal(&key, b"m", b"").unwrap();
    assert_eq!(aes256gcm::seal(&key[1..], b"m", b""), BAD, "31-byte key");
    assert_eq!(aes256gcm::seal(&[7u8; 33], b"m", b""), BAD, "33-byte key");
    assert_eq!(aes256gcm::open(&key[1..], &sealed, b""), BAD, "31-byte key");
    assert_eq!(aes256gcm::open(&key, &sealed[..27], b""), BAD, "27 bytes");
    assert_eq!(aes256gcm::open(&key, b"", b""), BAD, "empty");
    assert_eq!(
        aes256gcm::seal(&key, &zeros(AEAD_MAX + 1), b""),
        BAD,
        "plaintext over 1 GiB"
    );
    assert_eq!(
        aes256gcm::seal(&key, b"m", &zeros(AEAD_MAX + 1)),
        BAD,
        "aad over 1 GiB"
    );
    assert_eq!(
        aes256gcm::open(&key, &zeros(AEAD_MAX + 29), b""),
        BAD,
        "sealed body over 1 GiB"
    );
    // Exactly 28 bytes is a valid length (empty plaintext): kcore checks the tag and refuses it.
    assert_eq!(
        aes256gcm::open(&key, &sealed[..28], b""),
        Err(Error::Rejected)
    );
}

#[test]
fn mldsa87_context_key_and_signature_lengths() {
    let pair = mldsa87::generate().unwrap();
    let long_context = [1u8; 256];
    assert_eq!(
        mldsa87::sign(&pair.secret_key, b"m", &long_context),
        BAD,
        "256-byte context"
    );
    assert_eq!(
        mldsa87::sign(&pair.secret_key[1..], b"m", b""),
        BAD,
        "short secret key"
    );
    assert_eq!(
        mldsa87::sign(&pair.public_key, b"m", b""),
        BAD,
        "public key as secret key"
    );
    let signature = mldsa87::sign(&pair.secret_key, b"m", b"").unwrap();
    assert_eq!(
        mldsa87::verify(&pair.public_key, b"m", &signature, &long_context),
        Err(Error::BadArgument),
        "256-byte context"
    );
    assert_eq!(
        mldsa87::verify(&pair.public_key[1..], b"m", &signature, b""),
        Ok(false),
        "short public key"
    );
    assert_eq!(
        mldsa87::verify(&pair.public_key, b"m", &signature[1..], b""),
        Ok(false),
        "short signature"
    );
    let mut long_signature = signature.clone();
    long_signature.push(0);
    assert_eq!(
        mldsa87::verify(&pair.public_key, b"m", &long_signature, b""),
        Ok(false),
        "long signature"
    );
}

#[test]
fn advanced_lengths() {
    for set in [MlKemSet::MlKem1024, MlKemSet::MlKem768] {
        let pair = advanced::mlkem_keypair(set, &[1u8; 64]).unwrap();
        assert!(
            advanced::mlkem_encaps(set, &pair.public_key[1..], &[0u8; 32]).is_err(),
            "{set:?}: short pk"
        );
        let encapsulation = advanced::mlkem_encaps(set, &pair.public_key, &[0u8; 32]).unwrap();
        assert_eq!(
            advanced::mlkem_decaps(set, &encapsulation.cipher_text[1..], &pair.secret_key)
                .map(|_| ()),
            Err(Error::BadArgument),
            "{set:?}: short ciphertext"
        );
        assert_eq!(
            advanced::mlkem_decaps(set, &encapsulation.cipher_text, &pair.public_key).map(|_| ()),
            Err(Error::BadArgument),
            "{set:?}: pk as sk"
        );
    }
    // A 768 public key is not a 1024 one.
    let pair768 = advanced::mlkem_keypair(MlKemSet::MlKem768, &[1u8; 64]).unwrap();
    assert!(advanced::mlkem_encaps(MlKemSet::MlKem1024, &pair768.public_key, &[0u8; 32]).is_err());

    let pair = advanced::mldsa87_keypair(&[2u8; 32]).unwrap();
    assert_eq!(
        advanced::mldsa87_sign(&pair.secret_key, b"m", &[0u8; 32], &[0u8; 256]),
        BAD
    );
    assert_eq!(
        advanced::mldsa87_sign(&pair.secret_key[1..], b"m", &[0u8; 32], b""),
        BAD
    );
}

#[test]
fn advanced_wots_arguments() {
    let mut chunk = vec![b'a'; advanced::CHUNK_HEX];
    assert_eq!(
        advanced::chains_hex(&mut chunk, &[]),
        Err(Error::BadArgument)
    );
    assert_eq!(
        advanced::chains_hex(&mut chunk[..127], &[1]),
        Err(Error::BadArgument)
    );
    let mut many = vec![b'a'; advanced::CHUNK_HEX * 65];
    assert_eq!(
        advanced::chains_hex(&mut many, &[1; 65]),
        Err(Error::BadArgument)
    );
    let before = chunk.clone();
    assert_eq!(
        advanced::chains_hex(&mut chunk, &[65]),
        Err(Error::Rejected)
    );
    assert_eq!(chunk, before, "unchanged on error");
    assert_eq!(advanced::chains_hex(&mut chunk, &[0]), Ok(()));
    assert_eq!(chunk, before, "count 0 leaves the chunk as it is");
    // kcore hashes the chunk text as given; it refuses only a NUL byte in it.
    let mut with_nul = vec![b'a'; advanced::CHUNK_HEX];
    with_nul[5] = 0;
    assert_eq!(
        advanced::chains_hex(&mut with_nul, &[1]),
        Err(Error::Rejected)
    );

    let key = vec![b'0'; advanced::KEY_HEX];
    assert!(advanced::wots_address(&key).is_ok());
    assert_eq!(
        advanced::wots_address(&key[..2047]),
        Err(Error::BadArgument)
    );
    let mut key_with_nul = key.clone();
    key_with_nul[100] = 0;
    assert_eq!(advanced::wots_address(&key_with_nul), Err(Error::Rejected));
    let key_v2 = vec![b'0'; advanced::KEY_HEX_V2];
    assert!(advanced::wots_address_v2(&key_v2).is_ok());
    assert_eq!(advanced::wots_address_v2(&key), Err(Error::BadArgument));
}
