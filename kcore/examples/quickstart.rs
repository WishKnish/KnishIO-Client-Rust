// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! Knish.IO Crypto Core quick start in Rust: seal and open a message with ML-KEM-1024, then sign
//! and verify it with ML-DSA-87. Run: cargo run --example quickstart
use knishio_kcore::{mldsa87, mlkem1024, Error};

fn main() -> Result<(), Error> {
    let message = b"hello, post-quantum world";
    let aad = b"message-type: greeting";

    // Recipient: a key pair. Sender: seal to the public key. Recipient: open with the secret key.
    let recipient = mlkem1024::generate()?;
    let sealed = mlkem1024::seal(&recipient.public_key, message, aad)?;
    let opened = mlkem1024::open(&recipient.secret_key, &sealed, aad)?;
    assert_eq!(opened, message);

    // Signer: a key pair and a signature. Anyone with the public key: verify.
    let signer = mldsa87::generate()?;
    let signature = mldsa87::sign(&signer.secret_key, message, b"")?;
    assert!(mldsa87::verify(
        &signer.public_key,
        message,
        &signature,
        b""
    )?);

    println!("ok");
    Ok(())
}
