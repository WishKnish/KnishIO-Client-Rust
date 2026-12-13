// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! kcore_cli: the Rust lane of the cross-binding matrix (scripts/crypto-core-matrix.sh in the
//! KnishIOClientSDK monorepo). An example, never part of the published API.
//!
//! Every binary argument is the path of a file holding lowercase hex on one line; "-" means empty.
//! Prints one line on stdout. Exit 0 on success; 3 with "REJECTED" when kcore refuses; 2 with
//! "BADARG" for malformed input (unknown command, bad hex, wrong length, out-of-range number).
//!
//!   version                               -> "<kcoreVersion> <fipsMode> <abiVersion>"
//!   random <n>                            -> hex
//!   shake256 <in> <outLen>                -> hex
//!   mlkem-generate <1024|768>             -> "<pk-hex> <sk-hex>"
//!   mlkem-seal <set> <pk> <pt> <aad>      -> hex
//!   mlkem-open <set> <sk> <sealed> <aad>  -> hex
//!   mldsa-generate                        -> "<pk-hex> <sk-hex>"
//!   mldsa-sign <sk> <msg> <ctx>           -> hex
//!   mldsa-verify <pk> <msg> <sig> <ctx>   -> "true" | "false"
//!   aes-seal <key> <pt> <aad>             -> hex
//!   aes-open <key> <sealed> <aad>         -> hex
//!   adv-mlkem-keypair <set> <seed>        -> "<pk-hex> <sk-hex>"
//!   adv-mlkem-decaps <set> <ct> <sk>      -> hex
//!   adv-mldsa-keypair <seed>              -> "<pk-hex> <sk-hex>"
//!   adv-mldsa-sign <sk> <msg> <rnd> <ctx> -> hex
//!
//! Run: KNISHIO_KCORE_DIR=<pkg> cargo run --example kcore_cli -- <command> <args>
use std::io::Write;
use std::process::ExitCode;

use knishio_kcore::advanced::{self, MlKemSet};
use knishio_kcore::{
    abi_version, aes256gcm, fips_mode, mldsa87, mlkem1024, mlkem768, random, shake256, Error,
    KeyPair, RANDOM_MAX, SHAKE256_MAX, VERSION,
};

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

fn hex_digit(c: u8) -> Result<u8, Error> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::BadArgument),
    }
}

/// Reads a hex file ("-" = empty). Trailing newlines, carriage returns and spaces are ignored;
/// anything else that is not lowercase hex is a bad argument.
fn read_hex(path: &str) -> Result<Vec<u8>, Error> {
    if path == "-" {
        return Ok(Vec::new());
    }
    let mut text = std::fs::read(path).map_err(|_| Error::BadArgument)?;
    while matches!(text.last(), Some(b'\n' | b'\r' | b' ')) {
        text.pop();
    }
    if !text.len().is_multiple_of(2) {
        return Err(Error::BadArgument);
    }
    let (pairs, _) = text.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[hi, lo]| Ok((hex_digit(hi)? << 4) | hex_digit(lo)?))
        .collect()
}

fn read_array<const N: usize>(path: &str) -> Result<[u8; N], Error> {
    read_hex(path)?.try_into().map_err(|_| Error::BadArgument)
}

/// A decimal number in `lo..=hi`.
fn number(text: &str, lo: usize, hi: usize) -> Result<usize, Error> {
    if !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Error::BadArgument);
    }
    match text.parse::<usize>() {
        Ok(n) if (lo..=hi).contains(&n) => Ok(n),
        _ => Err(Error::BadArgument),
    }
}

fn set(text: &str) -> Result<MlKemSet, Error> {
    match text {
        "1024" => Ok(MlKemSet::MlKem1024),
        "768" => Ok(MlKemSet::MlKem768),
        _ => Err(Error::BadArgument),
    }
}

fn pair(keys: &KeyPair) -> String {
    format!("{} {}", hex(&keys.public_key), hex(&keys.secret_key))
}

/// The output line of one command.
fn run(args: &[String]) -> Result<String, Error> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some((&command, rest)) = args.split_first() else {
        return Err(Error::BadArgument);
    };
    let line = match (command, rest) {
        ("version", []) => format!("{VERSION} {} {}", fips_mode(), abi_version()),
        ("random", [n]) => {
            let mut out = vec![0u8; number(n, 1, RANDOM_MAX)?];
            random(&mut out)?;
            hex(&out)
        }
        ("shake256", [input, out_len]) => {
            let input = read_hex(input)?;
            let mut out = vec![0u8; number(out_len, 1, SHAKE256_MAX)?];
            shake256(&input, &mut out)?;
            hex(&out)
        }
        ("mlkem-generate", [s]) => pair(&match set(s)? {
            MlKemSet::MlKem1024 => mlkem1024::generate()?,
            MlKemSet::MlKem768 => mlkem768::generate()?,
        }),
        ("mlkem-seal", [s, pk, pt, aad]) => {
            let seal = match set(s)? {
                MlKemSet::MlKem1024 => mlkem1024::seal,
                MlKemSet::MlKem768 => mlkem768::seal,
            };
            hex(&seal(&read_hex(pk)?, &read_hex(pt)?, &read_hex(aad)?)?)
        }
        ("mlkem-open", [s, sk, sealed, aad]) => {
            let open = match set(s)? {
                MlKemSet::MlKem1024 => mlkem1024::open,
                MlKemSet::MlKem768 => mlkem768::open,
            };
            hex(&open(&read_hex(sk)?, &read_hex(sealed)?, &read_hex(aad)?)?)
        }
        ("mldsa-generate", []) => pair(&mldsa87::generate()?),
        ("mldsa-sign", [sk, msg, ctx]) => hex(&mldsa87::sign(
            &read_hex(sk)?,
            &read_hex(msg)?,
            &read_hex(ctx)?,
        )?),
        ("mldsa-verify", [pk, msg, sig, ctx]) => mldsa87::verify(
            &read_hex(pk)?,
            &read_hex(msg)?,
            &read_hex(sig)?,
            &read_hex(ctx)?,
        )?
        .to_string(),
        ("aes-seal", [key, pt, aad]) => hex(&aes256gcm::seal(
            &read_hex(key)?,
            &read_hex(pt)?,
            &read_hex(aad)?,
        )?),
        ("aes-open", [key, sealed, aad]) => hex(&aes256gcm::open(
            &read_hex(key)?,
            &read_hex(sealed)?,
            &read_hex(aad)?,
        )?),
        ("adv-mlkem-keypair", [s, seed]) => {
            let set = set(s)?;
            pair(&advanced::mlkem_keypair(set, &read_array(seed)?)?)
        }
        ("adv-mlkem-decaps", [s, ct, sk]) => {
            let set = set(s)?;
            hex(&advanced::mlkem_decaps(set, &read_hex(ct)?, &read_hex(sk)?)?[..])
        }
        ("adv-mldsa-keypair", [seed]) => pair(&advanced::mldsa87_keypair(&read_array(seed)?)?),
        ("adv-mldsa-sign", [sk, msg, rnd, ctx]) => {
            let sk = read_hex(sk)?;
            let msg = read_hex(msg)?;
            let rnd = read_array(rnd)?;
            hex(&advanced::mldsa87_sign(&sk, &msg, &rnd, &read_hex(ctx)?)?)
        }
        _ => return Err(Error::BadArgument),
    };
    Ok(line)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (line, code) = match run(&args) {
        Ok(line) => (line, 0),
        Err(Error::BadArgument) => ("BADARG".to_string(), 2),
        Err(Error::Rejected) => ("REJECTED".to_string(), 3),
    };
    let mut stdout = std::io::stdout().lock();
    if writeln!(stdout, "{line}")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return ExitCode::from(1);
    }
    ExitCode::from(code)
}
