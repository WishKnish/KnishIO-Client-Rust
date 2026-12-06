//! ML-DSA-87 command-line helper for the cross-SDK matrix (scripts/mldsa-matrix.sh).
//!
//! Byte arguments are lowercase hex, `-` meaning empty; `secret`, `token` and `position` are
//! literal text. One line on stdout. Exit 0 on success (a `false` verdict included), 2 on bad
//! usage, 1 on any other failure with the reason on stderr.
//!
//! Test helper: secrets and seeds are command-line arguments. Use test vectors only.

use knishio_client::{mldsa, OtsVersion, Wallet};
use std::env;
use std::process::exit;

const USAGE: &str = "Usage: mldsa_cli backend
       mldsa_cli pubkey <seed>
       mldsa_cli sign <seed> <message> <context>
       mldsa_cli sign-deterministic <seed> <message> <context>
       mldsa_cli verify <publicKey> <message> <signature> <context>
       mldsa_cli wallet-pubkey <secret> <token> <position> <otsVersion>
       mldsa_cli wallet-sign <secret> <token> <position> <otsVersion> <message>";

enum Failure {
    Usage(String),
    Error(String),
}

fn usage(reason: impl Into<String>) -> Failure {
    Failure::Usage(reason.into())
}

fn hex_arg(value: &str) -> Result<Vec<u8>, Failure> {
    if value == "-" {
        return Ok(Vec::new());
    }
    hex::decode(value).map_err(|e| usage(format!("invalid hex argument: {e}")))
}

fn seed_arg(value: &str) -> Result<[u8; mldsa::SEED_BYTES], Failure> {
    hex_arg(value)?
        .try_into()
        .map_err(|_| usage("seed must be 32 bytes"))
}

fn wallet(secret: &str, token: &str, position: &str, ots: &str) -> Result<Wallet, Failure> {
    let ots_version = match ots {
        "1" => OtsVersion::V1,
        "2" => OtsVersion::V2,
        other => return Err(usage(format!("otsVersion must be 1 or 2, got {other}"))),
    };
    Wallet::new_with_ots_version(
        Some(secret),
        None,
        Some(token),
        None,
        Some(position),
        None,
        None,
        None,
        ots_version,
    )
    .map_err(|e| Failure::Error(e.to_string()))
}

fn error(e: impl ToString) -> Failure {
    Failure::Error(e.to_string())
}

fn run(args: &[String]) -> Result<String, Failure> {
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    match argv.as_slice() {
        ["backend"] => Ok("libcrux".to_string()),
        ["pubkey", seed] => Ok(hex::encode(
            mldsa::public_key_from_seed(&seed_arg(seed)?).map_err(error)?,
        )),
        ["sign", seed, message, context] => {
            let (seed, message, context) = (seed_arg(seed)?, hex_arg(message)?, hex_arg(context)?);
            Ok(hex::encode(
                mldsa::sign(&seed, &message, &context).map_err(error)?,
            ))
        }
        ["sign-deterministic", seed, message, context] => {
            let (seed, message, context) = (seed_arg(seed)?, hex_arg(message)?, hex_arg(context)?);
            Ok(hex::encode(
                mldsa::sign_deterministic(&seed, &message, &context).map_err(error)?,
            ))
        }
        ["verify", public_key, message, signature, context] => Ok(mldsa::verify(
            &hex_arg(public_key)?,
            &hex_arg(message)?,
            &hex_arg(signature)?,
            &hex_arg(context)?,
        )
        .to_string()),
        ["wallet-pubkey", secret, token, position, ots] => {
            let wallet = wallet(secret, token, position, ots)?;
            let public_key = wallet.mldsa_public_key().map_err(error)?;
            Ok(hex::encode(
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, public_key)
                    .map_err(error)?,
            ))
        }
        ["wallet-sign", secret, token, position, ots, message] => {
            let message = hex_arg(message)?;
            let wallet = wallet(secret, token, position, ots)?;
            Ok(hex::encode(wallet.sign_mldsa(&message).map_err(error)?))
        }
        _ => Err(usage("unknown command or wrong number of arguments")),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(line) => println!("{line}"),
        Err(Failure::Usage(reason)) => {
            eprintln!("mldsa_cli: {reason}\n{USAGE}");
            exit(2);
        }
        Err(Failure::Error(reason)) => {
            eprintln!("mldsa_cli: {reason}");
            exit(1);
        }
    }
}
