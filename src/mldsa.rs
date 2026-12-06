//! ML-DSA-87 (FIPS 204) primitives on `libcrux-ml-dsa`.
//!
//! Pure ML-DSA-87, FIPS 204 external interface: hedged signing (fresh randomness per
//! signature), the deterministic variant (`rnd` = 32 zero bytes) and an optional context string
//! of 0 to 255 bytes. The SDK private key is the 32-byte key-generation seed. This is a
//! library-level primitive, not a ledger signature scheme. See docs/ML_DSA_SPECIFICATION.md.

use crate::error::{KnishIOError, Result};
use libcrux_ml_dsa::ml_dsa_87::{self, MLDSA87KeyPair, MLDSA87Signature, MLDSA87VerificationKey};
use rand::Rng;
use zeroize::Zeroize;

/// Key-generation seed length in bytes.
pub const SEED_BYTES: usize = 32;
/// Public key length in bytes.
pub const PUBLIC_KEY_BYTES: usize = 2592;
/// Signature length in bytes.
pub const SIGNATURE_BYTES: usize = 4627;
/// Longest context string FIPS 204 allows, in bytes.
pub const CONTEXT_MAX_BYTES: usize = 255;

fn key_pair(seed: &[u8; SEED_BYTES]) -> MLDSA87KeyPair {
    ml_dsa_87::generate_key_pair(*seed)
}

/// Derive the ML-DSA-87 public key from a 32-byte seed.
pub fn public_key_from_seed(seed: &[u8; SEED_BYTES]) -> Result<Vec<u8>> {
    let mut key_pair = key_pair(seed);
    key_pair.signing_key.as_mut_slice().zeroize();
    Ok(key_pair.verification_key.as_slice().to_vec())
}

fn sign_with_rnd(
    seed: &[u8; SEED_BYTES],
    message: &[u8],
    context: &[u8],
    mut rnd: [u8; 32],
) -> Result<Vec<u8>> {
    if context.len() > CONTEXT_MAX_BYTES {
        rnd.zeroize();
        return Err(KnishIOError::custom(
            "ML-DSA-87 context must be at most 255 bytes",
        ));
    }
    let mut key_pair = key_pair(seed);
    let signature = ml_dsa_87::sign(&key_pair.signing_key, message, context, rnd);
    key_pair.signing_key.as_mut_slice().zeroize();
    rnd.zeroize();
    Ok(signature
        .map_err(|_| KnishIOError::custom("ML-DSA-87 signing failed"))?
        .as_slice()
        .to_vec())
}

/// Sign `message` under the key derived from `seed` with the given context (pass `&[]` for the
/// empty context). Hedged: 32 fresh bytes from the OS-seeded CSPRNG per call.
///
/// Returns `KnishIOError::Custom` when `context` is longer than 255 bytes.
pub fn sign(seed: &[u8; SEED_BYTES], message: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let mut rnd = [0u8; 32];
    rand::rng().fill_bytes(&mut rnd);
    sign_with_rnd(seed, message, context, rnd)
}

/// Sign `message` with the FIPS 204 deterministic variant (`rnd` = 32 zero bytes): the same
/// seed, message and context always give the same signature.
///
/// FIPS 204 recommends the hedged variant ([`sign`]) where side-channel attacks are a concern;
/// use this one only when reproducible signatures are required.
///
/// Returns `KnishIOError::Custom` when `context` is longer than 255 bytes.
pub fn sign_deterministic(
    seed: &[u8; SEED_BYTES],
    message: &[u8],
    context: &[u8],
) -> Result<Vec<u8>> {
    sign_with_rnd(seed, message, context, [0u8; 32])
}

/// Verify an ML-DSA-87 signature under the given context (pass `&[]` for the empty context).
/// Wrong-length keys or signatures and contexts longer than 255 bytes return `false`.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
    if context.len() > CONTEXT_MAX_BYTES {
        return false;
    }
    let (Ok(public_key), Ok(signature)) = (
        <[u8; PUBLIC_KEY_BYTES]>::try_from(public_key),
        <[u8; SIGNATURE_BYTES]>::try_from(signature),
    ) else {
        return false;
    };
    ml_dsa_87::verify(
        &MLDSA87VerificationKey::new(public_key),
        message,
        context,
        &MLDSA87Signature::new(signature),
    )
    .is_ok()
}
