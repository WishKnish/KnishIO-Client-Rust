// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
//! Safe Rust binding of Knish.IO Crypto Core 0.5.0 (`include/kcore.h`), linked statically from the
//! release package named by `KNISHIO_KCORE_DIR` at build time.
//!
//! kcore implements FIPS 203 (ML-KEM-768 and ML-KEM-1024), FIPS 204 (ML-DSA-87), SHAKE-256,
//! AES-256-GCM and the WOTS+ functions of the Knish.IO ledger. This crate only marshals arguments:
//! every byte format is built and parsed in C, and all randomness comes from inside kcore.
//!
//! Every call returns [`Result`]. [`Error::BadArgument`] means this crate checked the arguments and
//! refused them before calling kcore (a wrong length, a value out of range); [`Error::Rejected`]
//! means kcore returned -1 (a message that does not open, a refused key, a failed random source).
//! [`mldsa87::verify`] returns `Ok(false)` for a bad signature and for a public key or signature of
//! the wrong length; it fails only for a context longer than 255 bytes.
//!
//! ```no_run
//! use knishio_kcore::{mldsa87, mlkem1024};
//!
//! let recipient = mlkem1024::generate()?;
//! let sealed = mlkem1024::seal(&recipient.public_key, b"hello", b"")?;
//! assert_eq!(mlkem1024::open(&recipient.secret_key, &sealed, b"")?, b"hello");
//!
//! let signer = mldsa87::generate()?;
//! let signature = mldsa87::sign(&signer.secret_key, b"hello", b"")?;
//! assert!(mldsa87::verify(&signer.public_key, b"hello", &signature, b"")?);
//! # Ok::<(), knishio_kcore::Error>(())
//! ```
//!
//! The ML-DSA-87 calls use up to about 110 KiB of stack; call them on a thread with at least
//! 256 KiB.

use std::fmt;
use std::os::raw::{c_char, c_int};
use std::ptr;

use zeroize::Zeroizing;

/// The version of the linked kcore package (`KCORE_VERSION_STRING`, checked to be 0.5.x at build
/// time).
pub const VERSION: &str = env!("KNISHIO_KCORE_VERSION");

/// Largest plaintext, sealed body and associated data one call takes, each (1 GiB,
/// `KCORE_AEAD_MAX`).
pub const AEAD_MAX: usize = 1 << 30;
/// Most bytes one [`random`] call writes (1 MiB, `KCORE_RANDOM_MAX`).
pub const RANDOM_MAX: usize = 1 << 20;
/// Most bytes one [`shake256`] call writes (1 MiB).
pub const SHAKE256_MAX: usize = 1 << 20;

/// Why a call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// The arguments were checked by this crate and refused (wrong length, out of range); kcore was
    /// not called.
    BadArgument,
    /// kcore returned -1: a sealed message or AES-GCM input that does not open (wrong key, wrong
    /// associated data, any changed byte), a refused key or input, or a failed random source.
    Rejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::BadArgument => "kcore: bad argument",
            Error::Rejected => "kcore: rejected",
        })
    }
}

impl std::error::Error for Error {}

/// A public key and its secret key. The secret key is wiped when dropped.
#[derive(Clone)]
pub struct KeyPair {
    /// The public key.
    pub public_key: Vec<u8>,
    /// The secret key, wiped on drop.
    pub secret_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair")
            .field(
                "public_key",
                &format_args!("[{} bytes]", self.public_key.len()),
            )
            .field(
                "secret_key",
                &format_args!("[{} bytes, redacted]", self.secret_key.len()),
            )
            .finish()
    }
}

extern "C" {
    fn kcore_abi_version() -> c_int;
    fn kcore_shake256(input: *const u8, inlen: usize, out: *mut u8, outlen: usize) -> c_int;
    fn kcore_chains_hex(chunks: *mut c_char, counts: *const c_int, n: usize, ways: c_int) -> c_int;
    fn kcore_wots_address(key_hex2048: *const c_char, address_hex64: *mut c_char) -> c_int;
    fn kcore_wots_address_v2(key_hex8192: *const c_char, address_hex64: *mut c_char) -> c_int;
    fn kcore_mlkem1024_keypair(seed: *const u8, pk: *mut u8, sk: *mut u8) -> c_int;
    fn kcore_mlkem1024_encaps(pk: *const u8, coins: *const u8, ct: *mut u8, ss: *mut u8) -> c_int;
    fn kcore_mlkem1024_decaps(ct: *const u8, sk: *const u8, ss: *mut u8) -> c_int;
    fn kcore_mlkem768_keypair(seed: *const u8, pk: *mut u8, sk: *mut u8) -> c_int;
    fn kcore_mlkem768_encaps(pk: *const u8, coins: *const u8, ct: *mut u8, ss: *mut u8) -> c_int;
    fn kcore_mlkem768_decaps(ct: *const u8, sk: *const u8, ss: *mut u8) -> c_int;
    fn kcore_mldsa87_keypair(seed: *const u8, pk: *mut u8, sk: *mut u8) -> c_int;
    fn kcore_mldsa87_sign(
        sk: *const u8,
        msg: *const u8,
        msglen: usize,
        ctx: *const u8,
        ctxlen: usize,
        rnd: *const u8,
        sig: *mut u8,
    ) -> c_int;
    fn kcore_mldsa87_verify(
        pk: *const u8,
        msg: *const u8,
        msglen: usize,
        ctx: *const u8,
        ctxlen: usize,
        sig: *const u8,
    ) -> c_int;
    fn kcore_fips_mode() -> c_int;
    fn kcore_last_indicator() -> c_int;
    fn kcore_module_info(out: *mut c_char, cap: usize) -> c_int;
    fn kcore_random(out: *mut u8, len: usize) -> c_int;
    fn kcore_aes256gcm_seal(
        key: *const u8,
        aad: *const u8,
        aadlen: usize,
        pt: *const u8,
        ptlen: usize,
        out: *mut u8,
    ) -> c_int;
    fn kcore_aes256gcm_open(
        key: *const u8,
        aad: *const u8,
        aadlen: usize,
        input: *const u8,
        inlen: usize,
        pt: *mut u8,
    ) -> c_int;
    fn kcore_mlkem1024_generate(pk: *mut u8, sk: *mut u8) -> c_int;
    fn kcore_mlkem768_generate(pk: *mut u8, sk: *mut u8) -> c_int;
    fn kcore_mldsa87_generate(pk: *mut u8, sk: *mut u8) -> c_int;
    fn kcore_mlkem1024_seal(
        pk: *const u8,
        aad: *const u8,
        aadlen: usize,
        pt: *const u8,
        ptlen: usize,
        out: *mut u8,
    ) -> c_int;
    fn kcore_mlkem1024_open(
        sk: *const u8,
        aad: *const u8,
        aadlen: usize,
        input: *const u8,
        inlen: usize,
        pt: *mut u8,
    ) -> c_int;
    fn kcore_mlkem768_seal(
        pk: *const u8,
        aad: *const u8,
        aadlen: usize,
        pt: *const u8,
        ptlen: usize,
        out: *mut u8,
    ) -> c_int;
    fn kcore_mlkem768_open(
        sk: *const u8,
        aad: *const u8,
        aadlen: usize,
        input: *const u8,
        inlen: usize,
        pt: *mut u8,
    ) -> c_int;
    fn kcore_mldsa87_sign_hedged(
        sk: *const u8,
        msg: *const u8,
        msglen: usize,
        ctx: *const u8,
        ctxlen: usize,
        sig: *mut u8,
    ) -> c_int;
}

/// `Ok` when kcore returned 0, [`Error::Rejected`] otherwise.
fn check(rc: c_int) -> Result<(), Error> {
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::Rejected)
    }
}

fn need(bytes: &[u8], len: usize) -> Result<(), Error> {
    if bytes.len() == len {
        Ok(())
    } else {
        Err(Error::BadArgument)
    }
}

fn at_most(bytes: &[u8], len: usize) -> Result<(), Error> {
    if bytes.len() <= len {
        Ok(())
    } else {
        Err(Error::BadArgument)
    }
}

/// NULL for an empty slice, so kcore's "a pointer may be NULL only when its length is 0" holds and
/// no dangling pointer reaches C.
fn ptr_of(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        ptr::null()
    } else {
        bytes.as_ptr()
    }
}

/// Plaintext size of a `sealed` input with `overhead` bytes of framing, after the length checks
/// every `open` makes.
fn opened_len(sealed: &[u8], overhead: usize, aad: &[u8]) -> Result<usize, Error> {
    if sealed.len() < overhead || sealed.len() - overhead > AEAD_MAX {
        return Err(Error::BadArgument);
    }
    at_most(aad, AEAD_MAX)?;
    Ok(sealed.len() - overhead)
}

/// Runs a kcore `open` into a fresh buffer of `len` bytes. kcore never writes `pt` on failure; an
/// empty plaintext still gets a valid one-byte destination.
fn open_into(len: usize, open: impl FnOnce(*mut u8) -> c_int) -> Result<Vec<u8>, Error> {
    let mut pt = vec![0u8; len];
    let mut one = 0u8;
    let dst = if pt.is_empty() {
        &mut one as *mut u8
    } else {
        pt.as_mut_ptr()
    };
    check(open(dst))?;
    Ok(pt)
}

/// Fills `out` (1..=[`RANDOM_MAX`] bytes) from kcore's random source (the operating system's
/// generator in the default build). On error `out` is unchanged.
pub fn random(out: &mut [u8]) -> Result<(), Error> {
    if out.is_empty() || out.len() > RANDOM_MAX {
        return Err(Error::BadArgument);
    }
    // SAFETY: `out` is a live, exclusively borrowed buffer of out.len() bytes (1..=1 MiB), which is
    // all kcore_random writes; it keeps no pointer.
    check(unsafe { kcore_random(out.as_mut_ptr(), out.len()) })
}

/// Writes SHAKE-256(`input`) truncated to `out.len()` bytes (1..=[`SHAKE256_MAX`]) to `out`.
pub fn shake256(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if out.is_empty() || out.len() > SHAKE256_MAX {
        return Err(Error::BadArgument);
    }
    // SAFETY: `input` is live for input.len() bytes (NULL only when empty) and `out` is exclusively
    // borrowed for out.len() bytes; kcore reads and writes only those ranges.
    check(unsafe { kcore_shake256(ptr_of(input), input.len(), out.as_mut_ptr(), out.len()) })
}

/// 0 in the default build (kcore's own ML-KEM and ML-DSA code); 1 in the FIPS build, where the
/// OpenSSL FIPS provider performs every operation; -1 when the FIPS build could not load its
/// provider.
pub fn fips_mode() -> i32 {
    // SAFETY: no arguments; returns a value.
    unsafe { kcore_fips_mode() }
}

/// The approved-service indicator of this thread's last kcore call: 1, 0, or -1 when the call
/// reported none (always -1 in the default build).
pub fn last_indicator() -> i32 {
    // SAFETY: no arguments; reads thread-local state.
    unsafe { kcore_last_indicator() }
}

/// A description of the library that performs the cryptography (name, version, build).
pub fn module_info() -> Result<String, Error> {
    const CAP: usize = 256; // KCORE_MODULE_INFO_MAX
    let mut buf = [0u8; CAP];
    // SAFETY: `buf` is a live, exclusively borrowed buffer of CAP bytes, the capacity passed; kcore
    // writes a NUL-terminated string within it.
    check(unsafe { kcore_module_info(buf.as_mut_ptr().cast::<c_char>(), CAP) })?;
    let end = buf.iter().position(|&b| b == 0).ok_or(Error::Rejected)?;
    Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// The linked library's ABI version (`KCORE_ABI_VERSION`, 1 for kcore 0.1.0 through 0.5.0).
pub fn abi_version() -> i32 {
    // SAFETY: kcore_abi_version takes no arguments and only returns a constant.
    unsafe { kcore_abi_version() }
}

type GenerateFn = unsafe extern "C" fn(*mut u8, *mut u8) -> c_int;
type SealFn = unsafe extern "C" fn(*const u8, *const u8, usize, *const u8, usize, *mut u8) -> c_int;
type KeypairFn = unsafe extern "C" fn(*const u8, *mut u8, *mut u8) -> c_int;
type EncapsFn = unsafe extern "C" fn(*const u8, *const u8, *mut u8, *mut u8) -> c_int;
type DecapsFn = unsafe extern "C" fn(*const u8, *const u8, *mut u8) -> c_int;

/// One ML-KEM parameter set: sizes and kcore entry points.
struct Kem {
    pk: usize,
    sk: usize,
    ct: usize,
    overhead: usize,
    generate: GenerateFn,
    seal: SealFn,
    open: SealFn,
    keypair: KeypairFn,
    encaps: EncapsFn,
    decaps: DecapsFn,
}

const KEM1024: Kem = Kem {
    pk: mlkem1024::PUBLIC_KEY_LEN,
    sk: mlkem1024::SECRET_KEY_LEN,
    ct: mlkem1024::CIPHER_TEXT_LEN,
    overhead: mlkem1024::SEAL_OVERHEAD,
    generate: kcore_mlkem1024_generate,
    seal: kcore_mlkem1024_seal,
    open: kcore_mlkem1024_open,
    keypair: kcore_mlkem1024_keypair,
    encaps: kcore_mlkem1024_encaps,
    decaps: kcore_mlkem1024_decaps,
};

const KEM768: Kem = Kem {
    pk: mlkem768::PUBLIC_KEY_LEN,
    sk: mlkem768::SECRET_KEY_LEN,
    ct: mlkem768::CIPHER_TEXT_LEN,
    overhead: mlkem768::SEAL_OVERHEAD,
    generate: kcore_mlkem768_generate,
    seal: kcore_mlkem768_seal,
    open: kcore_mlkem768_open,
    keypair: kcore_mlkem768_keypair,
    encaps: kcore_mlkem768_encaps,
    decaps: kcore_mlkem768_decaps,
};

impl Kem {
    fn generate(&self) -> Result<KeyPair, Error> {
        let mut public_key = vec![0u8; self.pk];
        let mut secret_key = Zeroizing::new(vec![0u8; self.sk]);
        // SAFETY: both buffers are live, exclusively borrowed and exactly the set's key sizes, which
        // is all the generate call writes.
        check(unsafe { (self.generate)(public_key.as_mut_ptr(), secret_key.as_mut_ptr()) })?;
        Ok(KeyPair {
            public_key,
            secret_key,
        })
    }

    fn seal(&self, public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        need(public_key, self.pk)?;
        at_most(plaintext, AEAD_MAX)?;
        at_most(aad, AEAD_MAX)?;
        let mut out = vec![0u8; plaintext.len() + self.overhead];
        // SAFETY: `public_key` holds exactly the set's public-key size; `aad` and `plaintext` are
        // live for their lengths (NULL only when empty); `out` is exclusively borrowed for
        // plaintext.len() + overhead bytes, the size kcore writes.
        check(unsafe {
            (self.seal)(
                public_key.as_ptr(),
                ptr_of(aad),
                aad.len(),
                ptr_of(plaintext),
                plaintext.len(),
                out.as_mut_ptr(),
            )
        })?;
        Ok(out)
    }

    fn open(&self, secret_key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        need(secret_key, self.sk)?;
        let len = opened_len(sealed, self.overhead, aad)?;
        open_into(len, |pt| {
            // SAFETY: `secret_key` holds exactly the set's secret-key size; `aad` is live for its
            // length (NULL only when empty); `sealed` is non-empty and live for its length; `pt`
            // points at sealed.len() - overhead writable bytes (or one byte when that is 0).
            unsafe {
                (self.open)(
                    secret_key.as_ptr(),
                    ptr_of(aad),
                    aad.len(),
                    sealed.as_ptr(),
                    sealed.len(),
                    pt,
                )
            }
        })
    }
}

/// ML-KEM-1024 (FIPS 203) sealed messages: KEM ciphertext ‖ IV ‖ AES-256-GCM ciphertext ‖ tag. The
/// 32-byte shared secret is the AES-256 key; `aad` is authenticated, not encrypted.
pub mod mlkem1024 {
    use super::{Error, KeyPair, KEM1024};

    /// Public-key length.
    pub const PUBLIC_KEY_LEN: usize = 1568;
    /// Secret-key length.
    pub const SECRET_KEY_LEN: usize = 3168;
    /// KEM ciphertext length.
    pub const CIPHER_TEXT_LEN: usize = 1568;
    /// Bytes a sealed message adds to its plaintext: KEM ciphertext, IV and tag.
    pub const SEAL_OVERHEAD: usize = CIPHER_TEXT_LEN + 12 + 16;

    /// A key pair from kcore's random source.
    pub fn generate() -> Result<KeyPair, Error> {
        KEM1024.generate()
    }

    /// Seals `plaintext` (up to 1 GiB) to `public_key`; `aad` (up to 1 GiB, `b""` for none) is
    /// authenticated. Returns `plaintext.len() + SEAL_OVERHEAD` bytes.
    pub fn seal(public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        KEM1024.seal(public_key, plaintext, aad)
    }

    /// Opens a sealed message with `secret_key` and the same `aad`. [`Error::Rejected`] when the
    /// key, the aad or any byte does not match; [`Error::BadArgument`] for a wrong key length or an
    /// input shorter than `SEAL_OVERHEAD`.
    pub fn open(secret_key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        KEM1024.open(secret_key, sealed, aad)
    }
}

/// ML-KEM-768 (FIPS 203), the step-back parameter set; same sealed-message format with its sizes.
pub mod mlkem768 {
    use super::{Error, KeyPair, KEM768};

    /// Public-key length.
    pub const PUBLIC_KEY_LEN: usize = 1184;
    /// Secret-key length.
    pub const SECRET_KEY_LEN: usize = 2400;
    /// KEM ciphertext length.
    pub const CIPHER_TEXT_LEN: usize = 1088;
    /// Bytes a sealed message adds to its plaintext: KEM ciphertext, IV and tag.
    pub const SEAL_OVERHEAD: usize = CIPHER_TEXT_LEN + 12 + 16;

    /// A key pair from kcore's random source.
    pub fn generate() -> Result<KeyPair, Error> {
        KEM768.generate()
    }

    /// Seals `plaintext` (up to 1 GiB) to `public_key`; `aad` (up to 1 GiB, `b""` for none) is
    /// authenticated. Returns `plaintext.len() + SEAL_OVERHEAD` bytes.
    pub fn seal(public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        KEM768.seal(public_key, plaintext, aad)
    }

    /// Opens a sealed message with `secret_key` and the same `aad`; errors as
    /// [`mlkem1024::open`](super::mlkem1024::open).
    pub fn open(secret_key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        KEM768.open(secret_key, sealed, aad)
    }
}

/// ML-DSA-87 (FIPS 204), pure variant. `sign` is hedged with randomness from inside kcore.
pub mod mldsa87 {
    use super::{
        at_most, check, kcore_mldsa87_generate, kcore_mldsa87_sign_hedged, kcore_mldsa87_verify,
        need, ptr_of, Error, KeyPair, Zeroizing,
    };

    /// Public-key length.
    pub const PUBLIC_KEY_LEN: usize = 2592;
    /// Secret-key length.
    pub const SECRET_KEY_LEN: usize = 4896;
    /// Signature length.
    pub const SIGNATURE_LEN: usize = 4627;
    /// Longest context string.
    pub const CONTEXT_MAX: usize = 255;

    /// A key pair from kcore's random source.
    pub fn generate() -> Result<KeyPair, Error> {
        let mut public_key = vec![0u8; PUBLIC_KEY_LEN];
        let mut secret_key = Zeroizing::new(vec![0u8; SECRET_KEY_LEN]);
        // SAFETY: both buffers are live, exclusively borrowed and exactly 2592 and 4896 bytes, the
        // sizes kcore_mldsa87_generate writes.
        check(unsafe { kcore_mldsa87_generate(public_key.as_mut_ptr(), secret_key.as_mut_ptr()) })?;
        Ok(KeyPair {
            public_key,
            secret_key,
        })
    }

    /// Signs `message` with `secret_key` and `context` (0..=255 bytes, `b""` for none), hedged.
    pub fn sign(secret_key: &[u8], message: &[u8], context: &[u8]) -> Result<Vec<u8>, Error> {
        need(secret_key, SECRET_KEY_LEN)?;
        at_most(context, CONTEXT_MAX)?;
        let mut signature = vec![0u8; SIGNATURE_LEN];
        // SAFETY: `secret_key` is 4896 bytes; `message` and `context` are live for their lengths
        // (NULL only when empty); `signature` is exclusively borrowed for the 4627 bytes written.
        check(unsafe {
            kcore_mldsa87_sign_hedged(
                secret_key.as_ptr(),
                ptr_of(message),
                message.len(),
                ptr_of(context),
                context.len(),
                signature.as_mut_ptr(),
            )
        })?;
        Ok(signature)
    }

    /// Whether `signature` is a valid signature of `message` under `public_key` and `context`.
    /// `Ok(false)` also for a public key or signature of the wrong length;
    /// [`Error::BadArgument`] only for a context longer than 255 bytes.
    pub fn verify(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
        context: &[u8],
    ) -> Result<bool, Error> {
        at_most(context, CONTEXT_MAX)?;
        if public_key.len() != PUBLIC_KEY_LEN || signature.len() != SIGNATURE_LEN {
            return Ok(false);
        }
        // SAFETY: `public_key` is 2592 bytes and `signature` 4627 bytes, the sizes kcore reads;
        // `message` and `context` are live for their lengths (NULL only when empty).
        let rc = unsafe {
            kcore_mldsa87_verify(
                public_key.as_ptr(),
                ptr_of(message),
                message.len(),
                ptr_of(context),
                context.len(),
                signature.as_ptr(),
            )
        };
        Ok(rc == 0)
    }
}

/// AES-256-GCM with a 96-bit IV generated inside kcore: output is IV ‖ ciphertext ‖ tag.
pub mod aes256gcm {
    use super::{
        at_most, check, kcore_aes256gcm_open, kcore_aes256gcm_seal, need, open_into, opened_len,
        ptr_of, Error, AEAD_MAX,
    };

    /// Key length.
    pub const KEY_LEN: usize = 32;
    /// IV length.
    pub const IV_LEN: usize = 12;
    /// Tag length.
    pub const TAG_LEN: usize = 16;
    /// Bytes a sealed message adds to its plaintext: IV and tag.
    pub const SEAL_OVERHEAD: usize = IV_LEN + TAG_LEN;

    /// Encrypts `plaintext` (up to 1 GiB) under `key` with a random IV; `aad` (up to 1 GiB, `b""`
    /// for none) is authenticated. Returns `plaintext.len() + 28` bytes.
    ///
    /// Because the IV is 96 random bits, NIST SP 800-38D section 8.3 limits one key to at most
    /// 2^32 `seal` calls. kcore keeps no count; the caller must.
    pub fn seal(key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        need(key, KEY_LEN)?;
        at_most(plaintext, AEAD_MAX)?;
        at_most(aad, AEAD_MAX)?;
        let mut out = vec![0u8; plaintext.len() + SEAL_OVERHEAD];
        // SAFETY: `key` is 32 bytes; `aad` and `plaintext` are live for their lengths (NULL only
        // when empty); `out` is exclusively borrowed for plaintext.len() + 28 bytes, the size kcore
        // writes.
        check(unsafe {
            kcore_aes256gcm_seal(
                key.as_ptr(),
                ptr_of(aad),
                aad.len(),
                ptr_of(plaintext),
                plaintext.len(),
                out.as_mut_ptr(),
            )
        })?;
        Ok(out)
    }

    /// Decrypts IV ‖ ciphertext ‖ tag under `key` and `aad`. The tag is checked before any
    /// plaintext is released: [`Error::Rejected`] when any byte, the key or the aad differs;
    /// [`Error::BadArgument`] for a wrong key length or an input shorter than 28 bytes.
    pub fn open(key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        need(key, KEY_LEN)?;
        let len = opened_len(sealed, SEAL_OVERHEAD, aad)?;
        open_into(len, |pt| {
            // SAFETY: `key` is 32 bytes; `aad` is live for its length (NULL only when empty);
            // `sealed` is at least 28 bytes and live; `pt` points at sealed.len() - 28 writable
            // bytes (or one byte when that is 0).
            unsafe {
                kcore_aes256gcm_open(
                    key.as_ptr(),
                    ptr_of(aad),
                    aad.len(),
                    sealed.as_ptr(),
                    sealed.len(),
                    pt,
                )
            }
        })
    }
}

/// Seeded and deterministic calls: known-answer tests, interoperability with existing keys and
/// signatures, and the WOTS+ functions of the Knish.IO ledger.
///
/// Reusing a seed, coins or `rnd` value breaks the security of these schemes. Use the functions
/// outside this module for anything else.
pub mod advanced {
    use super::{
        at_most, check, kcore_chains_hex, kcore_mldsa87_keypair, kcore_mldsa87_sign,
        kcore_wots_address, kcore_wots_address_v2, mldsa87, need, ptr_of, Error, Kem, KeyPair,
        Zeroizing, KEM1024, KEM768,
    };
    use std::os::raw::{c_char, c_int};

    /// An ML-KEM parameter set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum MlKemSet {
        /// ML-KEM-1024.
        MlKem1024,
        /// ML-KEM-768.
        MlKem768,
    }

    impl MlKemSet {
        fn kem(self) -> &'static Kem {
            match self {
                MlKemSet::MlKem1024 => &KEM1024,
                MlKemSet::MlKem768 => &KEM768,
            }
        }
    }

    /// The result of an encapsulation: the KEM ciphertext and the 32-byte shared secret (wiped on
    /// drop).
    pub struct Encapsulation {
        /// KEM ciphertext.
        pub cipher_text: Vec<u8>,
        /// Shared secret, wiped on drop.
        pub shared_secret: Zeroizing<[u8; 32]>,
    }

    /// The ML-KEM key pair of a 64-byte seed (d ‖ z, FIPS 203 `ML-KEM.KeyGen_internal`).
    pub fn mlkem_keypair(set: MlKemSet, seed: &[u8; 64]) -> Result<KeyPair, Error> {
        let kem = set.kem();
        let mut public_key = vec![0u8; kem.pk];
        let mut secret_key = Zeroizing::new(vec![0u8; kem.sk]);
        // SAFETY: `seed` is 64 bytes; both outputs are live, exclusively borrowed and exactly the
        // set's key sizes.
        check(unsafe {
            (kem.keypair)(
                seed.as_ptr(),
                public_key.as_mut_ptr(),
                secret_key.as_mut_ptr(),
            )
        })?;
        Ok(KeyPair {
            public_key,
            secret_key,
        })
    }

    /// Encapsulates to `public_key` with caller-supplied 32-byte `coins` (FIPS 203
    /// `ML-KEM.Encaps_internal`).
    pub fn mlkem_encaps(
        set: MlKemSet,
        public_key: &[u8],
        coins: &[u8; 32],
    ) -> Result<Encapsulation, Error> {
        let kem = set.kem();
        need(public_key, kem.pk)?;
        let mut cipher_text = vec![0u8; kem.ct];
        let mut shared_secret = Zeroizing::new([0u8; 32]);
        // SAFETY: `public_key` is the set's public-key size and `coins` 32 bytes; `cipher_text` and
        // `shared_secret` are exclusively borrowed for the set's ciphertext size and 32 bytes.
        check(unsafe {
            (kem.encaps)(
                public_key.as_ptr(),
                coins.as_ptr(),
                cipher_text.as_mut_ptr(),
                shared_secret.as_mut_ptr(),
            )
        })?;
        Ok(Encapsulation {
            cipher_text,
            shared_secret,
        })
    }

    /// The 32-byte shared secret of `cipher_text` under `secret_key`.
    pub fn mlkem_decaps(
        set: MlKemSet,
        cipher_text: &[u8],
        secret_key: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let kem = set.kem();
        need(cipher_text, kem.ct)?;
        need(secret_key, kem.sk)?;
        let mut shared_secret = Zeroizing::new([0u8; 32]);
        // SAFETY: `cipher_text` and `secret_key` are exactly the set's sizes; `shared_secret` is
        // exclusively borrowed for the 32 bytes written.
        check(unsafe {
            (kem.decaps)(
                cipher_text.as_ptr(),
                secret_key.as_ptr(),
                shared_secret.as_mut_ptr(),
            )
        })?;
        Ok(shared_secret)
    }

    /// The ML-DSA-87 key pair of a 32-byte seed (ξ).
    pub fn mldsa87_keypair(seed: &[u8; 32]) -> Result<KeyPair, Error> {
        let mut public_key = vec![0u8; mldsa87::PUBLIC_KEY_LEN];
        let mut secret_key = Zeroizing::new(vec![0u8; mldsa87::SECRET_KEY_LEN]);
        // SAFETY: `seed` is 32 bytes; both outputs are live, exclusively borrowed and exactly 2592
        // and 4896 bytes.
        check(unsafe {
            kcore_mldsa87_keypair(
                seed.as_ptr(),
                public_key.as_mut_ptr(),
                secret_key.as_mut_ptr(),
            )
        })?;
        Ok(KeyPair {
            public_key,
            secret_key,
        })
    }

    /// Signs with caller-supplied `rnd`: 32 fresh random bytes (hedged) or 32 zero bytes (the
    /// FIPS 204 deterministic variant). `context` 0..=255 bytes.
    pub fn mldsa87_sign(
        secret_key: &[u8],
        message: &[u8],
        rnd: &[u8; 32],
        context: &[u8],
    ) -> Result<Vec<u8>, Error> {
        need(secret_key, mldsa87::SECRET_KEY_LEN)?;
        at_most(context, mldsa87::CONTEXT_MAX)?;
        let mut signature = vec![0u8; mldsa87::SIGNATURE_LEN];
        // SAFETY: `secret_key` is 4896 bytes and `rnd` 32; `message` and `context` are live for
        // their lengths (NULL only when empty); `signature` is exclusively borrowed for 4627 bytes.
        check(unsafe {
            kcore_mldsa87_sign(
                secret_key.as_ptr(),
                ptr_of(message),
                message.len(),
                ptr_of(context),
                context.len(),
                rnd.as_ptr(),
                signature.as_mut_ptr(),
            )
        })?;
        Ok(signature)
    }

    /// Characters in one WOTS+ chunk (64 bytes, hex encoded).
    pub const CHUNK_HEX: usize = 128;
    /// Most chains one [`chains_hex`] call accepts.
    pub const MAX_CHAINS: usize = 64;
    /// Characters in a WOTS+ private key (16 chunks).
    pub const KEY_HEX: usize = 2048;
    /// Characters in a 64-chain WOTS+ private key (64 chunks).
    pub const KEY_HEX_V2: usize = 8192;
    /// Characters in a WOTS+ address.
    pub const ADDRESS_HEX: usize = 64;

    /// Parallel lanes kcore uses when advancing chains (kcore.h: ways 1 or 4).
    const WAYS: c_int = 4;

    /// Advances `counts.len()` WOTS+ chains in place: chunk `i` (128 hex characters) becomes
    /// hex(SHAKE256(chunk, 64 bytes)) applied `counts[i]` times. kcore hashes the chunk text as
    /// given; callers that need lowercase hex check it themselves.
    ///
    /// [`Error::BadArgument`] when `counts` holds 0 or more than 64 chains or
    /// `chunks.len() != 128 * counts.len()`; [`Error::Rejected`] when kcore refuses a count outside
    /// 0..=64 or a chunk containing a NUL byte. `chunks` is unchanged on error.
    pub fn chains_hex(chunks: &mut [u8], counts: &[i32]) -> Result<(), Error> {
        if !(1..=MAX_CHAINS).contains(&counts.len()) || chunks.len() != CHUNK_HEX * counts.len() {
            return Err(Error::BadArgument);
        }
        // SAFETY: `chunks` is a live, exclusively borrowed buffer of exactly 128 * n bytes and
        // `counts` a live buffer of n ints, with n = counts.len() in 1..=64 (checked above). kcore
        // reads and writes only within those bounds and keeps no pointer.
        check(unsafe {
            kcore_chains_hex(
                chunks.as_mut_ptr().cast::<c_char>(),
                counts.as_ptr(),
                counts.len(),
                WAYS,
            )
        })
    }

    /// WOTS+ address (64 hex characters) of a 2048-hex-character private key.
    ///
    /// [`Error::BadArgument`] when `key_hex` is not 2048 bytes long; [`Error::Rejected`] when kcore
    /// refuses it (a NUL byte in the key). Like [`chains_hex`], kcore does not check for hex.
    pub fn wots_address(key_hex: &[u8]) -> Result<[u8; ADDRESS_HEX], Error> {
        need(key_hex, KEY_HEX)?;
        let mut address = [0u8; ADDRESS_HEX];
        // SAFETY: `key_hex` is a live buffer of exactly 2048 bytes and `address` a live, exclusively
        // borrowed buffer of 64 bytes, the sizes kcore reads and writes. No NUL is read or written
        // and kcore keeps no pointer.
        check(unsafe {
            kcore_wots_address(
                key_hex.as_ptr().cast::<c_char>(),
                address.as_mut_ptr().cast::<c_char>(),
            )
        })?;
        Ok(address)
    }

    /// WOTS+ address (64 hex characters) of an 8192-hex-character (64-chain) private key; errors as
    /// [`wots_address`].
    pub fn wots_address_v2(key_hex: &[u8]) -> Result<[u8; ADDRESS_HEX], Error> {
        need(key_hex, KEY_HEX_V2)?;
        let mut address = [0u8; ADDRESS_HEX];
        // SAFETY: `key_hex` is a live buffer of exactly 8192 bytes and `address` a live, exclusively
        // borrowed buffer of 64 bytes, the sizes kcore_wots_address_v2 reads and writes.
        check(unsafe {
            kcore_wots_address_v2(
                key_hex.as_ptr().cast::<c_char>(),
                address.as_mut_ptr().cast::<c_char>(),
            )
        })?;
        Ok(address)
    }
}
