# knishio-kcore

Rust binding of [Knish.IO Crypto Core](https://github.com/WishKnish/KnishIO-Crypto-Core) (kcore)
0.5.0, linked statically from a prebuilt kcore release package. kcore implements FIPS 203
(ML-KEM-768 and ML-KEM-1024) and FIPS 204 (ML-DSA-87), plus SHAKE-256, AES-256-GCM and the WOTS+
functions of the Knish.IO ledger. This crate only marshals arguments: sealed messages are built and
parsed in C, and every random value (keys, IVs, encapsulation coins, hedged-signing randomness)
comes from inside kcore. There is no fallback implementation.

## Build

The build links `lib/libkcore.a` from an extracted kcore 0.5.x package named by
`KNISHIO_KCORE_DIR` (the directory holding `include/kcore.h`). Without it, or with another kcore
version, the build stops with a message instead of producing a binary.

```sh
tar -xzf knishio-crypto-core-0.5.0-linux-x64-gnu.tar.gz
export KNISHIO_KCORE_DIR=$PWD/knishio-crypto-core-0.5.0-linux-x64-gnu
cargo build
```

Targets: the packages for Linux x86_64 and aarch64 (glibc and musl), macOS (universal) and Windows
x86_64 with the GNU toolchain (`x86_64-pc-windows-gnu`, linking `lib/libkcore_static.a`). The
static archive contains OpenSSL libcrypto for AES-256-GCM, so the build also links `pthread` on
Linux glibc and `advapi32` and `user32` on Windows. Windows MSVC targets and wasm32 are not
supported.

## Quick start

<!-- example: kcore/examples/quickstart.rs -->
```rust
//! Knish.IO Crypto Core quick start in Rust: seal and open a message with ML-KEM-1024, then sign
//! and verify it with ML-DSA-87. Run: KNISHIO_KCORE_DIR=<pkg> cargo run --example quickstart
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
```

Run it with `KNISHIO_KCORE_DIR=<package> cargo run --example quickstart`; it prints `ok`.

## API

| Operation | Function |
|---|---|
| Random bytes | `random(out: &mut [u8])`, 1..=1 MiB per call |
| SHAKE-256 | `shake256(input: &[u8], out: &mut [u8])`, 1..=1 MiB of output |
| ML-KEM-1024 sealed messages | `mlkem1024::generate()`, `mlkem1024::seal(public_key, plaintext, aad)`, `mlkem1024::open(secret_key, sealed, aad)` |
| ML-KEM-768 (step-back set) | `mlkem768::generate()`, `::seal`, `::open` |
| ML-DSA-87 | `mldsa87::generate()`, `mldsa87::sign(secret_key, message, context)`, `mldsa87::verify(public_key, message, signature, context)` |
| AES-256-GCM | `aes256gcm::seal(key, plaintext, aad)`, `aes256gcm::open(key, sealed, aad)` |
| Introspection | `fips_mode()`, `last_indicator()`, `module_info()`, `VERSION`, `abi_version()` |
| Seeded and deterministic calls | `advanced::mlkem_keypair(set, seed)`, `mlkem_encaps`, `mlkem_decaps`, `mldsa87_keypair`, `mldsa87_sign(secret_key, message, rnd, context)`, `chains_hex`, `wots_address`, `wots_address_v2` |

Pass `b""` for no associated data or context. Key pairs are `KeyPair { public_key: Vec<u8>,
secret_key: Zeroizing<Vec<u8>> }`; the secret key is wiped when dropped.

A sealed message is KEM ciphertext ‖ IV ‖ AES-256-GCM ciphertext ‖ tag: 1596 bytes longer than the
plaintext with ML-KEM-1024, 1116 with ML-KEM-768. The 32-byte ML-KEM shared secret is the AES-256
key, used for that one message. AES-256-GCM output is IV ‖ ciphertext ‖ tag, 28 bytes longer than
the plaintext.

### Errors

Every call returns `Result<_, knishio_kcore::Error>`:

- `Error::BadArgument`: this crate refused the arguments before calling kcore (a key of the wrong
  length, a sealed input shorter than its overhead, a plaintext, sealed body or aad over 1 GiB, a
  context over 255 bytes, a `random` or `shake256` length out of range).
- `Error::Rejected`: kcore returned -1, for example a message that does not open because of another
  key, another aad or any changed byte. `open` never returns unauthenticated plaintext.

`mldsa87::verify` returns `Ok(false)` for an invalid signature and for a public key or signature of
the wrong length; it fails only for a context over 255 bytes. There is no `Unavailable` error: kcore
is linked statically, so it cannot be missing at run time.

### Limits

- `aes256gcm::seal` uses a random 96-bit IV, so NIST SP 800-38D section 8.3 limits one key to at
  most 2^32 `seal` calls. kcore keeps no count; the caller must. ML-KEM `seal` is not affected: each
  message uses a fresh key.
- Plaintext, sealed body and associated data: at most 1 GiB each.
- ML-DSA-87 calls use up to about 110 KiB of stack; call them on a thread with at least 256 KiB.

### `advanced`

The seeded and deterministic calls exist for known-answer tests, interoperability with existing
keys and signatures, and the Knish.IO ledger's WOTS+ functions. Reusing a seed, encapsulation coins
or a signing `rnd` value breaks the security of these schemes; use the functions above for anything
else.

## Licence

GPL-3.0-or-later (`LICENSE`). The linked kcore library includes mlkem-native, mldsa-native and
OpenSSL libcrypto; their licences are in `LICENSE-mlkem-native`, `LICENSE-mldsa-native` and
`LICENSE-openssl.txt`, with the attribution notice in `NOTICE` (copied from the kcore 0.5.0
package).
