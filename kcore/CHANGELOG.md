# Changelog

All notable changes to the `knishio-kcore` crate (the Rust binding of Knish.IO Crypto Core) are
documented in this file. The crate's version equals the kcore version it links.

## [0.5.0] — Unreleased

### Added

- The full kcore 0.5.0 API: `random`, `shake256`, ML-KEM-1024 and ML-KEM-768 sealed messages
  (`mlkem1024::generate/seal/open`, `mlkem768::…`), ML-DSA-87 (`mldsa87::generate/sign/verify`,
  hedged signing), AES-256-GCM (`aes256gcm::seal/open`, IV generated inside kcore) and
  introspection (`fips_mode`, `last_indicator`, `module_info`, `VERSION`, `abi_version`).
- `advanced`: seeded and deterministic calls (`mlkem_keypair`, `mlkem_encaps`, `mlkem_decaps`,
  `mldsa87_keypair`, `mldsa87_sign`) for known-answer tests and interoperability.
- `Error` (`BadArgument`, `Rejected`) and `KeyPair` with a `zeroize::Zeroizing` secret key. New
  dependency `zeroize` 1.9.
- Tests against the shared `crypto-core-vectors.json` known answers, round-trip, tamper, argument,
  randomness and introspection suites; `examples/quickstart.rs` and `examples/kcore_cli.rs` (the
  Rust lane of the cross-binding matrix).
- The crate ships `LICENSE`, `NOTICE`, `LICENSE-mlkem-native`, `LICENSE-mldsa-native` and
  `LICENSE-openssl.txt` from the kcore 0.5.0 package.

### Changed

- Requires a kcore 0.5.x package (`KNISHIO_KCORE_DIR`); a 0.2.x package now stops the build with
  the version message. The 0.5.0 static archive carries OpenSSL libcrypto, so Linux glibc builds
  also link `pthread`.
- Windows: `x86_64-pc-windows-gnu` links `lib/libkcore_static.a` with `advapi32` and `user32`;
  MSVC targets stop the build with a message.
- Breaking: `chains_hex`, `wots_address`, `wots_address_v2` and their constants moved into
  `advanced` and return `Result` (`Error::BadArgument` for a wrong length or chain count instead of
  a panic or `None`; `Error::Rejected` when kcore refuses the input).

## [0.2.0]

- WOTS+ address of 64-chain (OTS v2) keys (`wots_address_v2`); requires a kcore 0.2.x package.

## [0.1.0]

- First release: static binding of kcore 0.1.0's WOTS+ chains and address for the Knish.IO Rust
  SDK.
