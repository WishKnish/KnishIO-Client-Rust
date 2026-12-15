# Changelog

All notable changes to the `knishio-kcore` crate (the Rust binding of Knish.IO Crypto Core) are
documented in this file. The crate's minor version tracks the kcore 0.5.x ABI it links.

## [0.5.1] — 2026-12-14

### Added

- Fail-closed `fips` Cargo feature requiring `KNISHIO_KCORE_FIPS_DIR` pointing at an installed
  `libkcore-fips` package (Linux only; refuses compiling the vendored non-FIPS C source).
- Standardized SPDX license headers across crate sources and tests, plus third-party `NOTICE`
  attribution file synced with the kcore 0.5.0 distribution.
- Tag-gated crates.io Trusted Publishing workflow (`.github/workflows/publish-kcore.yml`,
  triggered by `kcore-v*` tags via `scripts/release-sdk.sh kcore-rust <version>`).

## [0.5.0] — 2026-12-09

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
- Built from source by default: without `KNISHIO_KCORE_DIR` the build compiles the kcore 0.5.0
  source vendored in `vendor/kcore` with the `cc` crate (new build dependency, 1.5), so
  `cargo add knishio-kcore` needs only a C compiler. It compiles what kcore's own build compiles
  (recipe in `vendor/kcore/BUILD`, read from kcore's CMakeLists.txt by
  `scripts/vendor-kcore.py`), with BearSSL's constant-time AES-256-GCM, the assembly backends of
  mlkem-native and mldsa-native on x86_64 and aarch64 (portable C with MSVC, on other
  architectures, or with `KNISHIO_KCORE_PORTABLE` set), and kcore's internal globals renamed to
  `kcore_*`. `vendor/kcore/VENDOR.json` records the kcore commit and the SHA-256 of every
  vendored file.
- `tests/symbols.rs`: the linked archive defines no global outside kcore's namespaces.
- The crate ships `LICENSE`, `NOTICE`, `LICENSE-mlkem-native`, `LICENSE-mldsa-native`,
  `LICENSE-openssl.txt` and `LICENSE-bearssl`.

### Changed

- `KNISHIO_KCORE_DIR` now selects a kcore 0.5.x release package to link instead of the source
  build; a 0.2.x package stops the build with the version message. The 0.5.0 static archive
  carries OpenSSL libcrypto, so Linux glibc builds also link `pthread`.
- Windows: the source build targets GNU (tested with MinGW under wine) and MSVC (CI); the release package links only on
  `x86_64-pc-windows-gnu` (`lib/libkcore_static.a` with `advapi32` and `user32`).
- Breaking: `chains_hex`, `wots_address`, `wots_address_v2` and their constants moved into
  `advanced` and return `Result` (`Error::BadArgument` for a wrong length or chain count instead of
  a panic or `None`; `Error::Rejected` when kcore refuses the input).

## [0.2.0]

- WOTS+ address of 64-chain (OTS v2) keys (`wots_address_v2`); requires a kcore 0.2.x package.

## [0.1.0]

- First release: static binding of kcore 0.1.0's WOTS+ chains and address for the Knish.IO Rust
  SDK.
