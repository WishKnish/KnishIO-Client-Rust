# Changelog

All notable changes to the KnishIO Client Rust SDK are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Releases are published to crates.io (`knishio-client`) from a git tag.
Conventions for tags, commits, and these entries: `docs/SDK-RELEASE-CONVENTIONS.md`
in the KnishIOClientSDK monorepo.

This file was backfilled on 2026-07-27 from the repository's own tag and commit
history. Entries at and below `0.2.2` are reconstructed from commit messages
rather than written at release time; where the history does not substantiate a
detail, the entry says so instead of guessing.


## [Unreleased]

### Added

- Validator key pin: `ClientConfig::validator_key_fingerprint`,
  `GraphQLClient::set_validator_key_fingerprint` and `KnishIOClient::set_validator_key_fingerprint`
  (64 hex characters, the lowercase hex SHA-256 of the validator's raw ML-KEM public key, as the
  validator computes its `kem_fingerprint`). With a pin set, both sign-in paths return an error for
  a key that is absent, not strict base64 or of another fingerprint before a token is stored, and an
  encrypted request fails with the refusal. Without it, any key is accepted as before.
- `check_molecule::verify_from_server_data_expecting(data, expected_signer_address)`: verifies only
  if the signing wallet address (`atoms[0].wallet_address`, the address the signature binds) equals
  the expected one.
- `KnishIOError::UnknownOutcome`: a signed molecule was sent and the ledger's decision is not known
  (connection lost, timeout, HTTP 408 or 5xx, unreadable reply, no or another molecule's result, or
  the validator already holds a copy). It carries the molecular hash and a `RecoveryHandle`, which
  can be serialized and stored; its secret and the signed molecule never appear in `Debug` or
  messages.
- `KnishIOError::MoleculeRefused`: the validator refused a signed molecule without executing it (HTTP
  400, 401, 403, 404, 413 or 429; other requests still return `Custom` with the same text). It
  carries the `RecoveryHandle` for `resubmit`.
- `KnishIOError::MoleculeNotSent`: a molecule was signed but could not be sent (connection refused,
  encryption or a check of the client failed). `error()` of its value is the original error, for
  example `Network`, which such a write returned directly before; the text is the same. It carries
  the `RecoveryHandle` too. `KnishIOError::recovery_handle()` returns the handle of any of these
  errors.
- `KnishIOClient::resolve_outcome(handle)` asks the validator for the decision, also without a
  session and after a restart. `KnishIOClient::resubmit(handle)` sends the identical molecule once
  more; without a valid session it first signs in for that one request and does not keep that
  session. A stored handle that is still undecided reserves its signing position in a new client
  too. `KnishIOClient::unresolved_molecules()` lists the open attempts, including refused and unsent
  molecules and writes that were cancelled after they were signed. `GraphQLClient` has the first two as well. Validators without the
  recovery operation answer "unknown", never "rejected".
- `KnishIOClient::set_socket_config`, `GraphQLClient::set_socket_config`,
  `GraphQLClient::set_default_headers`, `GraphQLClient::clear_auth_data` and socket controls on
  `GraphQLClient` (`connect_socket`, `disconnect_socket`, `is_socket_connected`,
  `subscription_ids`, `unsubscribe`).

### Changed

- Clones of a client write one at a time per identity, and share the ContinuID head and a renewed
  login. Simultaneous writes from two clones no longer sign from the same position. Different
  identities do not wait for each other.
- `KnishIOError::PositionUsed`: the position already signed another molecule, which is decided. Nothing
  was signed. It appears when a validator reports a head that was used before.
- Once a client signed a molecule, no client in the same process signs a different molecule, or a
  login, at the same one-time position, until the process ends: not when it could not be sent, not
  while its outcome is unknown, not after an HTTP refusal (400, 401, 403, 404, 413, 429) and not after
  a decision. After a decision the client continues from the new ContinuID head. After a refusal, or when it could not be sent, send the same molecule with `resubmit(handle)`;
  until then writes and logins from that head return `UnknownOutcome` with its handle. This also covers
  molecules that you build and a mutation's `fill_molecule` signs. A molecule that you sign yourself
  is known once you pass it to `propose_molecule`. Other processes and restarts are not covered: store
  the handle.
- The response about a rejected molecule, also from `mutation.execute(&graphql_client)`, carries its
  `RecoveryHandle` (`Response::recovery_handle()`),
  because a rejection for a temporary reason can only be retried with `resubmit`.
- An attempt whose outcome was once unknown stays unknown until the ledger decides, also when a
  resubmission is refused with an HTTP error.
- No GraphQL request follows an HTTP redirect, so tokens stay with the configured server. A
  redirected read fails; configure the address the server redirects to.
- While a login's outcome is unknown, the client does not start another one on its own (to renew a
  token or before an operation that needs a session): it returns the same error. A login the caller
  requests is still sent.
- `GraphQLClient::subscribe` takes `&self` and returns a `SubscriptionHandle` (was `()`).
- Subscriptions need a socket configuration, and `KnishIOClient::new` now applies the one it is
  given. Without one, `subscribe_*` returns an error.
- Invalid input (for example, metadata without entries) is refused before the molecule is signed, so
  it uses up no one-time key.
- A login with an unusable ContinuID head (another token or bundle, no valid position or address)
  fails instead of signing with a fresh AUTH wallet.
- A login whose ContinuID head is a wallet that this secret does not derive, under OTS version 1
  or 2, returns `KnishIOError::WalletCredential` and sends nothing. It used to sign in with a fresh
  AUTH wallet, which gave an unproven session that could not write. A fresh AUTH wallet now signs
  only a first login, or the one retry after the ledger rejected a login signed from the head.
- `GraphQLClient::subscribe` refuses while encryption is on, because subscriptions are not
  encrypted, unless `ClientConfig::allow_plaintext_subscriptions` or
  `set_allow_plaintext_subscriptions(true)` opts in. Clients without encryption are unaffected.
- The `kcore` feature now requires Knish.IO Crypto Core 0.5.0 (was 0.2.1): `knishio-kcore` 0.5.0
  binds the full kcore 0.5.0 API (sealed messages, ML-DSA-87, AES-256-GCM, random bytes) and
  moves the WOTS+ entry points the SDK uses into `knishio_kcore::advanced`, where they return
  `Result`. The SDK still uses kcore only for WOTS+ chains and addresses; outputs are unchanged.
  `Cargo.lock`: `knishio-kcore` 0.2.0 → 0.5.0, which adds `zeroize` (already in the lock at 1.9.2)
  and the build dependency `cc` (already in the lock at 1.5.1). The feature no longer needs
  `KNISHIO_KCORE_DIR`: without it, `knishio-kcore` compiles the kcore 0.5.0 source it vendors. With
  it, the build links that 0.5.0 package as before; a 0.2.x package stops the build with the
  version message.

### Fixed

- `subscribe_create_molecule`, `subscribe_wallet_status`, `subscribe_active_wallet` and
  `subscribe_active_session` opened no connection and never delivered an event. They now share one
  `graphql-transport-ws` socket (`ws` or `wss`), return after the validator's acknowledgement or
  with an error, stop individually, and resume after a lost connection for a limited number of
  attempts. Connection state and subscription counts are the real ones.
- A subscription that fails (refused by the validator, or its connection was lost for good) tells
  its callback: the last event's `data` is `{ "errors": [...] }`, see `SubscriptionEvent::errors()`.
- The wallet-status and active-session subscriptions asked for fields the validator does not have.
- An expired token was refreshed after the molecule was signed, so the write that triggered the
  refresh was rejected. It is now refreshed once, before the head is read.
- A client whose session the validator had ended before the token expired sent that token again on
  every call and could never write or resubmit. A read signs in again on the next call. A write
  returns `MoleculeRefused` (HTTP 401) once: `resubmit` signs in and sends it again.
- `KnishIOClient::set_uri` did not redirect requests. It now does, and a token is only sent to the
  endpoint that issued it.
- `GraphQLRequest::timeout`, `GraphQLRequest::headers` and the builder's custom headers were
  ignored.
- A login that was cancelled left the client believing that one was still running.
- The `request_auth_token` log line no longer contains the token.
- A ContinuID reply without the head field is reported as an invalid response, not as "Signature
  malformed".

### Removed

- `SimpleWebSocketClient` and `SimpleSubscriptionManager` (module `subscribe::simple_websocket`),
  which never connected, and the unused `graphql::SubscriptionHandle` with a stop channel.
  `subscribe::SubscriptionHandle` is unchanged.

## [2.4.0] — 2026-12-07

### Added

- ML-DSA-87 (FIPS 204) on `libcrux-ml-dsa` 0.0.12, as a library-level primitive (not a ledger
  signature scheme): module `knishio_client::mldsa` with `public_key_from_seed`, `sign` (hedged),
  `sign_deterministic` (FIPS 204 deterministic variant, `rnd` = 32 zero bytes) and `verify`, all
  pure ML-DSA-87 taking a context string of up to `CONTEXT_MAX_BYTES` = 255 bytes (`&[]` for none;
  longer: `KnishIOError::InvalidKey` when signing, `false` when verifying); the private key is the
  32-byte seed. `Wallet::mldsa_public_key` / `Wallet::sign_mldsa` (experimental, hedged, empty
  context) derive the seed as `generate_secret("KnishIO-ML-DSA-87|" + key, 64)` on every call;
  nothing is stored on the wallet. Checked against the shared `mldsa-vectors.json` 1.1.0,
  including context cases and NIST ACVP keyGen/sigVer samples (`tests/mldsa_vectors.rs`).
  Command-line helper for the cross-SDK matrix: `examples/mldsa_cli.rs`. New direct dependency
  `libcrux-ml-dsa` 0.0.12 (default features off, `std` + `mldsa87`), which shares
  `libcrux-sha3` / `libcrux-secrets` / `libcrux-intrinsics` with `libcrux-ml-kem` 0.0.12 and adds
  only `libcrux-macros` 0.0.4 to the lock.

### Changed

- Dependency updates: libcrux-ml-kem 0.0.12 (with libcrux-sha3 0.0.12, libcrux-secrets 0.0.8, libcrux-intrinsics 0.0.10; ML-KEM and ML-DSA output unchanged: identical keys, ciphertexts, shared secrets and signatures to 0.0.11 for ML-KEM-768, ML-KEM-1024 and ML-DSA-87). `Cargo.lock` only: anyhow 1.0.105, rand 0.10.4, uuid 1.29.3, zeroize 1.9.2.

### Security

- `Cargo.lock` only: serde_json 1.0.154 → 1.0.157 for RUSTSEC-2026-0649 (RawValue deserialized from a
  map skipped JSON validation) and RUSTSEC-2026-0650 (stack overflow parsing a `Value` from untrusted
  input). The crate's `serde_json = "1.0"` requirement is unchanged, so dependents resolve their own
  version; update to 1.0.157 or later in your own lockfile.

## [2.3.2] — 2026-11-17

### Upgrade notes

- `TokenUnit::create_from_graphql` and `Wallet::from_response_data` return an error for unit `metas`
  that are not JSON; they read as empty metas before (see Fixed).
- `request_authorization` signs a different I atom (see Fixed).

### Changed

- The crate is formatted with rustfmt's default settings, and CI checks it (`cargo fmt --check`,
  job `rustfmt (format gate)`). Formatting only: no item, signature or behaviour changed.

### Fixed

- `request_authorization` builds its molecule through `create_molecule`, as the authorize step of JS
  `requestProfileAuthToken` does (`createMolecule({ secret, sourceWallet })`): the I atom's
  `previousPosition` is the bundle's ContinuID head (it was the fresh AUTH wallet's own position), the
  molecule carries the client's cell slug, a Version 4 server gets versioned atoms, and the USER
  remainder is kept on the client. The login is never relayed from. Signed bytes of the I atom change.
- A served token unit whose `metas` text is not JSON fails as in JS (`JSON.parse` throws):
  `TokenUnit::create_from_graphql` and `Wallet::from_response_data` (the `query_balance` path) return
  `KnishIOError::Serialization`, and `ResponseWalletList::wallet_from_data` builds no wallet. Before,
  such metas read as empty and the unit was signed with `{}`. `ResponseWalletList::get_wallets` (the
  `query_wallets` path) returns `Option`s, so it leaves that wallet out rather than failing the call.

## [2.3.1] — 2026-11-13

### Upgrade notes

- Breaking API change in a patch release: `create_meta`, `create_token`, `request_tokens`,
  `request_authorization`, `create_rule` and `create_policy` take ordered metas and policies, and
  `TokenUnit.metas` and `PolicyMeta` are ordered maps, so signed bytes follow the caller's order as
  in JS (see Changed).
- `sign_sync` produces compressed signatures, and `create_token` no longer gives a non-stackable
  token a batch id (see Fixed).

### Added

- `OrderedValue`, `OrderedMap` and `PolicyMap` (`types::ordered`, re-exported at the crate root):
  insertion-ordered JSON whose objects serialize in JS key order (array-index keys ascending, then
  insertion order). New dependency `indexmap` 2. `serde_json`'s `preserve_order` feature stays off.

### Changed

- Breaking: client metas and policies are ordered, so the signed bytes follow the order the caller
  gives, as in JS. Before, they passed through `HashMap`/`BTreeMap`, so molecules with two or more
  metas, token-unit metas or policy keys hashed differently from JS (and `create_meta` metas came out
  in a different order on each run). Signatures, old → new:
  - `KnishIOClient::create_meta(&mut self, meta_type, meta_id, meta: HashMap<String, Value>, policy: Option<HashMap<String, Value>>)`
    → `create_meta(&mut self, meta_type, meta_id, meta: Vec<MetaItem>, policy: Option<PolicyMap>)`;
  - `create_token(…, meta: Option<HashMap<String, Value>>, …)` → `create_token(…, meta: Vec<MetaItem>, …)`;
  - `request_tokens(…, meta: Option<HashMap<String, Value>>, …)` → `request_tokens(…, meta: Vec<MetaItem>, …)`;
  - `request_authorization(&mut self, meta: Option<HashMap<String, Value>>)` → `request_authorization(&mut self, meta: Vec<MetaItem>)`;
  - `create_rule(…, rule: Vec<Value>, policy: Option<HashMap<String, Value>>)` → `create_rule(…, rule: Vec<OrderedValue>, policy: Option<PolicyMap>)`;
  - `create_policy(…, policy: HashMap<String, Value>)` → `create_policy(…, policy: PolicyMap)`;
  - `CreateMetaParams { meta: HashMap<String, Value>, policy: HashMap<String, Value> }` → `{ meta: Vec<MetaItem>, policy: Option<PolicyMap> }`;
    `CreateTokenParams.meta`, `RequestTokensParams.meta`: `Option<HashMap<String, Value>>` → `Vec<MetaItem>`;
    `RequestAuthorizationParams.meta`: `HashMap<String, Value>` → `Vec<MetaItem>`;
    `CreateRuleParams { rule: Vec<Value>, policy: Value }` → `{ rule: Vec<OrderedValue>, policy: Option<PolicyMap> }`;
    `mutation::helpers::create_token_creation(…, meta: Option<HashMap<String, Value>>)` → `(…, meta: Vec<MetaItem>)`;
  - `TokenUnit.metas`: `HashMap<String, Value>` → `OrderedMap<OrderedValue>`; `TokenUnit::new(…, metas: Option<HashMap<String, Value>>)`
    → `new(…, metas: Option<OrderedMap<OrderedValue>>)`; `to_data() -> Vec<Value>` → `Vec<OrderedValue>`;
    `create_from_db(&Value)` → `create_from_db(&OrderedValue)`; `set_meta(&str, Value)` → `set_meta(&str, impl Into<OrderedValue>)`;
    `get_meta`, `remove_meta`, `get_fused_token_units` return `OrderedValue`. `create_from_graphql` keeps the ledger's
    `metas` text in document order;
  - `Wallet::get_token_units(&[Vec<Value>])` → `get_token_units(&[Vec<OrderedValue>])`; `Wallet::get_token_units_data() -> Vec<Vec<Value>>`
    → `Vec<Vec<OrderedValue>>`;
  - `PolicyMeta.policy`: `BTreeMap<String, BTreeMap<String, Vec<String>>>` → `PolicyMap`; `PolicyMeta::new(policy: Value, …)`
    → `new(policy: PolicyMap, …)`; `normalize_policy(Value)` → `normalize_policy(&OrderedValue)`; `get()` returns `&PolicyMap`;
    `AtomMeta::add_policy(Value)` → `add_policy(PolicyMap)`.
  The policy JSON now lists `write` before `read` when the policy gives `write` first, and `"2"` before `"10"`
  (JS `PolicyMeta`); `Molecule::{init_meta, add_policy_atom, create_rule}` keep their JSON-text policy
  argument and now keep its key order.

### Fixed

- `TypeSafeMoleculeBuilder::sign_sync` signed uncompressed (hex) OTS fragments; it now signs compressed
  (base64), as JS `sign()` and the async `sign()` do.
- `KnishIOClient::request_authorization` failed with `MissingSecret` when the client held its secret only
  in a secret storage provider; it now reads the secret from the provider and does not cache it.
- `execute_query` started a second login when the token had expired while a login was already running; it
  now skips the refresh while authentication is in process, and the guest and profile logins hold that flag
  while they run and restore the caller's value afterwards, as JS does.
- `create_token` gave a non-stackable token a `batchId` meta when a batch id was passed, and built the
  recipient wallet with the generated batch id; only a stackable token now gets a `batchId` meta (the given
  one, else a fresh one), and the recipient wallet carries the caller's batch id, as in JS.
- `docs/GraphQL_Client.md` showed calls that do not exist (`with_debug`, `with_retry_config`, `PoolConfig`
  with `max_connections`, a subscription handle and `unsubscribe` on `GraphQLClient`, `subscription_count`,
  `get_active_subscriptions`, `KnishIOClient::execute_graphql_query` / `health_check` /
  `get_connection_stats`, an async `GraphQLClient::unsubscribe_all`); it now shows the real API.

## [2.3.0] — 2026-11-12

### Upgrade notes

- `Molecule::sign_with_secret`, `Molecule::init_deposit_buffer` and helpers such as
  `utils::strings::hex_to_base17` now return the JS values (see Fixed).
- A reply to a request sent in the CipherHash envelope is accepted only as an encrypted envelope; a
  plaintext reply now fails (see Security).

### Added

- CI generates a CycloneDX SBOM of the committed `Cargo.lock` (default features, all targets) with
  `cargo-cyclonedx` (`.github/scripts/sbom.sh`) and scans it with OSV on every push and weekly. Each GitHub
  Release attaches it as `knishio-client-rust-<version>.cdx.json`.
- `osv-scanner.toml` lists the OSV findings the SBOM gate accepts, each with a reason and an expiry:
  RUSTSEC-2026-0173 (proc-macro-error2 unmaintained; build-time only, via libcrux), until 2027-01-24.
- `tests/kcore_parity_vectors.rs` checks the 16 cross-SDK kcore parity vectors
  (`tests/fixtures/kcore-parity-vectors.json`, vendored from the monorepo master): metadata, value-transfer,
  token-creation and wallet-creation molecules at OTS v1 and v2, with unique and colliding `createdAt`. Each
  JS-signed molecule must hash to its declared hash and pass `CheckMolecule::ots`, and re-signing it must
  reproduce the molecular hash and every OTS fragment byte for byte. It runs on the SDK's own WOTS+ loops in
  `cargo test` and through kcore in the `test-kcore` CI job; a missing fixture fails the test.

### Changed

- Dependency updates (`Cargo.lock` only): tokio 1.54.1, serde_json 1.0.154, sha2 0.11.1, uuid 1.29.0, rayon 1.12.0, aes 0.9.4.
- The cross-platform, canonical patent and OTS v2 vector suites read vendored copies in `tests/fixtures/`
  (`cross-platform-test-vectors.json`, `canonical-patent-vectors.json`, `ots-v2-vectors.json`, synced from
  the monorepo masters) instead of `../shared-test-results/`. `build.rs` is gone: it compiled the three
  suites out, leaving one ignored stub each, in any checkout without the monorepo, which is every GitHub
  CI and publish run. A missing vector file now fails the build.
- Crate keyword `xmss` is now `wots`: the SDK signs with position-based WOTS+ one-time keys, not XMSS.
- Every Rust example in `README.md` compiles against the shipped API and is checked as a doctest
  (`cargo test --doc`). Fixed: the `ClientBuilder` example (it passed arguments to `new()`, which takes
  none), and the hand-built atom example (it passed `Option` values where `&str` is expected and wrapped
  `Atom.meta` in `Some`). The README lists the JavaScript features with no Rust equivalent and the methods
  that do nothing (`cancel_query`, `cancel_all_queries`, `GraphQLClient::unsubscribe_all`,
  `StandardResponse::from_legacy_response`). `docs/GraphQL_Client.md` passes a `Wallet` to
  `set_auth_data` and configures the client with `ClientConfig` and `RetryConfig` instead of the
  nonexistent `PoolConfig` and builder methods.
- The `kcore` feature is documented and tested against KnishIO-Crypto-Core 0.2.1 (was 0.2.0), which
  zeroes ML-KEM secrets, WOTS+ chain preimages and Keccak state on the stack before each call
  returns. Outputs and the ABI are unchanged. The `knishio-kcore` binding crate is unchanged and
  still accepts any 0.2.x package.

### Fixed

Each item below changes signed or hashed bytes to match the JS reference SDK; no other SDK produced the
old bytes. `tests/js_reference_digests.rs` pins every digest from the JS SDK with the same inputs.

- `Molecule::init_identifier_creation` emits `code` and `hash` (the bundle hash of the trimmed contact), as
  JS does, instead of `contact` and `code`. The cleartext contact is no longer written to the ledger.
- `Molecule::sign_with_secret` (used by `TypeSafeMoleculeBuilder::sign`) no longer replaces
  `molecular_hash` with the last atom's position, and it compresses the signature like JS `sign({})`, so the
  molecule passes `check`. `Molecule::get_molecular_hash` returns the base17 hash `sign` uses, not hex.
- Policies are no longer dropped. `init_meta` adds the JS R policy atom when the policy is a non-empty
  object; `create_rule` and `add_policy_atom` always add the `policy` meta (JS defaults `{}`);
  `add_policy_atom` signs with the molecule's source wallet instead of a fresh random USER wallet, whose
  position the validator rejects. `AtomMeta::add_policy` gives defaults to the meta indices `"0"`, `"1"`, …
  as JS does. `PolicyMeta` keeps its maps in a `BTreeMap`, so the hashed policy JSON no longer changes
  from run to run.
- `Molecule::init_deposit_buffer` stores the trade rates on the buffer wallet and fills each atom's meta
  from its wallet, so the debit atom carries the source wallet's `tokenUnits`. `AtomMeta::set_atom_wallet`
  no longer emits `tradeRates` (JS never does: its trade rates are an object without `length`).
  `Wallet::trade_rates` is a `BTreeMap`.
- Helpers now return the JS values: `utils::strings::hex_to_base17` converts to base 17 (it returned its
  input) and returns `Result`; `utils::strings::charset_base_convert` handles 256-bit input (it returned
  `None` above 128 bits); `crypto::generate_bundle_hash_with_source` ignores `source`, like JS
  `generateBundleHash`; `Wallet::init_batch_id` creates a 64-hex batch ID (it was 16);
  `Wallet::set_key_from_secret` derives the key at the wallet's OTS version (it was always v1); the
  `simd-optimized` path for secrets above 16384 characters returns one SHAKE256 stream (it rehashed per
  chunk); `versions::Version4` holds `value` and `createdAt` as strings and serializes every field, so
  `view()` equals the structure `Atom::hash_atoms` hashes.

The client operations below build their molecule through `KnishIOClient::create_molecule` and submit it
through `execute_query`, as the JS client does through `createMolecule` and `executeQuery`. This changes the
signed bytes of their molecules; no other SDK produced the old bytes. The tests are in `src/client/mod.rs`
and run against a loopback stub validator.

- `create_token`, `transfer_token`, `transfer_tokens`, `burn_tokens`, `replenish_token`, `fuse_token`,
  `deposit_buffer_token`, `withdraw_buffer_token`, `create_policy` and the profile login now carry the
  client's `cellSlug` and, at server SDK version 4, `version: "4"` on the molecule and its atoms. Before,
  they sent neither, so a configured cell slug and Version 4 atom hashing were silently dropped.
- `burn_tokens`, `replenish_token`, `fuse_token` and `create_policy` sign compressed, like JS `sign({})`.
- When the signing wallet is not a USER wallet (a token or buffer wallet, or a fresh AUTH wallet at login),
  the client reads the bundle's current USER ContinuID position before building the molecule and a
  ContinuID atom names it as `previousPosition`, as JS `createMolecule` does. A login signed by a fresh
  AUTH wallet therefore queries ContinuID twice, and its ContinuID atom no longer names the AUTH wallet's
  own position.
- After an accepted molecule, the next molecule this client builds without a source wallet is signed by
  the previous molecule's USER remainder instead of querying the ContinuID head (JS `lastMoleculeQuery`
  relay). The client never recorded an accepted molecule before, so this never happened. A login resets it.
- `create_policy` sends its `policy` (it was ignored) and signs from the ContinuID head instead of the USER
  wallet `Balance` returns.
- With only a secret storage provider set (`set_secret_storage`, no `set_secret`), the operations above,
  `create_wallet`, `claim_shadow_wallet`, `query_source_wallet` and `get_source_wallet` read the secret
  from the provider for that call; they failed with `MissingSecret` or `Unauthenticated`. The secret is not
  kept on the client.

This one changes verification only; no signed or hashed bytes change.

- `CheckMolecule` (and so `Molecule::check(None)`) no longer returns `TransferRemainder` for a V molecule
  checked without a sender wallet whose last V atom is non-zero. That atom is a transfer's remainder, so
  ordinary balanced transfers checked without a wallet were rejected; the validator does not apply the
  rule and the JS SDK has dropped it too. Conservation is still enforced.

### Security

- `Debug` no longer prints secrets: `Molecule` (`secret`), `StorageOptions` (`passphrase`,
  `recovery_passphrase`), `Tpm2Policy` (`auth`), `AuthToken`, `AuthTokenSnapshot`, `AuthData` and
  `SimpleSubscriptionManager` (the session token) print `[REDACTED]` for those fields, as `Wallet` already
  did for its keys. A `{:?}` in a log line or a failed assertion used to print them in clear.
- **Replies to an encrypted request fail closed.** When `GraphQLClient::send` wrapped a request in the
  `CipherHash` envelope, it accepts only an envelope that decrypts for this wallet or an errors-only reply
  (`data` absent, `null` or `{}`), which passes through so the validator's error stays visible. A reply
  carrying plaintext `data` now returns `CipherHash: plaintext reply to an encrypted request` instead of
  being returned as if the validator had sent it. The validator re-encrypts every success, so no legitimate
  reply is refused. Plaintext bootstrap operations (`__schema`, `ContinuId`, `AccessToken`, U-isotope
  `ProposeMolecule`) are unaffected.
- `Cargo.lock`: tokio 1.53.3 (RUSTSEC-2026-0386).

## [2.2.0] — 2026-10-24

### Added

- `CheckMolecule::verify_payload` runs every check `verify` runs except the WOTS+ signature (`ots`): the molecular hash, batch ID, ContinuID and the isotope rules. It is for callers that have already run `ots()` on the same molecule, such as a validator's second tier, and it proves nothing about authorship. `verify` keeps its checks and their order.
- `parallel` feature (adds `rayon`): `CheckMolecule::verify_from_server_data_batch` verifies served molecules on the current Rayon pool once a batch holds 4 or more, and returns the results in input order. Smaller batches, and builds without the feature, run sequentially. `ResponseMetaTypeViaAtom::verify_integrity` uses it. A single molecule's signature work is never split across threads.

### Security

- `Cargo.lock`: ctutils 0.4.4 (RUSTSEC-2026-0385).

## [2.1.0] — 2026-10-21

### Changed

- `KnishIOClient` defaults to OTS version 2 and ML-KEM-1024. It creates keys and signs at OTS version 2 (was 1); ML-KEM-1024 stays the post-quantum transport parameter set, as it has been by default since 1.0.0 (ML-KEM-768 remains the opt-in step-back). An identity a version-2 client signs for moves to version 2 and stays there, so the client needs a validator that accepts version 2 (0.8.0 or later). Call `set_ots_version(OtsVersion::V1)` to keep version 1. Standalone `Wallet` construction still defaults to version 1.

### Security

- `Cargo.lock`: rustls-webpki 0.103.16 (RUSTSEC-2026-0382) and webpki-root-certs 1.0.10 (RUSTSEC-2026-0383).

## [2.0.0] — 2026-10-16

### Changed

- **Breaking:** `MetaItem.value` is `Option<String>`. `None` is a null meta value and serializes as JSON `null`; `Some("")` is an empty string. `MetaItem::new` still takes a string value. `Meta::to_map`, `Meta::aggregate_meta`, `AtomMeta::to_map` and `Atom::aggregated_meta` leave out items whose value is null.

### Fixed

- `Atom::from_json` keeps meta items whose value is null, and `CheckMolecule::from_server_data` keeps null `metasJson` values and turns number and boolean values into strings as the other SDKs do. Meta values are hashed like the other SDKs on both hash paths: the versioned (atom version 4) hash shows a null value as null and `""` as `""`; the unversioned hash skips a null value and includes the key of an `""` value.

## [1.6.5] — 2026-10-16

### Fixed

- `CheckMolecule.verifyFromServerData` (`verify_from_server_data`) verifies molecules whose atoms carry any version, hashing them the way validators do, including molecules signed with atom version 3 and served without their version.

## [1.6.4] — 2026-10-15

### Changed

- Dependency updates: libcrux-ml-kem 0.0.11 (ML-KEM output unchanged: identical keys, ciphertexts and shared secrets to 0.0.10 for ML-KEM-768 and ML-KEM-1024), rustls 0.23.46 (RUSTSEC-2026-0346 to -0349), tokio 1.53.2, zeroize 1.9.1, uuid 1.27.0.

## [1.6.3] — 2026-10-15

### Fixed

- Molecules built through `KnishIOClient::create_molecule` (`create_meta`, `create_wallet`, `create_rule`, `create_identifier`, `request_tokens`, `claim_shadow_wallet`) carry unversioned atoms unless `server_sdk_version` is 4, as in the other SDKs, so other SDKs verify them when they are served back.

## [1.6.2] — 2026-10-15

### Fixed

- `CheckMolecule::verify_from_server_data` verifies molecules whose atoms were signed with atom version 4, including molecules served without a version.

## [1.6.1] — 2026-10-14

### Fixed

- `CheckMolecule::from_server_data` and `verify_from_server_data` accept the RFC 3339 `createdAt` that validators return.

## [1.6.0] — 2026-10-13

### Added

- **Client-level OTS version.** `KnishIOClient::ots_version()` and `set_ots_version()` (V1
  default, or V2). Keys the client creates from its secret (the first source wallet, AUTH and
  guest wallets, `create_wallet()`, token, recipient and claim wallets) use it.
- `OtsVersion::detect(secret, token, position, address, preferred)`: the OTS version under which
  `secret` derives `address`, trying `preferred` first, or `None`.
- `Wallet::set_ots_version()`: sets the version of a keyless wallet; a wallet keyed at the other
  version is refused.
- `AuthToken::get_snapshot()` records the session wallet's `otsVersion`; `AuthToken::restore()`
  restores it (absent means 1).
- `OtsVersion::at_least(floor)`: the higher of the two versions.
- `Wallet::create_remainder_with_min_ots_version(secret, min_ots_version)`: the remainder takes
  the higher of the wallet's version and `min_ots_version`; `create_remainder(secret)` keeps the
  wallet's version.
- `Molecule::min_ots_version` (default V1, not serialized), `Molecule::successor_ots_version()`
  and `Molecule::with_params_and_min_ots_version(…)`: the remainder, ContinuID and buffer wallets
  a molecule creates for its signer take the higher of its signing version and `min_ots_version`.

### Changed

- With the `kcore` feature, OTS v2 addresses are computed by KnishIO-Crypto-Core 0.2.0
  (`kcore_wots_address_v2`). The feature now requires a 0.2.x package; `knishio-kcore` 0.2.0.
- `KnishIOClient::create_molecule()` creates its default remainder wallet at the higher of the
  source wallet's and the client's OTS version.
- A client set to `OtsVersion::V2` creates the ContinuID head, token remainders and deposit
  buffer of every molecule it signs at version 2, so an identity created at version 1 moves to
  version 2 on its next sign-in or molecule. A client at version 1 keeps a version 2 identity at
  version 2.
- `ResponseWalletList::wallet_from_data()` (and `get_wallets()`, `ResponseBalance::to_client_wallet()`)
  keys a wallet given a secret at the OTS version its address was derived at, and returns it
  without a key when neither version derives that address.
- Wallets the ledger returns for this client (the ContinuID head in `get_source_wallet()` and
  the login pointer, and the balance wallets `query_source_wallet()` and the credited wallet
  re-derive) are used at the OTS version their address was derived at. Those calls return
  `KnishIOError::WalletCredential` when neither version derives the address; the login pointer
  falls back to an AUTH wallet as before.
- The profile-login ContinuID remainder is created at the higher of the signing wallet's and the
  client's OTS version.

### Fixed

- `KnishIOClient::create_meta()`, `create_wallet()`, `request_tokens()`, `create_identifier()` and
  `create_rule()` sign from the identity's ContinuID head; they previously failed with
  `AtomsMissing` before proposing. The token request molecule carries the ContinuID atom, as in
  the other SDKs.


## [1.5.0] — 2026-10-12

### Added

- **Opt-in OTS v2 signatures.** New API, all additive:
  - `OtsVersion { V1, V2 }` (re-exported at the crate root);
  - `crypto::generate_key_v2` and `crypto::OTS_V2_DOMAIN_TAG`;
  - `Wallet::new_with_ots_version`, `Wallet::create_with_ots_version` and the field
    `Wallet::ots_version`, serialized only when V2 and then as the number `2` (the JS SDK's
    `wallet.otsVersion`);
  - `Molecule::signing_ots_version`: a molecule signs with its source wallet's version, and the
    remainder, ContinuID, policy and buffer wallets it creates inherit it.

  `generate_address` and `generate_ots_signature` take a 2048- or 8192-character key, and
  `verify_ots_signature` 16 or 64 fragments. v1 stays the default and is unchanged.

### Changed

- `CheckMolecule::ots` verifies both OTS v1 and v2 signatures; a signature of any other size is
  `SignatureMalformed`.
- `CheckMolecule::ots`, `generate_ots_signature` and `verify_ots_signature` require the declared
  molecular hash to be exactly 64 characters of `0-9a-g` (`crypto::is_signable_hash`) and
  otherwise return `SignatureMalformed` / `false`.


## [1.4.0] — 2026-10-04

### Added

- **Optional `kcore` feature: WOTS+ through KnishIO-Crypto-Core 0.1.0.** A new path crate,
  `knishio-kcore` (`kcore/`), links the static `libkcore.a` from the extracted package named by
  `KNISHIO_KCORE_DIR` (required at build time; the build stops if it is unset or has no
  `lib/libkcore.a`). With the feature on, `Molecule::sign`, `CheckMolecule::ots`,
  `crypto::generate_address`, `generate_ots_fragment` and `verify_ots_fragment` advance their
  WOTS+ chains (and derive the address) in kcore. Any input kcore cannot take exactly as the SDK
  loop would (not lowercase hex, wrong length, a count outside 0..=64) runs the existing loop
  unchanged. `knishio_client::kcore::available()` reports whether kcore is linked and answers
  ABI version 1. ML-KEM stays on libcrux. The default build is unchanged and still forbids
  `unsafe`; all FFI lives in `knishio-kcore`.
- **`knishio-kcore` 0.1.0 is published to crates.io alongside this release** (the `kcore`
  feature resolves it from there). Its build script skips linking when `DOCS_RS` is set, so
  docs.rs can build its documentation without a kcore package.
- CI: a `test (feature kcore)` job fetches the sha256-pinned linux-x64-gnu kcore 0.1.0 package and
  runs `cargo test` and `cargo clippy --all-targets` with `--features kcore --locked`.
- README: "kcore feature" section (build requirement, supported targets) and "Thread safety"
  (public types are `Send + Sync`; kcore is reentrant; parallelize at the caller).


## [1.3.2] — 2026-09-29

### Fixed

- createToken sends tokenUnits as [id, name, metas] triples (a bare id becomes [id, id, {}]),
  the form every other unit operation already uses; pinned by the create_token_units vector.


## [1.3.1] — 2026-09-28

### Fixed

- **`replenish_token` builds the molecule validator 0.6.0 accepts.** It built two V atoms,
  `V(+amount)` and `V(+(balance+amount))`, which the SDK's own `check()` rejected
  (`TransferUnbalanced`), so no replenish was ever sent. It now builds one C atom signed by the
  identity's USER wallet at its ContinuID pointer (as `create_token`), metaType `token`,
  metaId = the slug, metas `action` = `add`, then the credited wallet's `address`, `position`,
  `pubkey`, `batchId` (only when it has one) and, for a stackable or non-fungible token, the
  new units as `tokenUnits`, followed by the ContinuID I atom. The credited wallet is the
  identity's wallet for the token (`Balance`), or a new one. `Molecule::replenish_token` now
  takes `(credited_wallet, amount, units: Vec<TokenUnit>)`. A non-positive amount is
  `NegativeAmount`; a stackable or non-fungible replenish without units is
  `StackableUnitAmount`. The validator accepts it only from the token's creator bundle, for
  supply `infinite` or `replenishable`.
- **`fuse_token` builds a conserved stackable fusion.** It sent `V(-M) F(+1) V(B-M)` with no
  unit lists, signed by a wallet without a key. It now signs with the source wallet S at its
  position and builds `V S(-B)`, `V burn(+(M-1))` to the all-zeros bundle, `F recipient(+1)`
  carrying the new unit N (its `fusedTokenUnits` meta lists the full triples of the fused
  units), and `V remainder(+(B-M))` with S's other units, with no ContinuID atom. When S has a
  batch id, the burn and F atoms get fresh ones and the remainder keeps S's, so the molecule
  passes `check()`. Fewer than two units, or an N id S already holds, is refused with the new
  `KnishIOError::TransferBalanceReason` (`Token fusion requires at least two token units` /
  `Token fusion unit id already exists in the source wallet`).
- **`withdraw_buffer_token` withdraws from the buffer wallet to a fresh remainder.** It signed
  from the USER wallet with no secret, and `init_withdraw_buffer` emitted no remainder atom
  when the molecule had no remainder wallet. The source is now the identity's buffer wallet
  (`Balance(token, type: "buffer")`, `TransferBalance` when absent or short), and the remainder
  B atom always goes to a fresh position (`create_remainder`), emitted even at 0; a remainder
  at the source's own position is refused (`TransferRemainder`). The recipient V atom gets a
  fresh batch id when the source has one (was the source's). `query_source_wallet` now sends
  its `wallet_type` and reports a missing wallet as `TransferBalance`.
- **`deposit_buffer_token` signs its molecule.** It built the molecule without the secret, so
  no atom was added and nothing could be signed. The buffer wallet now carries the source's
  batch id at a fresh position (the batch id was passed as the position).
- **`claim_shadow_wallet` without a `batch_id` claims the first shadow wallet.** It sent no
  batch id, which the validator rejects (`Shadow wallet claim requires batch_id`). It now takes
  the batch id of the first shadow wallet `query_wallets(token)` lists, skipping regular
  wallets, and fails with `WalletShadow` when there is none, as the JS SDK does.
- **Stackable atom metas follow the JS reference.** `AtomMeta::set_atom_wallet` emits only
  `tokenUnits` then `tradeRates`, each only when non-empty, in that order; it also emitted the
  wallet's `pubkey` and `characters` in hash-map order. Stackable transfers and burns carry
  the same unit lists as before.
- `Molecule::with_params` derives its default remainder with `create_remainder` (a fresh
  position with the source's batch id); it passed the source's batch id as the position.
- Balance and wallet queries keep each unit's metas when the ledger returns them as a JSON
  string, so a fusion's `fusedTokenUnits` carry the source units' full triples.

### Notes

- Every high-level operation that builds its own molecule runs `check()` on the signed
  molecule before sending it; `propose_molecule` still sends a caller-built molecule unchecked.
  Pinned by `operation_whose_molecule_fails_the_check_sends_nothing` and
  `raw_propose_sends_a_user_signed_m_only_molecule_unchanged`.
- New vector tests in `tests/patent_vector_validation.rs` consume `token_replenish`,
  `stackable_fusion_conservation` and `buffer_withdraw_fresh_remainder` from a frozen mirror in
  `tests/fixtures/mod.rs`; the gated suite pins the mirror to the master vectors.
- The self-test's buffer-withdraw cases no longer pass the source wallet as the remainder; the
  builder derives the fresh remainder, as a withdraw now must.


## [1.3.0] — 2026-09-26

### Changed

- **BREAKING:** the `signing_wallet` parameter is removed from
  `KnishIOClient::withdraw_buffer_token`, `Molecule::init_withdraw_buffer` and
  `WithdrawBufferTokenParams`, and `AtomMeta::set_signing_wallet` is removed. Code that passes a
  signing wallet no longer compiles. `init_withdraw_buffer` already ignored the argument, and a
  molecule carrying the meta is rejected by validator 0.5.0 and later, so no working call is lost.
- **BREAKING:** `KnishIOClient::query_continu_id` takes a second `token: Option<&str>` argument
  naming the ContinuID chain to resolve; `None` keeps the previous query (token `USER`).

### Fixed

- **A returning user's login is now proven.** `request_profile_auth_token` queries the bundle's
  ContinuID pointer (token `USER`) and, when the secret derives the USER wallet registered
  there, signs the authorization from that wallet at the pointer position; the I-atom moves the
  pointer to a fresh USER position (`previousPosition` = the pointer). Validator 0.5.0 and later
  then issue a proven token, so the user keeps read and subscription access to permissioned and
  private cells, where an AUTH-signed re-login was treated as a guest. The first login (no
  pointer) is unchanged. A rejected pointer-signed login falls back once to the previous,
  unproven AUTH-wallet login, so one login sends at most two authorization molecules. To allow
  this, `CheckMolecule` accepts a U-atom whose token is `AUTH` or `USER` (any other token is still
  `WrongTokenType`), and `request_profile_auth_token` now also sets the client's bundle.
- **`AuthToken::restore` rebuilds the wallet the session was bound to.** It always rebuilt an
  `AUTH` wallet, so a restored pointer-signed session derived a different key and ML-KEM pair
  than the USER wallet it was issued to. `WalletSnapshot` gains `token: Option<String>`, written by
  `get_snapshot`; a snapshot without it restores `AUTH` as before.

### Security

- **`CheckMolecule::ots` no longer honours the `signingWallet` meta.** It compared the address
  recovered from the OTS signature against `atoms[0].meta.signingWallet.address` whenever that
  meta was present, instead of `atoms[0].walletAddress`. A molecule that claimed one wallet's
  address but carried another wallet's signature therefore verified as valid, and was attributed
  to the claimed address. The validator already rejects the meta, but offline verifiers built on
  `Molecule::check` (knishproof) accepted the forgery. The recovered address is now compared only
  with `atoms[0].walletAddress`. Pinned by `tests/signing_wallet_forgery.rs` against the shared
  cross-SDK fixture `tests/fixtures/signing-wallet-forgery.json`, built with the JS SDK 1.2.1.

### Notes

- Tests only: test: make the Rust tests and self-test report only what they verified (ebd3ebc).

## [1.2.0] — 2026-09-20

### Added

- **Outbound ML-KEM `CipherHash` transport**: `Wallet::encrypt_string_ml`, and
  `GraphQLClient::send` wraps every non-bypassed operation in `CIPHER_HASH_QUERY` and decrypts
  the reply. Authentication signs the `walletPubkey` U-atom meta and propagates the token, the
  validator's ML-KEM pubkey and the AUTH wallet to the transport (`propagate_auth_to_transport`).
  Before this, `set_encrypt(true)` was a no-op on the wire and the Rust SDK could not use the
  encrypted channel at all.

### Changed

- Encryption **fails closed**: `GraphQLClient::send` returns an error when encryption is enabled
  but no ML-KEM transport key is available, instead of sending the request in plaintext.

### Fixed

- **Signed metas are no longer JSON-encoded.** `MetaItem::from_json` keeps a `Value::String`
  verbatim, where `Value::to_string()` produced the six bytes `"true"` — quotes included — for
  `encrypt` and a quoted base64 for `walletPubkey`. The validator matches bare literals
  (`encrypt == "true"`) and base64-decodes `walletPubkey`, so a Rust session was recorded as
  plaintext no matter what it signed: encrypted-transport enforcement never applied to it, and
  CipherHash replies were addressed to an unparseable key. All seven meta-building sites now use
  `from_json` (`client/mod.rs`, `mutation/{request_authorization,create_meta,create_token,
  request_tokens,mod}.rs`); non-string values keep their JSON encoding, so the frozen cross-SDK
  vectors are unchanged. Pinned by
  `signed_auth_meta_carries_bare_literals_not_json_encoded_strings`.
- **`KnishIOClient::set_encrypt` now reaches the transport.** Only `switch_encryption` propagated
  to the GraphQL client, and `GraphQLClient::send` reads its own flag — so a client that enabled
  encryption through `set_encrypt` authenticated as an encrypted session and then sent plaintext,
  which an enforcing validator refuses. Pinned by `set_encrypt_reaches_the_transport`.

### Notes

- `tests/cipherhash_live.rs` now carries the same two cases as the other SDKs (transparent
  round-trip; `encrypt: true` session refused when it drops to plaintext) and passed against
  `testnet.knish.io` on 2026-09-20 at ML-KEM-1024 and ML-KEM-768. Run as found before the two
  fixes above, its single case passed only because the validator never saw this SDK's `encrypt`
  request.
- Ledger compatibility of the signed-meta fix: any STRING meta a Rust client ≤ 1.1.0 wrote through
  `create_meta`, `create_token` or `request_tokens` is stored on-ledger with its JSON quotes
  (`"foo"`), because the same `Value::to_string()` conversion applied there too. 1.2.0 writes them
  bare, as every other SDK always did, so a value-equality query against meta written by an older
  Rust client must include the quotes. Numbers, objects and arrays are unaffected. No in-repo
  consumer (`apps/knishsec`, `apps/knishio-cli`) uses those paths.

## [1.1.0] — 2026-09-12
### Added

- **`SecureEnclaveSecretStorageProvider`** (`secure-enclave` feature, macOS only): hardware-backed secret storage. A P-256 key generated inside the Apple Secure Enclave (`security-framework` 3.7 / `security-framework-sys` 2.17) wraps a random device passphrase with `ECIES-Cofactor-VariableIV-X963-SHA256-AESGCM`; the wrapped passphrase is kept in the storage backend under `knishio:kek:secure-enclave:<alias>` and the key in the Data Protection Keychain under label `io.knish.secret-storage:kek:<alias>`. The master secret is stored as the standard cross-SDK envelope under that passphrase, so the wire format is unchanged. `provider_type()` is `secure-enclave-aes-gcm`, `is_hardware_backed()` is `true`, `store_secret` requires `recovery_passphrase` unless `allow_unrecoverable`, and `unenroll()` deletes the enclave key and its KEK record. Construction fails closed with `Secure Enclave unavailable: the process needs a keychain-access-groups entitlement (errSecMissingEntitlement); code-sign the binary or run inside an app bundle` whenever the process is not entitled for the Data Protection Keychain — which includes every unbundled CLI and `cargo test` (AMFI kills even a Developer-signed unbundled binary that carries `keychain-access-groups` without a provisioning profile, error -413). The positive path therefore requires a provisioned `.app` bundle and is covered only by the two `#[ignore]` tests in `tests/secure_enclave.rs`; the fail-closed and option-policy tests run in CI on `macos-latest`.
- **`SecureEnclaveSecretStorageProvider::validate_store_options(&StorageOptions) -> Result<()>`**: the pure policy check `store_secret` applies (`StorageOptions.passphrase` rejected; `recovery_passphrase` required unless `allow_unrecoverable`), exposed so callers and tests can evaluate it without an enclave.
- **Secondary recovery envelope (`knishio:recovery:`)**: `SecretStorageProvider` adds `recover_secret` for re-enrolling master secrets from a secondary recovery envelope sealed under a user-held `recovery_passphrase`. `StorageOptions` gains `recovery_passphrase: Option<Zeroizing<String>>` and `allow_unrecoverable: bool`. Implemented across `AesGcmSecretStorageProvider`, `MemorySecretStorageProvider`, `OsKeychainSecretStorageProvider`, and `Tpm2SecretStorageProvider`: when a recovery passphrase is provided, `store_secret` seals a software AES-GCM recovery envelope under `knishio:recovery:<bundleHash>`, `delete_secret` removes both primary and recovery records, and `list_secrets` excludes recovery keys.
- **TPM 2.0 PCR policy authorization (`Tpm2Policy`)**: `Tpm2SecretStorageProvider::new` accepts an optional `Tpm2Policy` specifying PCR bank and slot indices (default PCR 7) with optional auth. Sealing calculates the PCR policy digest via a trial auth session (`SessionType::Trial`) and passes it to `with_auth_policy`, while unsealing satisfies the policy using an active `PolicySession`. Policy parameters are preserved in the sealed record JSON at `knishio:kek:tpm2:<alias>`.
- **`envelope::seal` and `envelope::open`**: custody-agnostic functions for PBKDF2/AES-GCM-256 envelope encryption, extracted from `AesGcmSecretStorageProvider` so providers share one implementation.
- **`FileStorageBackend`**: atomic file-based key-value persistence backend with 0o600 file mode permissions on Unix.
- **`OsKeychainSecretStorageProvider`** (`keyring` feature): secret storage provider backed by platform credential store (macOS Keychain, Linux Secret Service, Windows Credential Manager).
- **`Tpm2SecretStorageProvider`** (`tpm` feature): TPM 2.0 hardware-enclave secret storage provider sealing a random device passphrase into a KeyedHash object under a deterministic ECC P-256 storage primary.
### Changed

- **BREAKING:** **`hardware_backed` is no longer a caller claim.** `AesGcmSecretStorageProvider::new` drops its third argument, `provider_type()` is always `aes-gcm` (it previously relabelled itself `tpm2-aes-gcm` on the flag alone), and `is_hardware_backed()` is always `false`. Envelopes previously written with a caller-supplied `true` were never attested and remain readable. Source-level break for callers that passed the option; the wire format (`metadata.hardwareBacked`, required boolean) is unchanged.
- **BREAKING:** **Fallible `StorageBackend` trait**: `get_item`, `set_item`, `remove_item`, and `keys` now return `crate::error::Result<T>`, enabling proper I/O and lock-poisoning error propagation for file, keychain, and hardware backends.
- **Optional metadata keys omitted when unset**: `SecretStorageMetadata` marks `label` with `#[serde(default, skip_serializing_if = "Option::is_none")]`, omitting unset optional keys from emitted envelope JSON instead of emitting `"label": null`, matching the cross-SDK convention.
- **BREAKING:** **Durable storage backend required on hardware providers**: `OsKeychainSecretStorageProvider::new` and `Tpm2SecretStorageProvider::new` now require `backend: Arc<dyn StorageBackend>` instead of accepting `Option<Arc<dyn StorageBackend>>`. The KEK is durable; the backend must be too. Callers must supply an explicit storage backend rather than relying on an ephemeral in-memory default.
- **Mandatory recovery on TPM PCR policy**: When `Tpm2Policy` is configured on `Tpm2SecretStorageProvider`, `store_secret` fails closed unless `recovery_passphrase` is supplied or `allow_unrecoverable: true` is explicitly opted into, preventing permanent identity loss across firmware updates or PCR drift.
- **BREAKING:** `SecretStorageProvider` gains the required trait method `recover_secret(bundle_hash, recovery_passphrase, options)`; third-party implementations of the trait must add it (every in-tree provider implements it).
### Fixed

- **Fail-closed TPM custody check**: `tpm2::tpm_identity` classifies connected TPMs into `TpmIdentity::{Hardware, Software, Unknown}` by querying `PropertyTag::Manufacturer` and `VendorString1..4`. Unreadable properties or unexpected errors fail closed to `Unknown` (never claiming hardware custody). Known software signatures (`IBM ` + `SW*` for swtpm/libtpms, `MSFT` simulator strings) are classified as `Software`. Only verified non-software TPMs with readable identity properties evaluate to `hardware_backed = true`.

## [1.0.0] — 2026-09-10

### Added

- **A wallet configured at ML-KEM-1024 now decrypts records addressed to its own ML-KEM-768
  identity**, and vice versa. The 64-byte ML-KEM seed is derived from the Knish.IO wallet key
  and takes no parameter-set input, so `Wallet::decrypt_message` dispatches on the ciphertext's
  decoded length and derives the matching identity on demand. Reading records a pre-1.0 client
  wrote needs no configuration change. The derived private key is zeroized and dropped inside
  the call — it is never stored on the wallet — and encapsulation and the advertised public key
  are unchanged and remain single-set: inbound is permissive, outbound stays strict.
- `Wallet::hash_share` and `Wallet::decrypt_my_message_ml`: the post-quantum `CipherHash` map
  key (`Base64(SHAKE256(pubkey, 8 bytes))`) and the map-addressed inbound path, matching the
  Rust validator's `hash_share` and the other SDKs' `hashShare`/`decryptMyMessageML`. The
  lookup tries the configured identity's share first and then the other parameter set's, so an
  envelope a pre-1.0 sender addressed to `hashShare(our_768_pubkey)` is still found. Returns the
  raw decrypted text rather than a parsed value.
- `Wallet::mlkem_decrypt_to_string` — ML-KEM decapsulation plus AES-256-GCM decryption to the
  raw plaintext string, for callers that need the response text rather than parsed JSON.
- `Wallet::mlkem_parameter_set_from_pubkey` — the parameter set implied by a serialized public
  key's raw byte length (1568 → ML-KEM-1024, 1184 → ML-KEM-768).
- **Backwards-compatibility tests** (`tests/cross_platform_vectors.rs`): a build at the default
  parameter set decrypts the frozen ML-KEM-768 envelope from
  `cross-platform-test-vectors.json`, finds a 768-addressed `CipherHash` envelope, still rejects
  a ciphertext matching neither set, and validates a frozen pre-1.0 ML-KEM-768 auth molecule —
  both its molecular hash and, through `Molecule::check`, its WOTS+ signature.
- **Cross-SDK envelope regression tests** (`tests/secret_storage.rs`): a frozen envelope produced
  by the TypeScript SDK 0.9.7 is decrypted here, a frozen 0.9.5 snake_case envelope proves the
  back-compat aliases, and the emitted key set is asserted against the peer-SDK contract. The
  first two fail against 0.9.5's serialization.

### Changed

- **ML-KEM-1024 by default with optional ML-KEM-768 step-back.** Added `MlKemParameterSet` enum
  (`MlKem1024` default, `MlKem768`) with accessor methods `pk_bytes()`, `sk_bytes()`, `ct_bytes()`.
- **Breaking API change:** `Wallet::new` and `Wallet::create` now accept an optional
  `mlkem_parameter_set: Option<MlKemParameterSet>`.
- Client and molecule operations now preserve the configured ML-KEM parameter set.
- Encapsulation is strict: `Wallet::encrypt_message` rejects a recipient public key whose length
  does not match the wallet's own parameter set rather than silently downgrading.
- **MSRV raised 1.75 → 1.89**, required by the RustCrypto 2026 line (`aes` 0.9.3). CI builds
  on rolling stable.
- **RustCrypto 2026 line**: `sha3` 0.10 → `shake` 0.1 (`sha3` 0.12 moved `Shake256` into its
  own crate; the API is unchanged), `sha2` 0.10 → 0.11, `aes-gcm` 0.10 → 0.11, `aes` 0.8 → 0.9,
  `pbkdf2` 0.12 → 0.13, `base64` 0.22 → 0.23. `aes-gcm` 0.11 replaced `generic-array` with
  `hybrid-array`, so nonces are constructed via `Nonce::from`/`Nonce::try_from` and AEAD
  methods take `&Nonce`. No cryptographic output changed.
- **`reqwest` 0.12 → 0.13**, whose `rustls-tls` feature was renamed `rustls`.
- **`rand` 0.9.3 → 0.10.2 and `num-bigint` 0.4 → 0.5.** In `rand` 0.10, `RngCore` was renamed
  `Rng` and the former `Rng` methods moved to `RngExt`.

### Fixed

- **A session snapshot now records its ML-KEM parameter set, and `AuthToken::restore` honours
  it.** `WalletSnapshot` gained `mlkem_parameter_set: Option<MlKemParameterSet>`, and `restore`
  resolves the set in three tiers: the snapshot's explicit value, else the set implied by the
  stored `pubkey`'s length, else ML-KEM-768. A session persisted by an 0.9.x build carries
  neither, and previously restored at the constructor default — which is now ML-KEM-1024 — so
  the restored wallet advertised a public key the validator never recorded for that token and
  outbound encryption failed against the stored 1184-byte validator key. The field is an
  `Option` so that an absent parameter set stays distinguishable from an explicit one; the
  fallback is deliberately ML-KEM-768 rather than the default, because a snapshot with neither
  marker can only have come from a 768-only build.
- **Cross-SDK envelope interoperability** (`src/storage/mod.rs`): `SecretStorageMetadata` and
  `EncryptedSecretPayload` now serialize their metadata keys as camelCase
  (`bundleHash`, `createdAt`, `hardwareBacked`, `providerType`), matching the TypeScript,
  JavaScript, and Kotlin providers that share this wire format. 0.9.5 emitted snake_case, so an
  envelope produced by `@wishknish/knishio-client-ts@0.9.7` failed here with
  `missing field bundle_hash` before decryption was attempted, and an envelope produced here
  deserialized in TypeScript with every typed metadata field `undefined`. The AES-256-GCM /
  PBKDF2-HMAC-SHA256 core was always identical across all four SDKs; only the JSON framing
  diverged. Envelopes written by 0.9.5 remain readable via `serde` field aliases.
  0.9.5 shipped this envelope as a format shared with the other SDKs; that was true of its
  crypto core and of molecular output (its self-test cross-validated 7/7 peers), but false of
  the envelope's JSON framing, which no shared vector covered at the time.

### Notes

- `0.10.0` was staged in `Cargo.toml` and in this changelog but was never tagged or published to
  crates.io; its entry became this one rather than being kept for a version that never shipped.
  The ML-KEM-1024 cutover is a breaking API change, so it takes the 1.0.0 line.
- Nothing on the wire changed and no algorithm identifier was added. The parameter set is
  recoverable from FIPS 203's disjoint key and ciphertext lengths, and molecular hashing treats
  `walletPubkey` as an opaque meta string, so no molecular hash changed and no migration is
  required.
- This SDK has no `CipherHash` request transport, so `decrypt_my_message_ml` is the inbound half
  of that contract only; `Wallet::encrypt_message` remains the single outbound entry point.

## [0.9.5] — 2026-09-04

### Added

- **Hardware Envelope Encryption & Secure Memory Provider**: Introduced `SecretStorageProvider`,
  `SecretStorageMetadata`, `EncryptedSecretPayload`, `StorageOptions`, and `StorageBackend` contracts
  (`src/storage/mod.rs`).
- **AES-GCM Envelope Encryption Provider** (`src/storage/aes_gcm.rs`): AES-256-GCM envelope encryption
  with PBKDF2-HMAC-SHA256 (100,000 iterations) key derivation, 12-byte random IV (`rand::RngCore`),
  16-byte random salt, pluggable `StorageBackend` (TPM NVRAM / OS Keyring ready), and auto-zeroized
  byte buffers.
- **In-Memory Storage Provider** (`src/storage/memory.rs`): Thread-safe in-memory fallback using
  `Arc<RwLock<HashMap>>` with synchronous `store_secret_sync()` for seamless client initialization.
- **Memory Hygiene & Zeroization Utilities** (`src/storage/secure_memory.rs`): Explicit buffer clearing
  (`zeroize_bytes`), scoped execution with RAII drop guards (`with_secure_bytes`, `with_secure_string`),
  and timing-safe comparison (`constant_time_equals`).
- **KnishIOClient Secret Storage Integration**: `KnishIOClient` accepts `secret_storage`, provides
  `set_secret_storage()`, `get_secret_storage()`, and `retrieve_secret()`, and unwraps the master secret
  just-in-time for molecule construction (`create_molecule()`) and auth token refresh (`request_auth_token()`)
  without permanently retaining cleartext secrets in client heap memory.
- **Error Types**: Added `SecretStorage`, `SecretNotFound`, `DecryptionFailed`, and `StorageUnavailable`
  variants to `KnishIOError` (`src/error/mod.rs`).
- **`pq_line_rate` benchmark** (`benches/pq_line_rate.rs`, `ring` dev-dependency): ML-KEM-768 KEM
  operations, AES-256-GCM data-plane throughput (hardware-accelerated and pure-software), and
  `Wallet` per-message encapsulation envelope throughput, with 1/10 Gbps line-rate CPU sizing.

## [0.9.4] — 2026-08-05

### Added

- `isotope_b()` and `isotope_f()` in `src/check_molecule.rs` enforce conservation over the
  combined V+B and V+F sets. `isotope_v()` skips the V-only sum whenever B or F atoms are
  present, and until these existed nothing enforced conservation in its place — the
  `has_cross_isotope` gate is keyed on B *or* F, so an F-isotope molecule skipped V-only
  conservation with no replacement.
- `isotope_p()` and `isotope_a()` validation.

### Changed — cross-SDK gauntlet reporting integrity

- The self-test now publishes cross-validation **coverage**, not just a verdict:
  `crossValidation.{ran,targetsExpected,targetsValidated}` and `runId` sit alongside
  `crossSdkCompatible` in the results file. The boolean alone could not distinguish
  "validated every peer, all passed" from "validated nothing and so found no failures".
- `crossSdkCompatible` now defaults to **false** and must be earned. It was `true`, so every
  early return out of cross-validation published a pass.
- Cross-validation **fails** instead of reporting "compatible" when the shared results
  directory is missing or holds no peer results. Absence of evidence is not evidence of
  compatibility.
- Round 1 no longer asserts a cross-SDK verdict it cannot have.
- A coverage floor is required before a pass: every expected peer must have been validated,
  in addition to no individual check having failed.
- Each peer is now checked for all 7 required molecule types. The validation loop iterates
  the molecule keys that are **present**, so an omitted molecule was indistinguishable from
  a validated one.
- Peer results are matched with `*-results.json`. ``ends_with(".json")`` also matched the canonical vector
  **masters** living in that directory and fed them into the peer loop as SDK results.

Contract for these fields: `sdks/canonical-test-keys.json` in the KnishIOClientSDK
monorepo. Audit: `docs/audits/REPORTING-INTEGRITY-2026-08-05.md`.

## [0.9.3] — 2026-07-24

### Security

- `libcrux-ml-kem` 0.0.9 → 0.0.10, clearing RUSTSEC-2026-0207, RUSTSEC-2026-0208,
  and RUSTSEC-2026-0212. Fixed at the source crate so every downstream consumer
  of `knishio-client` clears the advisories by bumping this SDK. `cargo audit`
  exits 0 on a fresh resolution.

## [0.9.2] — 2026-07-12

Coordinated dependency-security release across all 8 SDKs. Release record:
`docs/sdk-release-0.9.2-execution-2026-07-12.md` (monorepo).

### Security

- Cleared 8 RUSTSEC advisories, most importantly by moving to `libcrux-ml-kem`
  0.0.9 — which drops the `libcrux-sha3` 0.0.7 incorrect-SHAKE advisory
  (RUSTSEC-2026-0074), the one crates.io consumers could not otherwise escape.

### Added

- `cargo audit` job in CI (fresh `cargo generate-lockfile`, since `Cargo.lock`
  is not committed for a library).
- Tag-driven publish workflow using crates.io Trusted Publishing (OIDC);
  `CARGO_REGISTRY_TOKEN` dropped. The publish job runs in the `release` GitHub
  environment.

### Fixed

- Three clippy 1.97 lints in pre-existing code (`question_mark`,
  `useless_borrows_in_formatting`) that broke the rolling-`@stable` CI gate.

### Notes

- `0.9.1` was staged in `Cargo.toml` on 2026-06-30 (encrypt-guard parity: a clear
  error when a node advertises a non-ML-KEM recipient key) but was never tagged
  and never published to crates.io. That change ships in `0.9.2`.

## [0.9.0] — 2026-06-29

Coordinated `0.9.0` across all 8 SDKs, marking the post-quantum ML-KEM transport
milestone. Runbook: `docs/sdk-release-audit-2026-06-29.md` (monorepo).

Version jumped `0.2.x` → `0.9.0` to put the whole SDK ecosystem on one version
line; this is a numbering alignment, not a signal of a larger API break than the
changes listed here.

### Added

- Multi-recipient stackable (NFT) transfer builder (WP-544).
- `mlkem768` keygen + decrypt cross-SDK vector, and a "decrypt their message"
  ML-KEM768 cross-validation against the sibling SDKs.
- Regression locks for the c54 `cell_slug` NULL-decode and c93 ContinuID bugs,
  and a `buffer_deposit_conservation` lock vector.
- First CI workflow for this repo (clippy gate) — the gate had been local-only
  and bypassable until now.

### Fixed

- Buffer withdraw now debits the full source balance (UTXO conservation).
- `claim_shadow_wallet` repaired end to end (OTS reuse, cell clobber, batch id).
- Burn rebuilt as a canonical 3-atom zero-sum molecule; `tokenUnits` carried on
  stackable-burn V-atoms.
- `add_stackable_transfer` moves units (`split_units` + `tokenUnits` meta), and
  `init_value` V-atoms emit `tokenUnits`.
- `init_token_creation`, `init_wallet_creation`, and `init_shadow_wallet_claim`
  reconciled to the JS reference; `set_meta_wallet` is order-preserving.
- Value conservation enforced for plain 2-atom V transfers.
- The live request/response, query, and transfer-signing paths made
  live-consistent (`create_token`, `query_atom`).
- The auth ContinuID remainder is registered explicitly.
- All 34 failing doctests fixed — `cargo test` is fully green.

### Removed

- Dead `QueryUserActivity` query.

### Notes

- Local version `0.2.3` was staged on 2026-06-15 and never published; that work
  reaches consumers here.

## [0.2.2] — 2026-06-08

### Fixed

- `init_deposit_buffer` debits the full source balance (UTXO conservation).

### Changed

- Cross-platform test vectors consolidated onto the shared canonical master.

## [0.2.1] — 2026-06-05

Published to crates.io; no corresponding git tag exists in this repository.

### Fixed

- `cargo test --lib` no longer hangs: `warm_up_simd` took a re-entrant lock on a
  non-reentrant mutex. Also fixed a NaN parity discrepancy. Suite green, 469/0.

## [0.2.0] — 2026-06-04

Published to crates.io; no corresponding git tag exists in this repository.

### Changed

- **BREAKING:** `generate_secret` now outputs the canonical 2048-hex secret
  (previously 1024). The 1024 output was a prefix of the 2048 one, so derived
  bundle hashes change for callers that relied on the old length.

### Fixed

- `verify_ots_signature` and the WOTS+ test vector both use the two-pass
  protocol OTS-address derivation.

## Earlier releases

`0.1.0`–`0.1.2` predate this project's conventional-commit discipline; their
commit messages do not support accurate reconstruction. See the git history and
the [crates.io version list](https://crates.io/crates/knishio-client/versions).

[Unreleased]: https://github.com/WishKnish/KnishIO-Client-Rust/compare/2.4.0...HEAD
[2.4.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.4.0
[2.3.2]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.3.2
[2.3.1]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.3.1
[2.3.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.3.0
[2.2.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.2.0
[2.1.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.1.0
[2.0.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/2.0.0
[1.6.5]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.6.5
[1.6.4]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.6.4
[1.6.3]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.6.3
[1.6.2]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.6.2
[1.6.1]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.6.1
[1.6.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.6.0
[1.5.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.5.0
[1.4.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.4.0
[1.3.2]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.3.2
[1.3.1]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.3.1
[1.3.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.3.0
[1.2.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.2.0
[1.1.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.1.0
[1.0.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/1.0.0
[0.9.5]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/0.9.5
[0.9.4]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/0.9.4
[0.9.3]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/0.9.3
[0.9.2]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/0.9.2
[0.9.0]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/0.9.0
[0.2.2]: https://github.com/WishKnish/KnishIO-Client-Rust/releases/tag/0.2.2
[0.2.1]: https://crates.io/crates/knishio-client/0.2.1
[0.2.0]: https://crates.io/crates/knishio-client/0.2.0
