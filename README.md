<div style="text-align:center">
  <img src="https://raw.githubusercontent.com/WishKnish/KnishIO-Technical-Whitepaper/master/KnishIO-Logo.png" alt="Knish.IO: Post-Blockchain Platform" />
</div>
<div style="text-align:center">info@wishknish.com | https://wishknish.com</div>

# Knish.IO Rust Client SDK

This is the official Rust implementation of the Knish.IO client SDK. Its purpose is to expose libraries for building and signing Knish.IO Molecules, composing Atoms, generating Wallets, and much more with native performance, memory safety, and quantum-resistant security.

## Installation

The SDK can be installed via Cargo:

```bash
# Add to Cargo.toml
[dependencies]
knishio-client = "2.4.0"

# Or install from the command line
cargo add knishio-client
```

**Requirements:**
- Rust 1.89 or higher (the crate's declared `rust-version`)
- Cargo for dependency management
- Required dependencies: `serde`, `shake`, `hex`, `base64`, `chrono`, `rand`

After installation, import the SDK in your project:

```rust
use knishio_client::{KnishIOClient, Molecule, Wallet, Atom};
use knishio_client::crypto::shake256;
use knishio_client::types::{MetaItem, Isotope};
```

## kcore feature

The optional `kcore` feature runs the WOTS+ chains (signing, verification, OTS fragments) and the WOTS+ address through KnishIO-Crypto-Core, linked statically. Outputs are identical with and without it; ML-KEM stays on libcrux.

```toml
[dependencies]
knishio-client = { version = "2.0", features = ["kcore"] }
```

By default the binding crate `knishio-kcore` compiles the Knish.IO Crypto Core 0.5.0 source it vendors, so the feature needs only a C compiler. To link the official release package instead, set `KNISHIO_KCORE_DIR` to an extracted Knish.IO Crypto Core 0.5.0 package (the directory holding `include/kcore.h` and `lib/libkcore.a`, from the [0.5.0 release](https://github.com/WishKnish/KnishIO-Crypto-Core/releases/tag/0.5.0)); a missing archive or another kcore version then stops the build rather than falling back to the source. wasm32 is not supported. `knishio_client::kcore::available()` reports whether kcore is linked. The binding crate also exposes kcore's ML-KEM sealed messages, ML-DSA-87 and AES-256-GCM directly; see `kcore/README.md` for the targets and the differences between the two builds.

### Thread safety

`Wallet`, `Molecule`, `Atom` and `KnishIOClient` are `Send + Sync`, and kcore is reentrant (no threads, no mutable globals). Every call runs on the caller's thread, so parallelize at the caller: threads or Rayon over independent molecules. One molecule's sign or verify is not split across threads: it is too small to pay for the hand-off.

The optional `parallel` feature adds that fan-out for batches of served molecules. `CheckMolecule::verify_from_server_data_batch` (and `ResponseMetaTypeViaAtom::verify_integrity`, which uses it) verifies 4 or more molecules on the current Rayon pool and returns the results in input order; smaller batches, and builds without the feature, run sequentially. Both paths block the calling thread, so call them from `spawn_blocking` in async code. To bound the threads, run the call inside your own pool's `ThreadPool::install`.

```toml
[dependencies]
knishio-client = { version = "2.2", features = ["parallel"] }
```

## ML-DSA-87 (FIPS 204), experimental

`knishio_client::mldsa` provides ML-DSA-87: a public key from a 32-byte seed, hedged signing (`sign`, the default), the FIPS 204 deterministic variant (`sign_deterministic`, for reproducible signatures; FIPS 204 prefers hedged signing where side channels matter) and verification (`verify`), each with an optional context string of up to 255 bytes (passed explicitly, `&[]` for none). `wallet.mldsa_public_key()` and `wallet.sign_mldsa(message)` use a key derived from the wallet.

This is a library-level primitive. Molecules are still signed with WOTS+; nothing on the ledger uses ML-DSA, and the wallet key derivation may change before it does.

Backend: `libcrux-ml-dsa`. Specification and test vectors: `docs/ML_DSA_SPECIFICATION.md` and `sdks/shared-test-results/mldsa-vectors.json` in the KnishIOClientSDK repository.

## Basic Usage

The purpose of the Knish.IO SDK is to expose various ledger functions to new or existing applications.

There are two ways to take advantage of these functions:

1. The easy way: use the `KnishIOClient` wrapper struct

2. The granular way: build `Atom` and `Molecule` instances and broadcast GraphQL messages yourself

This document will explain both ways.

## The Easy Way: KnishIOClient Wrapper

1. Include the wrapper struct in your application code:
   ```rust
   use knishio_client::{KnishIOClient, ClientBuilder};
   ```

2. Instantiate the client — either with the builder (recommended) or directly:

   **Using `ClientBuilder` (recommended):**
   ```rust,no_run
   use knishio_client::ClientBuilder;
   fn main() -> knishio_client::Result<()> {
       let client = ClientBuilder::new()
           .uri("https://some.knishio.validator.node.url/graphql")
           .secret("myTopSecretCode")
           .cell_slug("my-cell-slug")
           .build()?;
       Ok(())
   }
   ```

   **Using `KnishIOClient::new()` directly:**
   ```rust,no_run
   use knishio_client::KnishIOClient;
   let mut client = KnishIOClient::new(
       vec!["https://some.knishio.validator.node.url/graphql".to_string()],
       Some("my-cell-slug".to_string()),
       None,  // socket config
       None,  // GraphQL client
       None,  // server SDK version
       None,  // logging
   );
   client.set_secret("myTopSecretCode");
   ```

3. Set your secret for authentication:
   ```rust,no_run
   let mut client = knishio_client::KnishIOClient::new("https://some.knishio.validator.node.url/graphql", None, None, None, None, None);
   client.set_secret("myTopSecretCode");

   // Operations that need a session request an auth token first (`ensure_authentication`),
   // as the JavaScript SDK's client does; `request_auth_token` requests one explicitly.
   ```

   Signing in returns `KnishIOError::WalletCredential`, and sends nothing, when the ledger names a current
   wallet for your bundle that your secret does not derive: such a session could not write.

   (**Note:** The `secret` parameter can be a salted combination of username + password, a biometric hash, an existing user identifier from an external authentication process, for example)

4. Begin using `client` to trigger commands described below...

### KnishIOClient Methods

- Query metadata for a **Wallet Bundle**. Omit the `bundle_hash` parameter to query your own Wallet Bundle:
  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      let response = client.query_bundle(
          Some("c47e20f99df190e418f0cc5ddfa2791e9ccc4eb297cfa21bd317dc0f98313b1d")
      ).await?;

      println!("{}", response); // Raw Metadata as JSON Value
      Ok(())
  }
  ```

- Query metadata for a **Meta Asset**:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      let result = client.query_meta(
          "Vehicle",           // meta_type
          Some("CAR123"),      // meta_id
          Some("LicensePlate"), // key
          Some("1H17P"),       // value
          Some(true)           // through_atom (query via atom path)
      ).await?;

      println!("{}", result); // Raw Metadata as JSON Value
      Ok(())
  }
  ```

- Writing new metadata for a **Meta Asset** (the metas are signed in the order given; a policy
  is a `PolicyMap`, kept in JS key order):

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      use knishio_client::{MetaItem, OrderedMap, PolicyMap};

      let metadata = vec![
          MetaItem::new("type", "fire"),
          MetaItem::new("weaknesses", "rock,water,electric"),
          MetaItem::new("immunities", "ground"),
          MetaItem::new("hp", "78"),
          MetaItem::new("attack", "84"),
      ];

      // Only the owner may change `hp` (policy is optional)
      let mut write = OrderedMap::new();
      write.insert("hp".to_string(), vec!["self".to_string()]);
      let mut policy = PolicyMap::new();
      policy.insert("write".to_string(), write);

      let response = client.create_meta(
          "Pokemon",      // meta_type
          "Charizard",    // meta_id
          metadata,
          Some(policy)    // policy (optional)
      ).await?;

      if response.success() {
          println!("Metadata created successfully!");
      }

      println!("{}", response.data()); // Raw response
      Ok(())
  }
  ```

- Query Wallets associated with a Wallet Bundle:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      let wallets = client.query_wallets(
          Some("c47e20f99df190e418f0cc5ddfa2791e9ccc4eb297cfa21bd317dc0f98313b1d"), // bundle_hash
          Some("FOO"), // token (optional)
      ).await?;

      println!("{:?}", wallets); // Vec<Wallet>
      Ok(())
  }
  ```

- Declaring new **Wallets**:

  (**Note:** If Tokens are sent to undeclared Wallets, **Shadow Wallets** will be used (placeholder
  Wallets that can receive, but cannot send) to store tokens until they are claimed.)

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      let response = client.create_wallet("FOO").await?; // Token Slug for the wallet we are declaring

      if response.success() {
          println!("Wallet created successfully!");
      }

      println!("{}", response.data()); // Raw response
      Ok(())
  }
  ```

- Issuing new **Tokens**:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      use knishio_client::MetaItem;

      let token_meta = vec![
          MetaItem::new("name", "CrazyCoin"),
          MetaItem::new("fungibility", "fungible"),
          MetaItem::new("supply", "limited"),
          MetaItem::new("decimals", "2"),
      ];

      let response = client.create_token(
          "CRZY",                  // Token slug (ticker symbol)
          Some(100000000.0),       // Initial amount to issue
          token_meta,              // Token metadata, signed in this order
          None,                    // batch_id (optional, for stackable tokens)
          vec![],                  // units (optional, for stackable tokens)
      ).await?;

      if response.success() {
          println!("Token created successfully!");
      }

      println!("{}", response.data()); // Raw response
      Ok(())
  }
  ```

- Transferring **Tokens** to other users:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      let response = client.transfer_token(
          "7bf38257401eb3b0f20cabf5e6cf3f14c76760386473b220d95fa1c38642b61d", // Recipient's bundle hash
          "CRZY",        // Token slug
          Some(100.0),   // Amount
          vec![],        // units (optional, for stackable tokens)
          None,          // batch_id (optional, for stackable tokens)
          None,          // source_wallet (optional, auto-resolved)
      ).await?;

      if response.success() {
          println!("Token transferred successfully!");
      }

      println!("{}", response.data()); // Raw response
      Ok(())
  }
  ```

- Creating a new **Rule**:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      use knishio_client::OrderedValue;

      // Rule objects keep their key order (parse JSON text, or convert a serde_json::Value)
      let rule: Vec<OrderedValue> = serde_json::from_str(
          r#"[{"condition":[{"key":"amount","value":"1000","comparison":"<="}],"callback":[{"action":"reject"}]}]"#
      )?;

      let response = client.create_rule(
          "MyMetaType",  // meta_type
          "MyMetaId",    // meta_id
          rule,
          None           // policy (optional)
      ).await?;

      if response.success() {
          println!("Rule created successfully!");
      }

      println!("{}", response.data()); // Raw response
      Ok(())
  }
  ```

- Querying **Atoms**:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      let atoms = client.query_atom(
          None,           // molecular_hash
          Some("bundle-hash-here"), // bundle_hash
          None,           // position
          None,           // wallet_address
          Some("V"),      // isotope (as string: "V", "C", "M", "T", etc.)
          Some("CRZY"),   // token_slug
          None,           // batch_id
          None,           // meta_type
          None,           // meta_id
      ).await?;

      println!("{:?}", atoms); // Vec<Value>
      Ok(())
  }
  ```

- Working with **Buffer Tokens**:

  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient) -> knishio_client::Result<()> {
      use std::collections::HashMap;

      // Deposit to buffer
      let mut trade_rates = HashMap::new();
      trade_rates.insert("OTHER_TOKEN".to_string(), 0.5);

      let deposit_response = client.deposit_buffer_token(
          "CRZY",          // token_slug
          100.0,           // amount
          trade_rates,     // trade_rates
          None,            // source_wallet (optional)
      ).await?;

      // Withdraw from buffer
      let withdraw_response = client.withdraw_buffer_token(
          "CRZY",  // token_slug
          50.0,    // amount
          None,    // source_wallet (optional)
      ).await?;

      println!("{} {}", deposit_response.data(), withdraw_response.data());
      Ok(())
  }
  ```

### When a write fails

A one-time key signs one molecule. The clients of one process share a record of every position they
signed at, and sign nothing else there, whatever happened to the molecule. The record lasts until the
process ends; changing the endpoint, identity or cell, or logging out, does not clear it.
`error.recovery_handle()` tells which molecule an error is about:

| Result | Meaning | What to do |
|---|---|---|
| `MoleculeNotSent` | signed, but not sent (for example, connection refused) | `client.resubmit(handle)` |
| `MoleculeRefused` | the validator refused the request (HTTP 400, 401, 403, 404, 413, 429) | `client.resubmit(handle)` |
| `UnknownOutcome` | it may be recorded, or an earlier molecule blocks this write; the message tells which | `client.resolve_outcome(handle)`, then `client.resubmit(handle)` if it is still unknown |
| `PositionUsed` | the validator reports a head that signed a decided molecule before; it is probably behind | try again later |
| a response with `success() == false` | the ledger rejected the molecule | write again; if the head has not moved, that fails, and `client.resubmit(response.recovery_handle())` helps if the reason was temporary |

`resubmit` sends the identical molecule and signs in first if needed. A write that fails without a
handle signed nothing.

What this does not cover:

- Other processes, and this one after a restart. Store the handle (as safely as a credential) and pass
  it to `resolve_outcome` or `resubmit` after a restart, and let one process write for an identity.
- Signatures you make yourself with `Molecule::sign` or the molecule builder, until you submit the
  molecule through a client. Do not sign a second one from the same source wallet.

## Advanced Usage: Working with Molecules

For more granular control, you can work directly with Molecules:

- Create a new Molecule:
  ```rust,no_run
  fn main() -> knishio_client::Result<()> {
      let source_wallet = knishio_client::Wallet::create(Some("secret"), None, "USER", None, None, None)?;
      use knishio_client::Molecule;

      let mut molecule = Molecule::with_params(
          Some("secret".to_string()),
          None,                    // bundle
          Some(source_wallet),     // source_wallet
          None,                    // remainder_wallet
          Some("cell_slug".to_string()),
          None                     // version
      );
      Ok(())
  }
  ```

- Create a custom Mutation:
  ```rust,no_run
  let molecule = knishio_client::Molecule::new();
  use knishio_client::mutation::MutationProposeMolecule;

  let mutation = MutationProposeMolecule::from_molecule(molecule);
  ```

- Sign and check a Molecule:
  ```rust,no_run
  fn main() -> knishio_client::Result<()> {
      let mut molecule = knishio_client::Molecule::new();
      molecule.sign(None, false, true)?;

      if molecule.check(None)? {
          println!("Molecule validation passed!");
      } else {
          println!("Molecule validation failed!");
      }
      Ok(())
  }
  ```

- Execute a custom Query or Mutation:
  ```rust,no_run
  async fn example(client: &mut knishio_client::KnishIOClient, mutation: knishio_client::mutation::MutationProposeMolecule) -> knishio_client::Result<()> {
      let response = client.execute_query(&mutation, None).await?;

      if response.success() {
          println!("Molecule executed successfully!");
      }
      Ok(())
  }
  ```

## The Hard Way: DIY Everything

This method involves individually building Atoms and Molecules, triggering the signature and validation processes, and communicating the resulting signed Molecule mutation or Query to a Knish.IO node via GraphQL.

1. Include the relevant structures in your application code:
    ```rust,no_run
    use knishio_client::{Molecule, Wallet, Atom};
    use knishio_client::crypto;
    use knishio_client::types::{Isotope, MetaItem};
    ```

2. Generate a 2048-symbol hexadecimal secret, either randomly, or via hashing login + password + salt, OAuth secret ID, biometric ID, or any other static value.

3. (optional) Initialize a signing wallet with:
   ```rust,no_run
   use knishio_client::Wallet;
   fn main() -> knishio_client::Result<()> {
       let wallet = Wallet::create(
           Some("secret"),
           None,              // bundle (optional)
           "USER",            // token
           None,              // position (optional)
           None,              // characters (optional)
           None,              // mlkem_parameter_set (optional, defaults to ML-KEM-1024)
       )?;
       Ok(())
   }
   ```

   **WARNING 1:** If ContinuID is enabled on the node, you will need to use a specific wallet, and therefore will first need to query the node to retrieve the `position` for that wallet.

   **WARNING 2:** The Knish.IO protocol mandates that all C and M transactions be signed with a `USER` token wallet.

4. Build your molecule with:
   ```rust,no_run
   use knishio_client::{Molecule, Wallet};
   fn main() -> knishio_client::Result<()> {
       let source_wallet = Wallet::create(Some("secret"), None, "USER", None, None, None)?;
       let mut molecule = Molecule::with_params(
           Some("secret".to_string()),
           None,                    // bundle (optional)
           Some(source_wallet),     // source_wallet (optional)
           None,                    // remainder_wallet (optional)
           Some("cell_slug".to_string()), // cell_slug (optional)
           None                     // version (optional)
       );
       Ok(())
   }
   ```

5. Either use one of the shortcut methods provided by the `Molecule` struct (which will build `Atom` instances for you), or create `Atom` instances yourself.

   DIY example:
    ```rust,no_run
    use knishio_client::{Atom, Isotope, MetaItem, Molecule, Wallet};
    fn main() -> knishio_client::Result<()> {
        let source_wallet = Wallet::create(Some("secret"), None, "USER", None, None, None)?;
        let new_wallet = Wallet::create(Some("secret"), None, "FOO", None, None, None)?;
        let mut molecule = Molecule::with_params(Some("secret".to_string()), None, Some(source_wallet.clone()), None, None, None);
        // This example records a new Wallet on the ledger

        // Define metadata for our new wallet
        let new_wallet_meta = vec![
            MetaItem::new("address", new_wallet.address.clone().unwrap_or_default()),
            MetaItem::new("token", new_wallet.token.clone()),
            MetaItem::new("bundle", new_wallet.bundle.clone().unwrap_or_default()),
            MetaItem::new("position", new_wallet.position.clone().unwrap_or_default()),
            MetaItem::new("batchId", new_wallet.batch_id.clone().unwrap_or_default()),
        ];

        // Build the C isotope atom, signed by the source wallet
        let mut wallet_creation_atom = Atom::new(
            source_wallet.position.clone().unwrap_or_default(),
            source_wallet.address.clone().unwrap_or_default(),
            Isotope::C,
            source_wallet.token.clone(),
        );
        wallet_creation_atom.meta_type = Some("wallet".to_string());
        wallet_creation_atom.meta_id = new_wallet.address.clone();
        wallet_creation_atom.meta = new_wallet_meta;
        wallet_creation_atom.index = Some(molecule.generate_index());

        // Add the atom to our molecule
        molecule.add_atom(wallet_creation_atom);

        // Adding a ContinuID / remainder atom
        molecule.add_continuid_atom()?;
        Ok(())
    }
    ```

   Molecule shortcut method example:
    ```rust,no_run
    use knishio_client::{MetaItem, Molecule};
    fn main() -> knishio_client::Result<()> {
        let mut molecule = Molecule::new();
        // This example commits metadata to some Meta Asset

        // Defining our metadata
        let metadata = vec![
            MetaItem::new("foo", "Foo"),
            MetaItem::new("bar", "Bar"),
        ];

        molecule.init_meta(
            metadata,
            "MyMetaType",
            "MetaId123",
            None  // policy (optional)
        )?;
        Ok(())
    }
    ```

6. Sign the molecule with the stored user secret:
    ```rust,no_run
    fn main() -> knishio_client::Result<()> {
        let mut molecule = knishio_client::Molecule::new();
        molecule.sign(None, false, true)?;
        Ok(())
    }
    ```

7. Make sure everything checks out by verifying the molecule:
    ```rust,no_run
    let molecule = knishio_client::Molecule::new();
    match molecule.check(None) {
        Ok(true) => {
            println!("Molecule validation passed!");
        }
        Ok(false) => {
            println!("Molecule validation failed!");
        }
        Err(e) => {
            eprintln!("Molecule check error: {:?}", e);
        }
    }
    ```

8. Broadcast the molecule to a Knish.IO node:
    ```rust,no_run
    async fn example(client: &mut knishio_client::KnishIOClient, molecule: knishio_client::Molecule) -> knishio_client::Result<()> {
        use knishio_client::mutation::MutationProposeMolecule;

        // Build our mutation object
        let mutation = MutationProposeMolecule::from_molecule(molecule);

        // Send the mutation to the node and get a response
        let response = client.execute_query(&mutation, None).await?;
        Ok(())
    }
    ```

9. Inspect the response...
    ```rust,no_run
    fn example(response: Box<dyn knishio_client::Response>) {
        // For basic queries, we look at the data property:
        println!("{}", response.data());

        // For mutations, check if the molecule was accepted by the ledger:
        println!("{}", if response.success() { "Success" } else { "Failed" });

        // We can also check the reason for rejection
        println!("{:?}", response.reason());

        // Some queries may also produce a payload, with additional data:
        println!("{:?}", response.payload());
    }
    ```

   Payloads are provided by responses to the following queries:
    1. `QueryBalance` and `QueryContinuId` -> returns a `Wallet` instance
    2. `QueryWalletList` -> returns a list of `Wallet` instances
    3. `MutationProposeMolecule`, `MutationRequestAuthorization`, `MutationCreateIdentifier`, `MutationLinkIdentifier`, `MutationClaimShadowWallet`, `MutationCreateToken`, `MutationRequestTokens`, and `MutationTransferTokens` -> returns molecule metadata

## Network Freshness

The GraphQL transport (reqwest) issues a fresh network request per query — there
is **no response caching** (the connection pool is TCP-level only) — so a
long-lived client never serves a stale read of ledger state. No fresh-read knob
(e.g. a request policy) is required.

## Secret storage

Master secrets are stored at rest in the cross-SDK AES-256-GCM envelope (PBKDF2-HMAC-SHA256 ×100000, camelCase metadata; frozen in `sdks/shared-test-results/cross-platform-test-vectors.json`). Every SDK decrypts every other SDK's envelope.

| Provider | `providerType` | Custody (`hardwareBacked`) | Where the key lives | Recovery passphrase |
|---|---|---|---|---|
| `MemorySecretStorageProvider` | `memory` | Software (`false`) | Process memory | Optional |
| `AesGcmSecretStorageProvider` | `aes-gcm` | Software (`false`) | Any `StorageBackend` (`MemoryStorageBackend`, `FileStorageBackend` [0o600]) | Optional |
| `OsKeychainSecretStorageProvider` | `os-keychain-aes-gcm` | Software (`false`) | OS login keychain ACL (feature `keyring`) | Optional |
| `Tpm2SecretStorageProvider` | `tpm2-aes-gcm` | Hardware (`true` when `TpmIdentity::Hardware`) | Hardware TPM 2.0 NVRAM (feature `tpm`) | Required when `Tpm2Policy` is set unless `allow_unrecoverable` |
| `SecureEnclaveSecretStorageProvider` | `secure-enclave-aes-gcm` | Hardware (`true`) | Apple Secure Enclave P-256 key via Data Protection Keychain (macOS, feature `secure-enclave`) | Required unless `allow_unrecoverable` |

`hardwareBacked` is derived by the provider from the platform, never accepted from the caller; software providers always report `false`. A hardware provider refuses to store without a recovery passphrase unless `allow_unrecoverable` is set — the recovery envelope (`knishio:recovery:<bundleHash>`, `providerType: "aes-gcm"`) is *software* custody whose strength is bounded by that passphrase: enforce passphrase entropy or keep it on a second device.

macOS note: `SecureEnclaveSecretStorageProvider` requires a process entitled with `keychain-access-groups` running inside an app bundle with an active Apple provisioning profile; unbundled CLI binaries fail closed safely (`errSecMissingEntitlement` / AMFI -413).

## Not implemented

These JavaScript SDK features have no Rust equivalent yet:

- `registerPeer` (P isotope: `MutationPeering`, `Molecule.initPeering`) and `appendRequest` (A isotope:
  `MutationAppendRequest`, `Molecule.initAppendRequest`).
- `queryMetaVerified`, `queryEmbeddingStatus` (`QueryEmbeddingStatus`) and `hasQueryField`.
- The `throughMolecule` path of `queryMeta` (`QueryMetaTypeViaMolecule`): `query_meta` queries through atoms
  or by meta type only.

These exist but do nothing:

- `KnishIOClient::cancel_query` and `cancel_all_queries`: no request registers anything to cancel, so an
  in-flight query always runs to completion.
- `StandardResponse::from_legacy_response` always returns a failure.

## Getting Help

Knish.IO is under active development, and our team is ready to assist with integration questions. The best way to seek help is to stop by our [Telegram Support Channel](https://t.me/wishknish). You can also [send us a contact request](https://knish.io/contact) via our website.
