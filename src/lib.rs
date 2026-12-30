//! KnishIO Rust SDK
//!
//! A comprehensive Rust implementation of the KnishIO SDK for post-blockchain
//! distributed ledger technology. This SDK provides complete compatibility with
//! the JavaScript reference implementation while leveraging Rust's performance
//! and memory safety.
//!
//! # Features
//!
//! - **Post-Quantum Cryptography**: ML-KEM key encapsulation, ML-DSA-87 signatures (library primitive) and WOTS+ one-time signatures
//! - **SHAKE256 Hashing**: Quantum-resistant cryptographic hashing
//! - **Molecular Transactions**: Atomic operations grouped into molecules
//! - **GraphQL Integration**: Seamless communication with KnishIO nodes
//! - **Wallet Management**: Deterministic wallet generation and management
//! - **Cross-Platform Compatibility**: 100% compatible with other SDK implementations
//!
//! # Quick Start
//!
//! ```rust
//! use knishio_client::{Wallet, Molecule};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Create a wallet
//!     let wallet = Wallet::create(
//!         Some("your-secret-here"),
//!         None,
//!         "KNISH",
//!         None,
//!         None,
//!         None,
//!     )?;
//!
//!     // Create and sign a molecule
//!     let mut molecule = Molecule::with_params(
//!         Some("your-secret-here".to_string()),
//!         None,
//!         Some(wallet),
//!         None,
//!         None,
//!         None,
//!     );
//!
//!     // ... build your transaction ...
//!
//!     Ok(())
//! }
//! ```

/// SDK Version constant
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// Compiles every Rust example in README.md as a doctest (`cargo test --doc`)
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

// Core modules
pub mod atom;
pub mod crypto;
pub mod error;
pub mod kcore;
pub mod mldsa;
pub mod molecule;
pub mod types;
pub mod wallet;

// GraphQL communication modules
pub mod graphql;
pub mod mutation;
pub mod query;
pub mod response;

// Client module
pub mod client;

// The loopback ledger of `tests/common` names this crate from outside
#[cfg(test)]
extern crate self as knishio_client;

// Additional modules
pub mod auth;
pub mod meta;
pub mod policy_meta;
pub mod recovery;
pub mod rules;
pub mod subscribe;
pub mod token_unit;
pub mod versions;

pub mod storage;
// Utility modules
pub mod utils;

// Validation modules
pub mod check_molecule;

// Re-exports for convenience
pub use atom::Atom;
pub use check_molecule::{CheckMolecule, IntegrityReport, MoleculeIntegrityResult};
pub use client::{builder::ClientBuilder, KnishIOClient, TransferRecipient};
pub use error::{KnishIOError, Result};
pub use molecule::{
    BufferDepositAtomParams, BufferWithdrawAtomParams, FusionAtomParams, IdentityAtomParams,
    MetaAtomParams, Molecule, StackableTransferParams, TokenRequestAtomParams,
    TypeSafeMoleculeBuilder, ValueAtomParams,
};
pub use policy_meta::PolicyMeta;
pub use token_unit::TokenUnit;
pub use types::{Isotope, MetaItem, OrderedMap, OrderedValue, PolicyMap};
pub use wallet::{MlKemParameterSet, OtsVersion, Wallet};

// Secret storage re-exports
#[cfg(feature = "keyring")]
pub use storage::OsKeychainSecretStorageProvider;
#[cfg(all(feature = "secure-enclave", target_os = "macos"))]
pub use storage::SecureEnclaveSecretStorageProvider;
pub use storage::{
    AesGcmSecretStorageProvider, EncryptedSecretPayload, FileStorageBackend,
    MemorySecretStorageProvider, MemoryStorageBackend, SecretStorageMetadata,
    SecretStorageProvider, StorageBackend, StorageOptions, RECOVERY_KEY_PREFIX,
};
#[cfg(feature = "tpm")]
pub use storage::{Tpm2Policy, Tpm2SecretStorageProvider, TpmIdentity};
// Rules system re-exports
pub use rules::{Callback, Condition, Rule};

// Version utilities re-exports
pub use versions::{AtomVersion, HashAtom, StructureUtils, Version4};

// GraphQL re-exports - Production-Ready Client
pub use graphql::{
    create_mutation_request, create_query_request, create_subscription_request, execute_with_retry,
    global_pool, ClientConfig, ConnectionPoolConfig, ConnectionState, ErrorLocation, GraphQLClient,
    GraphQLConnectionStats, GraphQLError, GraphQLRequest, GraphQLResponse, PoolStats,
    RetryCondition, RetryExecutor, RetryPolicy, RetryStrategy, SocketConfig, WebSocketManager,
    WebSocketReconnectConfig,
};
pub use mutation::{BaseMutation, Mutation};
pub use query::{BaseQuery, Query};
pub use recovery::{
    recovery_digest, LedgerStatus, MoleculeOutcome, RecoveryHandle, RefusedMolecule,
    UnknownOutcome, UnsentMolecule,
};
pub use response::{BaseResponse, Response};

/// Cryptographic operations module
///
/// Provides all cryptographic primitives used by the KnishIO SDK including
/// SHAKE256 hashing, secret generation, and bundle hash computation.
pub use crypto::{generate_batch_id, generate_bundle_hash, generate_secret, shake256};

/// Molecule transaction builder utilities
///
/// Helper functions for constructing common molecular transaction patterns.
pub mod builders {
    pub use crate::atom::{Atom, AtomCreateParams};
    pub use crate::molecule::Molecule;
    pub use crate::types::{Isotope, MetaItem};
}

/// Utilities for cross-SDK compatibility testing
///
/// Functions and types used for validation and compatibility testing
/// across different SDK implementations.
pub mod validation {
    pub use crate::atom::Atom;
    pub use crate::crypto::{generate_secret, shake256};
    pub use crate::error::{KnishIOError, Result};
    pub use crate::molecule::Molecule;
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    #[test]
    fn test_sdk_version() {
        assert!(!VERSION.is_empty());
        // Version should follow semantic versioning
        assert!(VERSION.contains('.'));
    }

    #[test]
    fn test_basic_workflow() {
        // Test that we can create basic SDK objects
        let wallet = Wallet::create(Some("test-secret-12345"), None, "TEST", None, None, None);

        assert!(wallet.is_ok());

        let wallet = wallet.unwrap();
        assert_eq!(wallet.token, "TEST");
        assert!(wallet.bundle.is_some());
        assert!(wallet.address.is_some());
    }

    #[test]
    fn test_molecular_transaction() {
        // Test that we can create a basic molecule
        let wallet =
            Wallet::create(Some("test-secret-12345"), None, "TEST", None, None, None).unwrap();

        let molecule = Molecule::with_params(
            Some("test-secret-12345".to_string()),
            None,
            Some(wallet),
            None,
            None,
            None,
        );

        assert_eq!(molecule.atoms.len(), 0);
        assert!(molecule.molecular_hash.is_none());
        assert!(molecule.secret.is_some());
    }

    #[test]
    fn test_cryptographic_operations() {
        // Test SHAKE256 hashing
        let hash = shake256("test", 256);
        assert_eq!(hash.len(), 64); // 256 bits = 64 hex characters

        // Test secret generation
        let secret = generate_secret("test-seed");
        assert_eq!(secret.len(), 2048); // Should be 2048 characters

        // Test batch ID generation
        let batch_id = generate_batch_id();
        assert_eq!(batch_id.len(), 64); // Should be 64 hex characters
    }

    #[test]
    fn test_atom_creation() {
        let atom = Atom::new("W1", "test-address", Isotope::V, "TEST");

        assert_eq!(atom.position, "W1");
        assert_eq!(atom.wallet_address, "test-address");
        assert_eq!(atom.isotope, Isotope::V);
        assert_eq!(atom.token, "TEST");
        assert!(atom.value.is_none());
        assert!(atom.ots_fragment.is_none());
    }

    #[test]
    fn test_client_creation() {
        let client = KnishIOClient::new(
            "http://localhost:8080",
            None,
            None,
            None,
            Some(3),
            Some(false),
        );

        assert_eq!(client.get_server_sdk_version(), 3);
        assert!(!client.has_secret());
        assert!(!client.has_bundle());
    }
}
