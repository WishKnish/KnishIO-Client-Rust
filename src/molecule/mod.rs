//! Molecule module for KnishIO SDK
//!
//! This module provides the Molecule struct and related functionality for creating
//! molecular transactions. The implementation maintains 100% compatibility with
//! the JavaScript SDK, particularly the critical one-time signature algorithm.

pub mod builder;

use crate::atom::{Atom, AtomCreateParams, WalletInfo};
use crate::crypto::{generate_bundle_hash, shake256};
use crate::error::{KnishIOError, Result};
use crate::meta::AtomMeta;
use crate::token_unit::TokenUnit;
use crate::types::{Isotope, MetaItem, OrderedMap, OrderedValue};
use crate::wallet::{OtsVersion, Wallet};
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// Re-export the type-safe builder for convenience
pub use builder::{
    BufferDepositAtomParams, BufferWithdrawAtomParams, FusionAtomParams, IdentityAtomParams,
    MetaAtomParams, StackableTransferParams, TokenRequestAtomParams, TypeSafeMoleculeBuilder,
    ValueAtomParams,
};

/// The all-zeros bundle a burn credits (validator `v_isotope::ZERO_BUNDLE`, JS `burnToken`).
const ZERO_BUNDLE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// A `tokenUnits` meta value: the compact triples `[[id, name, metas], …]` (JS `TokenUnit.toData`
/// under `JSON.stringify`, metas in JS key order), the form every unit operation sends.
pub(crate) fn token_units_json(units: &[TokenUnit]) -> Result<String> {
    let triples: Vec<Vec<OrderedValue>> = units.iter().map(TokenUnit::to_data).collect();
    Ok(serde_json::to_string(&triples)?)
}

/// A V/B/F atom's `tokenUnits` meta: the compact triples `[[id, name, metas], …]` (JS
/// `setAtomWallet` / `JSON.stringify`), or no meta at all for an empty unit list.
fn token_units_meta(units: &[TokenUnit]) -> Result<Option<Vec<MetaItem>>> {
    if units.is_empty() {
        return Ok(None);
    }
    Ok(Some(vec![MetaItem::new(
        "tokenUnits",
        token_units_json(units)?,
    )]))
}

/// The meta JS `Atom.create({ wallet })` gives an atom: the wallet's atom metas
/// (`AtomMeta::set_atom_wallet`).
fn wallet_meta(wallet: &Wallet) -> Vec<MetaItem> {
    let mut meta = AtomMeta::new(None);
    meta.set_atom_wallet(wallet);
    meta.meta
}

/// A builder's policy argument, given as JSON text in document order; `None` is JS's default `{}`.
fn parse_policy(policy: Option<&str>) -> Result<OrderedValue> {
    match policy {
        Some(text) => Ok(serde_json::from_str(text)?),
        None => Ok(OrderedValue::Object(OrderedMap::new())),
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only stub of a broken builder: when set, `add_continuid_atom` adds no I atom.
    pub(crate) static DROP_CONTINUID_ATOM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Helper function to chunk a string into pieces of specified size
/// Equivalent to JavaScript's chunkSubstr function
fn chunk_string(s: &str, chunk_size: usize) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut chars = s.chars();

    loop {
        let chunk: String = chars.by_ref().take(chunk_size).collect();
        if chunk.is_empty() {
            break;
        }
        chunks.push(chunk);
    }

    chunks
}

/// Represents a molecular transaction containing multiple atomic operations
///
/// Molecules are the fundamental units of transaction on the KnishIO distributed ledger,
/// containing one or more atoms that represent individual operations. This implementation
/// ensures exact compatibility with the JavaScript SDK, especially for cryptographic operations.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Molecule {
    /// Molecular hash computed from atoms
    pub molecular_hash: Option<String>,

    /// Bundle hash - 64-character hexadecimal user identifier
    pub bundle: Option<String>,

    /// Creation timestamp
    pub created_at: String,

    /// Status of the molecule
    pub status: Option<String>,

    /// Cell slug for sharding (optional)
    pub cell_slug: Option<String>,

    /// Original cell slug (optional)
    pub cell_slug_origin: Option<String>,

    /// Version identifier (optional)
    pub version: Option<String>,

    /// Atoms contained in this molecule
    pub atoms: Vec<Atom>,

    /// Secret for cryptographic operations (not serialized)
    #[serde(skip)]
    pub secret: Option<String>,

    /// Source wallet for this transaction (needed for cross-SDK validation)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "sourceWallet")]
    pub source_wallet: Option<Wallet>,

    /// Remainder wallet for change (needed for cross-SDK validation)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "remainderWallet")]
    pub remainder_wallet: Option<Wallet>,

    /// Parent molecule hashes for DAG structure (1-8 parents, empty for genesis)
    #[serde(default)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parent_hashes: Vec<String>,

    /// Explicit ContinuID position override for non-USER source wallets (JS SDK compat).
    /// When source wallet is a TOKEN wallet (value-transfers), this stores the current
    /// USER ContinuID head position for the I-atom's previousPosition metadata.
    #[serde(skip)]
    pub continuid_position: Option<String>,

    /// Lowest OTS version for the wallets this molecule creates for its signer (remainder,
    /// ContinuID, buffer); see `successor_ots_version`. Not serialized.
    #[serde(skip)]
    pub min_ots_version: OtsVersion,
}

/// Debug impl that redacts the signing secret (like `Wallet`'s)
impl std::fmt::Debug for Molecule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Molecule")
            .field("molecular_hash", &self.molecular_hash)
            .field("bundle", &self.bundle)
            .field("created_at", &self.created_at)
            .field("status", &self.status)
            .field("cell_slug", &self.cell_slug)
            .field("cell_slug_origin", &self.cell_slug_origin)
            .field("version", &self.version)
            .field("atoms", &self.atoms)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("source_wallet", &self.source_wallet)
            .field("remainder_wallet", &self.remainder_wallet)
            .field("parent_hashes", &self.parent_hashes)
            .field("continuid_position", &self.continuid_position)
            .field("min_ots_version", &self.min_ots_version)
            .finish()
    }
}

impl Molecule {
    /// Create a new empty Molecule instance
    pub fn new() -> Self {
        let timestamp = Self::generate_timestamp();

        Molecule {
            molecular_hash: None,
            bundle: None,
            created_at: timestamp,
            status: None,
            cell_slug: None,
            cell_slug_origin: None,
            version: None,
            atoms: Vec::new(),
            secret: None,
            source_wallet: None,
            remainder_wallet: None,
            parent_hashes: Vec::new(),
            continuid_position: None,
            min_ots_version: OtsVersion::V1,
        }
    }

    /// OTS version this molecule signs with: its source wallet's (docs/OTS_V2_SPECIFICATION.md),
    /// or V1 without a source wallet.
    pub fn signing_ots_version(&self) -> OtsVersion {
        self.source_wallet
            .as_ref()
            .map_or(OtsVersion::V1, |w| w.ots_version)
    }

    /// OTS version of the wallets this molecule creates for its signer (remainder, ContinuID,
    /// buffer): the higher of the signing version and `min_ots_version`.
    pub fn successor_ots_version(&self) -> OtsVersion {
        self.signing_ots_version().at_least(self.min_ots_version)
    }

    /// Generate timestamp for molecule creation
    /// Use environment variable for deterministic testing
    fn generate_timestamp() -> String {
        if let Ok(fixed_time) = std::env::var("KNISHIO_FIXED_TIMESTAMP") {
            fixed_time
        } else {
            // JavaScript: String(+new Date()) - milliseconds since epoch
            chrono::Utc::now().timestamp_millis().to_string()
        }
    }

    /// Create a new Molecule instance with parameters
    /// # Arguments
    /// * `secret` - 2048-character biometric hash (optional)
    /// * `bundle` - 64-character hexadecimal user identifier (optional)
    /// * `source_wallet` - Source wallet for transactions (optional)
    /// * `remainder_wallet` - Remainder wallet for change (optional)
    /// * `cell_slug` - Cell slug for sharding (optional)
    /// * `version` - Version identifier (optional)
    pub fn with_params(
        secret: Option<String>,
        bundle: Option<String>,
        source_wallet: Option<Wallet>,
        remainder_wallet: Option<Wallet>,
        cell_slug: Option<String>,
        version: Option<String>,
    ) -> Self {
        Self::with_params_and_min_ots_version(
            secret,
            bundle,
            source_wallet,
            remainder_wallet,
            cell_slug,
            version,
            OtsVersion::V1,
        )
    }

    /// `with_params`, with the lowest OTS version for the wallets the molecule creates for its
    /// signer (`min_ots_version`; see `successor_ots_version`)
    pub fn with_params_and_min_ots_version(
        secret: Option<String>,
        bundle: Option<String>,
        source_wallet: Option<Wallet>,
        remainder_wallet: Option<Wallet>,
        cell_slug: Option<String>,
        version: Option<String>,
        min_ots_version: OtsVersion,
    ) -> Self {
        let timestamp = Self::generate_timestamp();

        let mut molecule = Molecule {
            molecular_hash: None,
            bundle,
            created_at: timestamp,
            status: None,
            cell_slug: cell_slug.clone(),
            cell_slug_origin: cell_slug,
            version,
            atoms: Vec::new(),
            secret,
            source_wallet,
            remainder_wallet,
            parent_hashes: Vec::new(),
            continuid_position: None,
            min_ots_version,
        };

        // Create remainder wallet if source wallet provided but no remainder wallet
        // (JS createRemainder: a fresh position of the source token carrying its batch id).
        if molecule.remainder_wallet.is_none() {
            if let (Some(source), Some(secret_str)) = (&molecule.source_wallet, &molecule.secret) {
                molecule.remainder_wallet = source
                    .create_remainder_with_min_ots_version(secret_str, molecule.min_ots_version)
                    .ok();
            }
        }
        molecule
    }

    /// Convert JSON string to Molecule object (matches JS Molecule.jsonToObject)
    /// # Arguments
    /// * `json` - JSON string representation of a Molecule
    /// Result containing the deserialized Molecule or an error
    pub fn json_to_object(json: &str) -> Result<Molecule> {
        let mut molecule: Molecule = serde_json::from_str(json)?;

        if molecule.atoms.is_empty() {
            return Err(KnishIOError::AtomsMissing);
        }

        // Validate required atom properties
        for atom in &molecule.atoms {
            if atom.isotope != Isotope::R
                && (atom.position.is_empty() || atom.wallet_address.is_empty())
            {
                return Err(KnishIOError::AtomsMissing);
            }
        }

        // Sort atoms by index
        molecule.atoms = Atom::sort_atoms(&molecule.atoms);

        Ok(molecule)
    }

    /// Convert molecular hash to base-17 enumerated form
    /// Maps hex characters to integer values:
    /// 0=-8, 1=-7, 2=-6, 3=-5, 4=-4, 5=-3, 6=-2, 7=-1, 8=0, 9=1, a=2, b=3, c=4, d=5, e=6, f=7, g=8
    /// # Arguments
    /// * `hash` - Hexadecimal hash string
    /// Vector of mapped integer values
    pub fn enumerate(hash: &str) -> Vec<i8> {
        let mapped: HashMap<char, i8> = [
            ('0', -8),
            ('1', -7),
            ('2', -6),
            ('3', -5),
            ('4', -4),
            ('5', -3),
            ('6', -2),
            ('7', -1),
            ('8', 0),
            ('9', 1),
            ('a', 2),
            ('b', 3),
            ('c', 4),
            ('d', 5),
            ('e', 6),
            ('f', 7),
            ('g', 8),
        ]
        .iter()
        .cloned()
        .collect();

        hash.to_lowercase()
            .chars()
            .filter_map(|c| mapped.get(&c).copied())
            .collect()
    }

    /// Normalize enumerated hash to ensure sum equals zero
    /// This ensures exactly 50% of the WOTS+ key is leaked with each usage,
    /// ensuring predictable key safety.
    /// # Arguments
    /// * `mapped_hash_array` - Enumerated hash values
    /// Normalized array where sum equals zero
    pub fn normalize(mut mapped_hash_array: Vec<i8>) -> Vec<i8> {
        let mut total: i32 = mapped_hash_array.iter().map(|&x| x as i32).sum();
        let total_condition = total < 0;

        while total != 0 {
            for value in mapped_hash_array.iter_mut() {
                let condition = if total_condition {
                    *value < 8
                } else {
                    *value > -8
                };

                if condition {
                    if total_condition {
                        *value += 1;
                        total += 1;
                    } else {
                        *value -= 1;
                        total -= 1;
                    }

                    if total == 0 {
                        break;
                    }
                }
            }
        }

        mapped_hash_array
    }

    /// Filter atoms by isotope type(s)
    /// # Arguments
    /// * `isotopes` - Single isotope or vector of isotopes to filter by
    /// * `atoms` - Vector of atoms to filter
    /// Filtered vector of atoms
    pub fn isotope_filter(isotopes: &[Isotope], atoms: &[Atom]) -> Vec<Atom> {
        atoms
            .iter()
            .filter(|atom| isotopes.contains(&atom.isotope))
            .cloned()
            .collect()
    }

    /// Generate next atomic index for this molecule
    /// Next available index
    pub fn generate_next_atom_index(atoms: &[Atom]) -> u32 {
        atoms.len() as u32
    }

    /// Add an atom to this molecule
    /// # Arguments
    /// * `atom` - Atom to add to the molecule
    pub fn add_atom(&mut self, mut atom: Atom) {
        // Reset molecular hash when atoms change
        self.molecular_hash = None;

        // Set atom's index and version
        atom.index = Some(self.generate_index());
        if let Some(ref version) = self.version {
            atom.version = Some(version.clone());
        }

        // Add atom to collection
        self.atoms.push(atom);
    }

    /// Add a ContinuID atom for identity continuity
    ///
    /// Creates an I-isotope atom from the remainder wallet, including:
    /// - `previousPosition`: the source wallet's position (enables validator chain integrity checks)
    /// - `pubkey`: remainder wallet's public key (if available)
    /// - `characters`: remainder wallet's character encoding (if available)
    pub fn add_continuid_atom(&mut self) -> Result<()> {
        #[cfg(test)]
        if DROP_CONTINUID_ATOM.with(std::cell::Cell::get) {
            return Ok(());
        }

        // JS SDK pattern: If remainder wallet is not USER token, create a new USER remainder wallet.
        // ContinuID I-atoms MUST always use "USER" token.
        if self
            .remainder_wallet
            .as_ref()
            .map_or(true, |w| w.token != "USER")
        {
            if let Some(ref secret) = self.secret {
                let user_wallet = Wallet::create_with_ots_version(
                    Some(secret),
                    self.bundle.as_deref(),
                    "USER",
                    None,
                    None,
                    self.source_wallet.as_ref().map(|w| w.mlkem_parameter_set),
                    self.successor_ots_version(),
                )
                .ok();
                if user_wallet.is_some() {
                    self.remainder_wallet = user_wallet;
                }
            }
        }

        if let Some(ref remainder_wallet) = self.remainder_wallet {
            let mut meta_items = Vec::new();

            // previousPosition: the current USER ContinuID position being consumed.
            // For non-USER source wallets (value-transfers), use the explicit
            // continuid_position (JS SDK compat) instead of the TOKEN wallet position.
            if let Some(ref cid_pos) = self.continuid_position {
                meta_items.push(MetaItem::new("previousPosition", cid_pos.as_str()));
            } else if let Some(ref source) = self.source_wallet {
                if let Some(ref pos) = source.position {
                    meta_items.push(MetaItem::new("previousPosition", pos.as_str()));
                }
            }

            // pubkey: remainder wallet's public key for chain verification
            if let Some(ref pk) = remainder_wallet.pubkey {
                meta_items.push(MetaItem::new("pubkey", pk.as_str()));
            }

            // characters: encoding format
            if let Some(ref chars) = remainder_wallet.characters {
                meta_items.push(MetaItem::new("characters", chars.as_str()));
            }

            let params = AtomCreateParams {
                isotope: Isotope::I,
                wallet_info: Some(WalletInfo {
                    position: remainder_wallet.position.clone().unwrap_or_default(),
                    address: remainder_wallet.address.clone().unwrap_or_default(),
                    token: remainder_wallet.token.clone(),
                    batch_id: remainder_wallet.batch_id.clone(),
                }),
                meta_type: Some("walletBundle".to_string()),
                meta_id: remainder_wallet.bundle.clone(),
                meta: if meta_items.is_empty() {
                    None
                } else {
                    Some(meta_items)
                },
                ..Default::default()
            };

            let atom = Atom::create(params);
            self.add_atom(atom);
        }

        Ok(())
    }

    /// Sign the molecule with one-time signature
    /// # Arguments
    /// * `bundle` - Bundle hash for non-anonymous signing
    /// * `anonymous` - Whether to sign anonymously
    /// * `compressed` - Whether to compress signature with Base64
    /// Result containing the last position or an error
    pub fn sign(
        &mut self,
        bundle: Option<String>,
        anonymous: bool,
        compressed: bool,
    ) -> Result<Option<String>> {
        // Check if we have atoms
        if self.atoms.is_empty() {
            return Err(KnishIOError::AtomsMissing);
        }

        // Derive the user's bundle
        if !anonymous && self.bundle.is_none() {
            if let Some(bundle_hash) = bundle {
                self.bundle = Some(bundle_hash);
            } else if let Some(ref secret) = self.secret {
                self.bundle = Some(generate_bundle_hash(secret));
            }
        }

        // Hash atoms to get molecular hash (use base17 as default like JS)
        self.molecular_hash = Some(Atom::hash_atoms(&self.atoms, "base17")?);

        // Get signing atom (first atom)
        let signing_atom = &self.atoms[0];

        // Get signing position
        let signing_position = signing_atom.position.clone();

        if signing_position.is_empty() {
            return Err(KnishIOError::SignatureMalformed);
        }

        // Generate the private signing key for this molecule
        if let Some(ref secret) = self.secret {
            let key = self.signing_ots_version().derive_key(
                secret,
                &signing_atom.token,
                &signing_atom.position,
            );

            // Convert molecular hash to numeric notation and normalize
            let normalized_hash = self.normalized_hash()?;

            // Build one-time signature: kcore advances every chain in one call (8 - n times each);
            // on None the SDK loop below runs unchanged.
            let kcore_signature = crate::kcore::chains_hex_signed(
                &key,
                normalized_hash
                    .iter()
                    .take(key.len() / 128)
                    .map(|&n| 8 - i32::from(n)),
            );
            let mut signature_fragments = if let Some(signature) = kcore_signature {
                signature
            } else {
                // Subdivide key into segments of 128 characters: 16 (OTS v1) or 64 (OTS v2)
                let key_chunks = chunk_string(&key, 128);
                let mut signature_fragments = String::new();

                for (index, chunk) in key_chunks.iter().enumerate() {
                    if index >= normalized_hash.len() {
                        break;
                    }

                    let mut working_chunk = chunk.clone();
                    // Calculate iterations: 8 - value where value is -8 to 8
                    // This gives us 0 to 16 iterations
                    let iterations = (8 - normalized_hash[index] as i32) as usize;

                    for _ in 0..iterations {
                        working_chunk = shake256(&working_chunk, 512);
                    }

                    signature_fragments.push_str(&working_chunk);
                }
                signature_fragments
            };

            // Compress signature if requested (hex to base64)
            if compressed {
                // Convert hex string to bytes, then encode as base64
                let bytes = hex::decode(&signature_fragments)
                    .map_err(|_| KnishIOError::SignatureMalformed)?;
                signature_fragments = general_purpose::STANDARD.encode(bytes);
            }

            // Chunk signature across multiple atoms (string-based chunking)
            let chunk_size =
                (signature_fragments.len() as f64 / self.atoms.len() as f64).ceil() as usize;
            let chunked_signature = chunk_string(&signature_fragments, chunk_size);

            let mut last_position: Option<String> = None;

            // Assign signature fragments to atoms
            for (chunk_count, chunk) in chunked_signature.iter().enumerate() {
                if chunk_count < self.atoms.len() {
                    self.atoms[chunk_count].ots_fragment = Some(chunk.clone());
                    last_position = Some(self.atoms[chunk_count].position.clone());
                }
            }

            #[cfg(test)]
            signatures::record(self);

            Ok(last_position)
        } else {
            Err(KnishIOError::SignatureMalformed)
        }
    }

    /// Sign the molecule with default parameters (non-anonymous, compressed).
    ///
    /// Convenience method equivalent to `molecule.sign(None, false, true)`,
    /// matching the JS SDK pattern of `molecule.sign({})`.
    pub fn sign_default(&mut self) -> Result<Option<String>> {
        self.sign(None, false, true)
    }

    /// Check everything that does not need the signature, then sign (compressed) and check again.
    /// Invalid input so fails before it spends the one-time key, and a key that signed another
    /// molecule in this process is not used again.
    ///
    /// * `spends_source` - Whether the source wallet's balance is part of the check
    pub(crate) fn sign_checked(
        &mut self,
        bundle: Option<String>,
        spends_source: bool,
    ) -> Result<()> {
        use crate::check_molecule::CheckMolecule;

        if self.atoms.is_empty() {
            return Err(KnishIOError::AtomsMissing);
        }
        self.molecular_hash = Some(Atom::hash_atoms(&self.atoms, "base17")?);
        let sender = self.source_wallet.clone().filter(|_| spends_source);
        if let Err(error) =
            CheckMolecule::new(self).and_then(|check| check.verify_payload(sender.as_ref()))
        {
            self.molecular_hash = None;
            return Err(error);
        }
        let Some(secret) = self.secret.as_deref() else {
            return Err(KnishIOError::MissingSecret);
        };
        let signer = generate_bundle_hash(secret);
        let position = self.atoms[0].position.clone();
        let hash = self.molecular_hash.clone().unwrap_or_default();
        crate::recovery::sign_once(&signer, &position, &hash, || self.sign(bundle, false, true))?;
        self.check(sender.as_ref())?;
        Ok(())
    }

    /// Get normalized hash for signing
    /// Normalized hash array for one-time signature
    pub fn normalized_hash(&self) -> Result<Vec<i8>> {
        if let Some(ref hash) = self.molecular_hash {
            let enumerated = Self::enumerate(hash);
            Ok(Self::normalize(enumerated))
        } else {
            Err(KnishIOError::MolecularHashMissing)
        }
    }

    /// Comprehensive molecule validation
    /// Uses CheckMolecule class for thorough validation including signature verification,
    /// balance checking, isotope validation, and policy compliance.
    /// # Arguments
    /// * `sender_wallet` - Optional sender wallet for balance validation
    /// True if all validations pass, error otherwise
    pub fn check(&self, sender_wallet: Option<&Wallet>) -> Result<bool> {
        use crate::check_molecule::CheckMolecule;

        let check_molecule = CheckMolecule::new(self)?;
        check_molecule.verify(sender_wallet)
    }

    /// Generate next atomic index for this molecule
    pub fn generate_index(&self) -> u32 {
        Self::generate_next_atom_index(&self.atoms)
    }

    /// Get atoms filtered by isotope type(s)
    pub fn get_isotopes(&self, isotopes: &[Isotope]) -> Vec<Atom> {
        Self::isotope_filter(isotopes, &self.atoms)
    }

    /// Initialize value transfer molecule
    /// # Arguments
    /// * `recipient_wallet` - Wallet to receive tokens
    /// * `amount` - Amount to transfer
    pub fn init_value(&mut self, recipient_wallet: &Wallet, amount: f64) -> Result<()> {
        // Extract needed values before making mutable borrows (i128 for precision)
        let amount_i128 = amount as i128;

        // Stackable transfer: carry each wallet's tokenUnits in the V-atom meta (via set_atom_wallet,
        // mirroring JS / the cycle-67 burn fix). Gated on token_units non-empty → a fungible transfer
        // emits NO meta, so the frozen simpleTransfer/complexTransfer parity hashes are unchanged.
        // The client's split_units(units, remainder, Some(recipient)) sets: source.token_units = SENT,
        // recipient.token_units = SENT, remainder.token_units = KEPT — each atom carries its own.
        let units_meta = |w: &Wallet| -> Option<Vec<MetaItem>> {
            if w.token_units.is_empty() {
                None
            } else {
                let mut am = AtomMeta::new(None);
                am.set_atom_wallet(w);
                Some(am.meta)
            }
        };
        let (
            source_balance_i128,
            source_wallet_info,
            remainder_wallet_info,
            source_units_meta,
            remainder_units_meta,
        ) = {
            if let Some(ref source_wallet) = self.source_wallet {
                let bal = source_wallet.balance_as_i128();
                if bal - amount_i128 < 0 {
                    return Err(KnishIOError::BalanceInsufficient);
                }

                let source_info = WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                };
                let source_units_meta = units_meta(source_wallet);

                let remainder_info =
                    self.remainder_wallet
                        .as_ref()
                        .map(|remainder_wallet| WalletInfo {
                            position: remainder_wallet.position.clone().unwrap_or_default(),
                            address: remainder_wallet.address.clone().unwrap_or_default(),
                            token: remainder_wallet.token.clone(),
                            batch_id: remainder_wallet.batch_id.clone(),
                        });
                let remainder_units_meta = self.remainder_wallet.as_ref().and_then(units_meta);

                (
                    bal,
                    Some(source_info),
                    remainder_info,
                    source_units_meta,
                    remainder_units_meta,
                )
            } else {
                return Ok(());
            }
        };

        // Now we can safely make mutable borrows
        if let Some(source_info) = source_wallet_info {
            // Remove FULL BALANCE from source (JavaScript UTXO pattern)
            let source_params = AtomCreateParams {
                isotope: Isotope::V,
                wallet_info: Some(source_info),
                value: None,             // Set below with String precision
                meta: source_units_meta, // tokenUnits (SENT units) for a stackable transfer; None for fungible
                ..Default::default()
            };
            let mut source_atom = Atom::create(source_params);
            source_atom.value = Some((-source_balance_i128).to_string());
            self.add_atom(source_atom);

            // Add tokens to recipient
            let recipient_params = AtomCreateParams {
                isotope: Isotope::V,
                wallet_info: Some(WalletInfo {
                    position: recipient_wallet.position.clone().unwrap_or_default(),
                    address: recipient_wallet.address.clone().unwrap_or_default(),
                    token: recipient_wallet.token.clone(),
                    batch_id: recipient_wallet.batch_id.clone(),
                }),
                value: Some(amount),
                meta_type: Some("walletBundle".to_string()),
                meta_id: recipient_wallet.bundle.clone(),
                meta: units_meta(recipient_wallet), // tokenUnits (SENT units) for a stackable transfer; None for fungible
                ..Default::default()
            };
            self.add_atom(Atom::create(recipient_params));

            // Add remainder atom
            if let Some(remainder_info) = remainder_wallet_info {
                let remainder_params = AtomCreateParams {
                    isotope: Isotope::V,
                    wallet_info: Some(remainder_info),
                    value: None, // Set below with String precision
                    meta_type: Some("walletBundle".to_string()),
                    meta_id: self
                        .remainder_wallet
                        .as_ref()
                        .and_then(|w| w.bundle.clone()),
                    meta: remainder_units_meta, // tokenUnits (KEPT units) for a stackable transfer; None for fungible
                    ..Default::default()
                };
                let mut remainder_atom = Atom::create(remainder_params);
                remainder_atom.value = Some((source_balance_i128 - amount_i128).to_string());
                self.add_atom(remainder_atom);
            }
        }

        Ok(())
    }

    /// Multi-recipient value transfer (WP line 544: one molecule funds N recipients).
    ///
    /// Builds 1 source atom (full-balance debit, carrying the SENT union of all units) + one atom
    /// per recipient (its amount + its own units, walletBundle-bonded) + 1 remainder atom (the KEPT
    /// change). Conservation: -balance + Σ amounts + (balance - Σ amounts) == 0. Per-unit routing is
    /// layered by Wallet::split_units_multi(...) BEFORE this — it sets the source's token_units to
    /// the union, each recipient's to its subset, and the remainder's to the kept units. The
    /// single-recipient init_value() is the N=1 special case; both share the units_meta gating
    /// (a fungible transfer emits no meta, so the frozen parity hashes are unchanged).
    ///
    /// # Arguments
    /// * `recipient_wallets` - Wallets to receive tokens
    /// * `amounts` - Amount per recipient (parallel to recipient_wallets)
    pub fn init_values(&mut self, recipient_wallets: &[Wallet], amounts: &[f64]) -> Result<()> {
        let total: f64 = amounts.iter().sum();
        let total_i128 = total as i128;

        let units_meta = |w: &Wallet| -> Option<Vec<MetaItem>> {
            if w.token_units.is_empty() {
                None
            } else {
                let mut am = AtomMeta::new(None);
                am.set_atom_wallet(w);
                Some(am.meta)
            }
        };

        let (
            source_balance_i128,
            source_wallet_info,
            remainder_wallet_info,
            source_units_meta,
            remainder_units_meta,
        ) = {
            if let Some(ref source_wallet) = self.source_wallet {
                let bal = source_wallet.balance_as_i128();
                if bal - total_i128 < 0 {
                    return Err(KnishIOError::BalanceInsufficient);
                }

                let source_info = WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                };
                let source_units_meta = units_meta(source_wallet);

                let remainder_info =
                    self.remainder_wallet
                        .as_ref()
                        .map(|remainder_wallet| WalletInfo {
                            position: remainder_wallet.position.clone().unwrap_or_default(),
                            address: remainder_wallet.address.clone().unwrap_or_default(),
                            token: remainder_wallet.token.clone(),
                            batch_id: remainder_wallet.batch_id.clone(),
                        });
                let remainder_units_meta = self.remainder_wallet.as_ref().and_then(units_meta);

                (
                    bal,
                    Some(source_info),
                    remainder_info,
                    source_units_meta,
                    remainder_units_meta,
                )
            } else {
                return Ok(());
            }
        };

        if let Some(source_info) = source_wallet_info {
            // Source: debit the FULL balance (UTXO); carries the SENT union of all units
            let source_params = AtomCreateParams {
                isotope: Isotope::V,
                wallet_info: Some(source_info),
                value: None,             // Set below with String precision
                meta: source_units_meta, // tokenUnits (SENT union) for a stackable transfer; None for fungible
                ..Default::default()
            };
            let mut source_atom = Atom::create(source_params);
            source_atom.value = Some((-source_balance_i128).to_string());
            self.add_atom(source_atom);

            // One atom per recipient: its amount + its own units, bonded to the recipient bundle
            for (recipient_wallet, amount) in recipient_wallets.iter().zip(amounts.iter()) {
                let recipient_params = AtomCreateParams {
                    isotope: Isotope::V,
                    wallet_info: Some(WalletInfo {
                        position: recipient_wallet.position.clone().unwrap_or_default(),
                        address: recipient_wallet.address.clone().unwrap_or_default(),
                        token: recipient_wallet.token.clone(),
                        batch_id: recipient_wallet.batch_id.clone(),
                    }),
                    value: Some(*amount),
                    meta_type: Some("walletBundle".to_string()),
                    meta_id: recipient_wallet.bundle.clone(),
                    meta: units_meta(recipient_wallet), // tokenUnits (this recipient's subset); None for fungible
                    ..Default::default()
                };
                self.add_atom(Atom::create(recipient_params));
            }

            // Remainder: the change back to the sender; carries the KEPT units
            if let Some(remainder_info) = remainder_wallet_info {
                let remainder_params = AtomCreateParams {
                    isotope: Isotope::V,
                    wallet_info: Some(remainder_info),
                    value: None, // Set below with String precision
                    meta_type: Some("walletBundle".to_string()),
                    meta_id: self
                        .remainder_wallet
                        .as_ref()
                        .and_then(|w| w.bundle.clone()),
                    meta: remainder_units_meta, // tokenUnits (KEPT units); None for fungible
                    ..Default::default()
                };
                let mut remainder_atom = Atom::create(remainder_params);
                remainder_atom.value = Some((source_balance_i128 - total_i128).to_string());
                self.add_atom(remainder_atom);
            }
        }

        Ok(())
    }

    /// Initialize token creation molecule
    /// # Arguments
    /// * `recipient_wallet` - Wallet to receive new tokens
    /// * `amount` - Amount of tokens to create
    /// * `meta` - Token metadata
    pub fn init_token_creation(
        &mut self,
        recipient_wallet: &Wallet,
        amount: f64,
        meta: Vec<MetaItem>,
    ) -> Result<()> {
        if let Some(ref source_wallet) = self.source_wallet {
            // Build the C-atom meta via the canonical set_meta_wallet (JS SDK:
            // new AtomMeta(meta).setMetaWallet(recipientWallet)) so the user meta is
            // followed by the 7 PREFIXED wallet* keys in JS insertion order. This tells
            // the server WHERE to create the token wallet — separate from the source
            // wallet position used for OTS signing.
            let mut atom_meta = AtomMeta::new(Some(meta));
            atom_meta.set_meta_wallet(recipient_wallet);

            let params = AtomCreateParams {
                isotope: Isotope::C,
                wallet_info: Some(WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                }),
                value: Some(amount),
                meta_type: Some("token".to_string()),
                meta_id: Some(recipient_wallet.token.clone()),
                meta: Some(atom_meta.meta),
                batch_id: recipient_wallet.batch_id.clone(),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));

            // Add ContinuID atom (I isotope) to match JavaScript canonical behavior
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Initialize wallet creation molecule
    /// # Arguments
    /// * `wallet` - Wallet to create
    /// * `atom_meta` - Wallet metadata
    pub fn init_wallet_creation(
        &mut self,
        wallet: &Wallet,
        atom_meta: Vec<MetaItem>,
    ) -> Result<()> {
        // Cross-SDK parity (cycle 30): mirror JS initWalletCreation — the C-atom is signed by the
        // SOURCE wallet (position/address/token), metaId is the NEW wallet's ADDRESS, the top-level
        // batchId is the NEW wallet's, and the meta is the user meta followed by the 7 PREFIXED
        // wallet* keys via set_meta_wallet. + ContinuID I-atom.
        if let Some(ref source_wallet) = self.source_wallet {
            let mut atom_meta = AtomMeta::new(Some(atom_meta));
            atom_meta.set_meta_wallet(wallet);

            let params = AtomCreateParams {
                isotope: Isotope::C,
                wallet_info: Some(WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                }),
                meta_type: Some("wallet".to_string()),
                meta_id: wallet.address.clone(),
                meta: Some(atom_meta.meta),
                batch_id: wallet.batch_id.clone(),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Initialize shadow wallet claim molecule
    /// # Arguments
    /// * `wallet` - Shadow wallet to claim
    pub fn init_shadow_wallet_claim(&mut self, wallet: &Wallet) -> Result<()> {
        // Cross-SDK parity (cycle 30): mirror JS initShadowWalletClaim — a C-atom (signed by the
        // SOURCE wallet) carrying shadowWalletClaim (=1) THEN the 7 PREFIXED wallet* keys (via
        // set_meta_wallet), metaType 'wallet', metaId = the claimed wallet's address, top-level
        // batchId = the claimed wallet's, + ContinuID I-atom. (Was a wrong V-atom value transfer.)
        if let Some(ref source_wallet) = self.source_wallet {
            let mut atom_meta = AtomMeta::new(None);
            atom_meta.set_shadow_wallet_claim(1.0);
            atom_meta.set_meta_wallet(wallet);

            let params = AtomCreateParams {
                isotope: Isotope::C,
                wallet_info: Some(WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                }),
                meta_type: Some("wallet".to_string()),
                meta_id: wallet.address.clone(),
                meta: Some(atom_meta.meta),
                batch_id: wallet.batch_id.clone(),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Initialize identifier creation molecule (JS `initIdentifierCreation`)
    ///
    /// The C atom carries `code` and `hash` = the bundle hash of the trimmed contact; the contact
    /// itself never leaves the client.
    /// # Arguments
    /// * `identifier_type` - Type of identifier
    /// * `contact` - Contact information
    /// * `code` - Verification code
    pub fn init_identifier_creation(
        &mut self,
        identifier_type: &str,
        contact: &str,
        code: &str,
    ) -> Result<()> {
        if let Some(source_wallet) = &self.source_wallet {
            let meta = vec![
                MetaItem::new("code", code),
                MetaItem::new("hash", generate_bundle_hash(contact.trim())),
            ];

            let params = AtomCreateParams {
                isotope: Isotope::C,
                wallet_info: Some(WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                }),
                meta_type: Some("identifier".to_string()),
                meta_id: Some(identifier_type.to_string()),
                meta: Some(meta),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Initialize metadata molecule (JS `initMeta`)
    ///
    /// Emits the M atom, then an R policy atom when `policy` is a non-empty JSON object (see
    /// `add_policy_atom`), then the ContinuID I atom.
    /// # Arguments
    /// * `meta` - Metadata key-value pairs
    /// * `meta_type` - Type of metadata
    /// * `meta_id` - Metadata identifier
    /// * `policy` - Access policy as a JSON object, e.g. `{"read":{"name":["all"]}}` (optional)
    pub fn init_meta(
        &mut self,
        meta: Vec<MetaItem>,
        meta_type: &str,
        meta_id: &str,
        policy: Option<&str>,
    ) -> Result<()> {
        let policy = parse_policy(policy)?;
        if let Some(source_wallet) = &self.source_wallet {
            let params = AtomCreateParams {
                isotope: Isotope::M,
                wallet_info: Some(WalletInfo::from_wallet(source_wallet)),
                meta_type: Some(meta_type.to_string()),
                meta_id: Some(meta_id.to_string()),
                meta: Some(meta.clone()),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));

            if policy.as_object().is_some_and(|policy| !policy.is_empty()) {
                self.push_policy_atom(meta_type, meta_id, meta, policy)?;
            }

            // Add ContinuID atom (I isotope) to match JavaScript canonical behavior
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Initialize token request molecule
    /// # Arguments
    /// * `token` - Token to request
    /// * `amount` - Amount to request
    /// * `meta_type` - Request metadata type
    /// * `meta_id` - Request metadata ID
    /// * `meta` - Request metadata
    /// * `batch_id` - Batch ID
    pub fn init_token_request(
        &mut self,
        token: &str,
        amount: f64,
        meta_type: &str,
        meta_id: &str,
        meta: Vec<MetaItem>,
        batch_id: Option<String>,
    ) -> Result<()> {
        if let Some(ref source_wallet) = self.source_wallet {
            // JS SDK injects token and amount into metadata (meta.token = token; meta.amount = String(amount))
            let mut enriched_meta = meta;
            enriched_meta.push(MetaItem::new("token", token));
            enriched_meta.push(MetaItem::new("amount", amount.to_string()));

            let params = AtomCreateParams {
                isotope: Isotope::T,
                wallet_info: Some(WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                }),
                value: Some(amount),
                meta_type: Some(meta_type.to_string()),
                meta_id: Some(meta_id.to_string()),
                meta: Some(enriched_meta),
                batch_id,
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Initialize authorization molecule
    /// # Arguments
    /// * `meta` - Authorization metadata
    pub fn init_authorization(&mut self, meta: Vec<MetaItem>) -> Result<()> {
        if let Some(ref source_wallet) = self.source_wallet {
            let params = AtomCreateParams {
                isotope: Isotope::U,
                wallet_info: Some(WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                }),
                meta: Some(meta),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Burns some amount of tokens from a wallet (matches JS burnToken)
    /// # Arguments
    /// * `amount` - Amount to burn (must be positive)
    /// * `wallet_bundle` - Optional wallet bundle (not used in implementation)
    pub fn burn_token(&mut self, amount: f64, _wallet_bundle: Option<String>) -> Result<()> {
        if amount < 0.0 {
            return Err(KnishIOError::NegativeAmount);
        }

        let amount_i128 = amount as i128;

        // Extract source data before mutable borrows (i128 for precision), mirroring init_value.
        // Stackable burn: carry the wallet's tokenUnits in the V-atom meta (via set_atom_wallet,
        // mirroring JS). Gated on token_units non-empty → a fungible burn emits NO meta, so the
        // frozen parity hashes are unchanged. The source atom carries the BURNED units (split_units
        // leaves them on the source), the remainder atom carries the KEPT units.
        let units_meta = |w: &Wallet| -> Option<Vec<MetaItem>> {
            if w.token_units.is_empty() {
                None
            } else {
                let mut am = AtomMeta::new(None);
                am.set_atom_wallet(w);
                Some(am.meta)
            }
        };
        let (
            source_balance_i128,
            source_info,
            token,
            remainder_info,
            source_units_meta,
            remainder_units_meta,
        ) = {
            if let Some(ref source_wallet) = self.source_wallet {
                let bal = source_wallet.balance_as_i128();
                if bal - amount_i128 < 0 {
                    return Err(KnishIOError::BalanceInsufficient);
                }
                let source_info = WalletInfo {
                    position: source_wallet.position.clone().unwrap_or_default(),
                    address: source_wallet.address.clone().unwrap_or_default(),
                    token: source_wallet.token.clone(),
                    batch_id: source_wallet.batch_id.clone(),
                };
                let token = source_wallet.token.clone();
                let source_units_meta = units_meta(source_wallet);
                let remainder_info = self.remainder_wallet.as_ref().map(|rw| WalletInfo {
                    position: rw.position.clone().unwrap_or_default(),
                    address: rw.address.clone().unwrap_or_default(),
                    token: rw.token.clone(),
                    batch_id: rw.batch_id.clone(),
                });
                let remainder_units_meta = self.remainder_wallet.as_ref().and_then(units_meta);
                (
                    bal,
                    Some(source_info),
                    token,
                    remainder_info,
                    source_units_meta,
                    remainder_units_meta,
                )
            } else {
                return Ok(());
            }
        };

        if let Some(source_info) = source_info {
            // V1: debit the ENTIRE source balance (UTXO model). Must be -balance (not -amount):
            // the burn target gets +amount and the remainder +(balance-amount), so the three
            // V-atoms sum to zero (validator requires exactly 3 V-atoms + sum == 0). The prior
            // 2-atom shape (source -amount, remainder; no burn target) was rejected.
            let source_params = AtomCreateParams {
                isotope: Isotope::V,
                wallet_info: Some(source_info),
                value: None,             // Set below with String precision
                meta: source_units_meta, // tokenUnits (burned units) for a stackable burn; None for fungible
                ..Default::default()
            };
            let mut source_atom = Atom::create(source_params);
            source_atom.value = Some((-source_balance_i128).to_string());
            self.add_atom(source_atom);

            // V2: credit the burn amount to the all-zeros burn address (destruction). Bundle-only
            // target: empty position/address, meta_id = the all-zeros bundle. Mirrors JS burnToken.
            let burn_params = AtomCreateParams {
                isotope: Isotope::V,
                wallet_info: Some(WalletInfo {
                    position: String::new(),
                    address: String::new(),
                    token,
                    batch_id: None,
                }),
                value: Some(amount),
                meta_type: Some("walletBundle".to_string()),
                meta_id: Some(
                    "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
                ),
                ..Default::default()
            };
            self.add_atom(Atom::create(burn_params));

            // V3: remainder back to the source identity
            if let Some(remainder_info) = remainder_info {
                let remainder_params = AtomCreateParams {
                    isotope: Isotope::V,
                    wallet_info: Some(remainder_info),
                    value: None, // Set below with String precision
                    meta_type: Some("walletBundle".to_string()),
                    meta_id: self
                        .remainder_wallet
                        .as_ref()
                        .and_then(|w| w.bundle.clone()),
                    meta: remainder_units_meta, // tokenUnits (kept units) for a stackable burn; None for fungible
                    ..Default::default()
                };
                let mut remainder_atom = Atom::create(remainder_params);
                remainder_atom.value = Some((source_balance_i128 - amount_i128).to_string());
                self.add_atom(remainder_atom);
            }
        }

        Ok(())
    }

    /// Replenish the supply of an existing token (contract 9.1).
    ///
    /// Emits one C atom signed by the source (USER) wallet exactly like `init_token_creation`'s,
    /// metaType `token`, metaId = the credited wallet's token, then the ContinuID I atom. Its metas,
    /// in order: `action` = `add`, the credited wallet's `address`, `position` and `pubkey`,
    /// `batchId` only when that wallet has one, and `tokenUnits` (compact triples) only for a
    /// stackable / non-fungible replenish. The atom's batch id is the credited wallet's.
    ///
    /// # Arguments
    /// * `credited_wallet` - The identity's wallet of the token that receives the new supply
    /// * `amount` - Fungible amount; with `units` it must be 0 or equal to their count
    /// * `units` - New units of a stackable / non-fungible token (the value is their count)
    pub fn replenish_token(
        &mut self,
        credited_wallet: &Wallet,
        amount: f64,
        units: Vec<TokenUnit>,
    ) -> Result<()> {
        let value: i128 = if units.is_empty() {
            amount as i128
        } else {
            let count = units.len() as i128;
            if amount != 0.0 && amount as i128 != count {
                return Err(KnishIOError::StackableUnitAmount);
            }
            count
        };
        if value <= 0 {
            return Err(KnishIOError::NegativeAmount);
        }

        let source_wallet = self
            .source_wallet
            .as_ref()
            .ok_or(KnishIOError::WalletNotFound)?;

        let mut meta = vec![MetaItem::new("action", "add")];
        let wallet_metas = [
            ("address", &credited_wallet.address),
            ("position", &credited_wallet.position),
            ("pubkey", &credited_wallet.pubkey),
            ("batchId", &credited_wallet.batch_id),
        ];
        for (key, value) in wallet_metas {
            if let Some(value) = value {
                meta.push(MetaItem::new(key, value.as_str()));
            }
        }
        if !units.is_empty() {
            meta.push(MetaItem::new("tokenUnits", token_units_json(&units)?));
        }

        let mut atom = Atom::create(AtomCreateParams {
            isotope: Isotope::C,
            wallet_info: Some(WalletInfo {
                position: source_wallet.position.clone().unwrap_or_default(),
                address: source_wallet.address.clone().unwrap_or_default(),
                token: source_wallet.token.clone(),
                batch_id: source_wallet.batch_id.clone(),
            }),
            meta_type: Some("token".to_string()),
            meta_id: Some(credited_wallet.token.clone()),
            meta: Some(meta),
            batch_id: credited_wallet.batch_id.clone(),
            ..Default::default()
        });
        atom.value = Some(value.to_string());
        self.add_atom(atom);

        self.add_continuid_atom()
    }

    /// Add a policy atom (JS `addPolicyAtom`): an R atom signed by the molecule's source wallet
    /// whose meta is `meta` plus `policy` (`AtomMeta::add_policy`).
    /// # Arguments
    /// * `meta_type` - Type of metadata
    /// * `meta_id` - Metadata identifier
    /// * `meta` - Metadata key-value pairs
    /// * `policy` - Policy as a JSON object (`None` = `{}`, as in JS)
    pub fn add_policy_atom(
        &mut self,
        meta_type: &str,
        meta_id: &str,
        meta: Vec<MetaItem>,
        policy: Option<&str>,
    ) -> Result<()> {
        let policy = parse_policy(policy)?;
        self.push_policy_atom(meta_type, meta_id, meta, policy)
    }

    /// The R atom of `add_policy_atom`, from an already parsed policy.
    fn push_policy_atom(
        &mut self,
        meta_type: &str,
        meta_id: &str,
        meta: Vec<MetaItem>,
        policy: OrderedValue,
    ) -> Result<()> {
        if let Some(source_wallet) = &self.source_wallet {
            let mut atom_meta = AtomMeta::new(Some(meta));
            atom_meta.add_policy(crate::policy_meta::PolicyMeta::normalize_policy(&policy))?;

            let params = AtomCreateParams {
                isotope: Isotope::R,
                wallet_info: Some(WalletInfo::from_wallet(source_wallet)),
                meta_type: Some(meta_type.to_string()),
                meta_id: Some(meta_id.to_string()),
                meta: Some(atom_meta.meta),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
        }

        Ok(())
    }

    /// Initialize deposit buffer molecule (matches JS initDepositBuffer)
    ///
    /// Each atom's meta comes from its wallet (`AtomMeta::set_atom_wallet`, JS `Atom.create`): the
    /// source's `tokenUnits` ride on the debit atom; the buffer wallet holds `trade_rates`.
    /// # Arguments
    /// * `amount` - Amount to deposit
    /// * `trade_rates` - Trade rates of the buffer wallet
    pub fn init_deposit_buffer(
        &mut self,
        amount: f64,
        trade_rates: HashMap<String, f64>,
    ) -> Result<()> {
        let amount_i128 = amount as i128;

        // Extract all needed data from source_wallet first
        let atoms_to_add = if let Some(ref source_wallet) = self.source_wallet {
            let source_balance_i128 = source_wallet.balance_as_i128();
            if source_balance_i128 - amount_i128 < 0 {
                return Err(KnishIOError::BalanceInsufficient);
            }

            let source_bundle = source_wallet.bundle.clone();
            let source_token = source_wallet.token.clone();
            let source_batch_id = source_wallet.batch_id.clone();
            let source_position = source_wallet.position.clone().unwrap_or_default();
            let source_address = source_wallet.address.clone().unwrap_or_default();

            let mut atoms = Vec::new();

            // Create buffer wallet
            if let Some(ref secret) = self.secret {
                // JS: new Wallet({ secret, bundle, token, batchId }) — a fresh position carrying
                // the source's batch id (the batch id used to be passed as the position).
                let mut buffer_wallet = Wallet::create_with_ots_version(
                    Some(secret),
                    self.bundle.as_deref(),
                    &source_token,
                    None,
                    None,
                    self.source_wallet.as_ref().map(|w| w.mlkem_parameter_set),
                    self.successor_ots_version(),
                )?;
                buffer_wallet.batch_id = source_batch_id.clone();
                buffer_wallet.trade_rates = trade_rates.into_iter().collect();

                // Remove tokens from source (debit the FULL balance for UTXO
                // conservation, matching the JS/PHP/TS reference; the change is
                // routed to the remainder atom below so V+B atoms sum to 0).
                let source_params = AtomCreateParams {
                    isotope: Isotope::V,
                    wallet_info: Some(WalletInfo {
                        position: source_position,
                        address: source_address,
                        token: source_token.clone(),
                        batch_id: source_batch_id.clone(),
                    }),
                    value: None, // set below with integer-string precision
                    meta: Some(wallet_meta(source_wallet)),
                    ..Default::default()
                };
                let mut source_atom = Atom::create(source_params);
                source_atom.value = Some((-source_balance_i128).to_string());
                atoms.push(source_atom);

                // Add tokens to buffer wallet
                let buffer_params = AtomCreateParams {
                    isotope: Isotope::B,
                    wallet_info: Some(WalletInfo {
                        position: buffer_wallet.position.clone().unwrap_or_default(),
                        address: buffer_wallet.address.clone().unwrap_or_default(),
                        token: buffer_wallet.token.clone(),
                        batch_id: buffer_wallet.batch_id.clone(),
                    }),
                    value: Some(amount),
                    meta_type: Some("walletBundle".to_string()),
                    meta_id: source_bundle.clone(),
                    meta: Some(wallet_meta(&buffer_wallet)),
                    ..Default::default()
                };
                atoms.push(Atom::create(buffer_params));

                // Add remainder atom if remainder wallet exists
                if let Some(ref remainder_wallet) = self.remainder_wallet {
                    let remainder_params = AtomCreateParams {
                        isotope: Isotope::V,
                        wallet_info: Some(WalletInfo {
                            position: remainder_wallet.position.clone().unwrap_or_default(),
                            address: remainder_wallet.address.clone().unwrap_or_default(),
                            token: remainder_wallet.token.clone(),
                            batch_id: remainder_wallet.batch_id.clone(),
                        }),
                        value: None, // Set below with String precision
                        meta_type: Some("walletBundle".to_string()),
                        meta_id: source_bundle,
                        meta: Some(wallet_meta(remainder_wallet)),
                        ..Default::default()
                    };
                    let mut remainder_atom = Atom::create(remainder_params);
                    remainder_atom.value = Some((source_balance_i128 - amount_i128).to_string());
                    atoms.push(remainder_atom);
                }
            }

            atoms
        } else {
            Vec::new()
        };

        // Add all atoms after immutable borrow ends
        for atom in atoms_to_add {
            self.add_atom(atom);
        }

        Ok(())
    }

    /// Initialize withdraw buffer molecule (contract 9.6; matches JS initWithdrawBuffer)
    ///
    /// The source wallet S is the buffer wallet. Emits, in order: B S = -S.balance (metaType
    /// `walletBundle`, S's `tokenUnits` when it has any); one addressless V = +amount per recipient
    /// (metaId = the recipient bundle, a fresh batch id when S has one); B remainder =
    /// +(S.balance - total) at a FRESH position (the molecule's remainder wallet, or
    /// `S.create_remainder_with_min_ots_version(secret, min_ots_version)` when none is set), emitted even when its value is 0. A
    /// remainder at S's own position would be credited behind S's consumed one-time key, so it is
    /// refused. No I atom.
    ///
    /// # Arguments
    /// * `recipients` - Map of recipient bundle hashes to amounts
    pub fn init_withdraw_buffer(&mut self, recipients: HashMap<String, f64>) -> Result<()> {
        let total_amount: f64 = recipients.values().sum();
        let total_amount_i128 = total_amount as i128;

        let source = self
            .source_wallet
            .as_ref()
            .ok_or(KnishIOError::WalletNotFound)?;
        let source_balance_i128 = source.balance_as_i128();
        if source_balance_i128 - total_amount_i128 < 0 {
            return Err(KnishIOError::BalanceInsufficient);
        }

        let remainder = match &self.remainder_wallet {
            Some(remainder) => remainder.clone(),
            None => source.create_remainder_with_min_ots_version(
                self.secret.as_deref().ok_or(KnishIOError::MissingSecret)?,
                self.min_ots_version,
            )?,
        };
        if remainder.position.is_none() || remainder.position == source.position {
            return Err(KnishIOError::TransferRemainder);
        }

        let mut atoms = Vec::with_capacity(recipients.len() + 2);

        let mut source_atom = Atom::create(AtomCreateParams {
            isotope: Isotope::B,
            wallet_info: Some(WalletInfo::from_wallet(source)),
            meta_type: Some("walletBundle".to_string()),
            meta_id: source.bundle.clone(),
            meta: token_units_meta(&source.token_units)?,
            ..Default::default()
        });
        source_atom.value = Some((-source_balance_i128).to_string());
        atoms.push(source_atom);

        for (recipient_bundle, amount) in recipients {
            atoms.push(Atom::create(AtomCreateParams {
                isotope: Isotope::V,
                wallet_info: None,
                token: Some(source.token.clone()),
                value: Some(amount),
                batch_id: source
                    .batch_id
                    .as_ref()
                    .map(|_| crate::crypto::generate_batch_id()),
                meta_type: Some("walletBundle".to_string()),
                meta_id: Some(recipient_bundle),
                ..Default::default()
            }));
        }

        let mut remainder_atom = Atom::create(AtomCreateParams {
            isotope: Isotope::B,
            wallet_info: Some(WalletInfo::from_wallet(&remainder)),
            meta_type: Some("walletBundle".to_string()),
            meta_id: remainder.bundle.clone(),
            meta: token_units_meta(&remainder.token_units)?,
            ..Default::default()
        });
        remainder_atom.value = Some((source_balance_i128 - total_amount_i128).to_string());
        atoms.push(remainder_atom);

        self.remainder_wallet = Some(remainder);
        for atom in atoms {
            self.add_atom(atom);
        }

        Ok(())
    }

    /// Create rule molecule (matches JS createRule)
    ///
    /// The R atom carries `rule`, then `policy` (`AtomMeta::add_policy`; JS adds it even when
    /// empty), and is signed by the source wallet; the ContinuID I atom follows.
    /// # Arguments
    /// * `meta_type` - Rule metadata type
    /// * `meta_id` - Rule metadata ID
    /// * `rule` - Rule definition as JSON string
    /// * `policy` - Policy as a JSON object (`None` = `{}`, as in JS)
    pub fn create_rule(
        &mut self,
        meta_type: &str,
        meta_id: &str,
        rule: &str,
        policy: Option<&str>,
    ) -> Result<()> {
        let policy = parse_policy(policy)?;
        if let Some(source_wallet) = &self.source_wallet {
            let mut atom_meta = AtomMeta::new(Some(vec![MetaItem::new("rule", rule)]));
            atom_meta.add_policy(crate::policy_meta::PolicyMeta::normalize_policy(&policy))?;

            let params = AtomCreateParams {
                isotope: Isotope::R,
                wallet_info: Some(WalletInfo::from_wallet(source_wallet)),
                meta_type: Some(meta_type.to_string()),
                meta_id: Some(meta_id.to_string()),
                meta: Some(atom_meta.meta),
                ..Default::default()
            };

            self.add_atom(Atom::create(params));
            self.add_continuid_atom()?;
        }

        Ok(())
    }

    /// Fuse units of a stackable token into one new unit (contract 9.2).
    ///
    /// The source wallet S holds B units (its balance); `fused_token_unit_ids` names the M >= 2
    /// units to fuse, in caller order, and `recipient_wallet.token_units` holds the one new unit
    /// N. Emits, in order:
    /// 1. V S, value -B, `tokenUnits` = the fused units in S's order (the SENT set);
    /// 2. V burn (bundle ZERO_BUNDLE), value +(M-1), `tokenUnits` = the fused units but the last,
    ///    caller order;
    /// 3. F recipient, value +1, `tokenUnits` = [N], where N's `fusedTokenUnits` meta is the full
    ///    triples of the fused units, caller order;
    /// 4. V remainder, value +(B-M), `tokenUnits` = S's other units in S's order (the atom is
    ///    emitted even when B = M; an empty unit list omits the meta).
    ///
    /// No I atom: like a transfer, the molecule is signed by S at its own position. When S has a
    /// batch id, the burn atom gets a fresh one; the recipient and remainder carry their wallets'.
    pub fn fuse_token(
        &mut self,
        fused_token_unit_ids: Vec<String>,
        recipient_wallet: &Wallet,
    ) -> Result<()> {
        if fused_token_unit_ids.len() < 2 {
            return Err(KnishIOError::TransferBalanceReason(
                "Token fusion requires at least two token units".to_string(),
            ));
        }
        let source = self
            .source_wallet
            .as_ref()
            .ok_or(KnishIOError::WalletNotFound)?;
        let remainder = self
            .remainder_wallet
            .as_ref()
            .ok_or(KnishIOError::TransferRemainder)?;
        let [new_unit] = recipient_wallet.token_units.as_slice() else {
            return Err(KnishIOError::TransferMalformed);
        };
        if source.token_units.iter().any(|unit| unit.id == new_unit.id) {
            return Err(KnishIOError::TransferBalanceReason(
                "Token fusion unit id already exists in the source wallet".to_string(),
            ));
        }

        // The fused units as S holds them, in caller order; an id S lacks is not fusable.
        let fused: Vec<&TokenUnit> = fused_token_unit_ids
            .iter()
            .map(|id| {
                source
                    .token_units
                    .iter()
                    .find(|unit| &unit.id == id)
                    .ok_or(KnishIOError::TransferBalance)
            })
            .collect::<Result<_>>()?;
        let (sent, kept): (Vec<TokenUnit>, Vec<TokenUnit>) = source
            .token_units
            .iter()
            .cloned()
            .partition(|unit| fused_token_unit_ids.contains(&unit.id));

        let balance = source.balance_as_i128();
        let fused_count = fused.len() as i128;
        if balance < fused_count {
            return Err(KnishIOError::BalanceInsufficient);
        }

        let fused_triples: Vec<OrderedValue> = fused
            .iter()
            .map(|unit| OrderedValue::Array(unit.to_data()))
            .collect();
        let mut fused_unit = new_unit.clone();
        fused_unit.set_meta("fusedTokenUnits", OrderedValue::Array(fused_triples));
        let burned: Vec<TokenUnit> = fused[..fused.len() - 1]
            .iter()
            .map(|unit| (*unit).clone())
            .collect();

        let atom = |isotope: Isotope,
                    wallet_info: WalletInfo,
                    value: i128,
                    meta_id: Option<String>,
                    units: &[TokenUnit]|
         -> Result<Atom> {
            let mut atom = Atom::create(AtomCreateParams {
                isotope,
                wallet_info: Some(wallet_info),
                meta_type: meta_id.as_ref().map(|_| "walletBundle".to_string()),
                meta_id,
                meta: token_units_meta(units)?,
                ..Default::default()
            });
            atom.value = Some(value.to_string());
            Ok(atom)
        };
        let burn_info = WalletInfo {
            position: String::new(),
            address: String::new(),
            token: source.token.clone(),
            batch_id: source
                .batch_id
                .as_ref()
                .map(|_| crate::crypto::generate_batch_id()),
        };
        let atoms = [
            atom(
                Isotope::V,
                WalletInfo::from_wallet(source),
                -balance,
                None,
                &sent,
            )?,
            atom(
                Isotope::V,
                burn_info,
                fused_count - 1,
                Some(ZERO_BUNDLE.to_string()),
                &burned,
            )?,
            atom(
                Isotope::F,
                WalletInfo::from_wallet(recipient_wallet),
                1,
                recipient_wallet.bundle.clone(),
                std::slice::from_ref(&fused_unit),
            )?,
            atom(
                Isotope::V,
                WalletInfo::from_wallet(remainder),
                balance - fused_count,
                remainder.bundle.clone(),
                &kept,
            )?,
        ];
        for atom in atoms {
            self.add_atom(atom);
        }

        Ok(())
    }

    /// Get the molecular hash for this molecule: the base17 hash of its atoms, the form `sign`
    /// stores in `molecular_hash` (JS `Atom.hashAtoms`).
    /// Result containing the molecular hash string
    pub fn get_molecular_hash(&self) -> Result<String> {
        if self.atoms.is_empty() {
            return Err(KnishIOError::AtomsMissing);
        }

        Atom::hash_atoms(&self.atoms, "base17")
    }

    /// Sign the molecule with `secret` (the type-safe builder's entry point): non-anonymous,
    /// compressed, like JS `sign({})`. `molecular_hash` is the one `sign` computes.
    /// # Arguments
    /// * `secret` - The cryptographic secret to use for signing
    /// Result indicating success or failure
    pub async fn sign_with_secret(&mut self, secret: &str) -> Result<()> {
        self.secret = Some(secret.to_string());
        self.sign(self.bundle.clone(), false, true)?;
        Ok(())
    }

    /// Verify the molecule's signature and structure
    ///
    /// This async method provides compatibility with async workflows.
    /// Internally delegates to the synchronous check() method.
    ///
    /// # Returns
    /// Result indicating whether the signature and structure are valid
    pub async fn verify(&self) -> Result<bool> {
        self.check(None)
    }

    /// Verify the molecule with a specific sender wallet for balance validation
    ///
    /// # Arguments
    /// * `sender_wallet` - Optional sender wallet for additional balance checks
    ///
    /// # Returns
    /// Result indicating whether the signature and structure are valid
    pub async fn verify_with_wallet(&self, sender_wallet: &Wallet) -> Result<bool> {
        self.check(Some(sender_wallet))
    }

    /// Check if the molecule contains atoms of a specific isotope type
    /// # Arguments
    /// * `isotope` - The isotope type to check for
    /// True if the molecule contains atoms of the specified isotope type
    pub fn has_isotope(&self, isotope: Isotope) -> bool {
        self.atoms.iter().any(|atom| atom.isotope == isotope)
    }

    /// Enhanced JSON serialization for cross-SDK compatibility (Rust 2025 best practices)
    ///
    /// Provides clean serialization of molecules with validation context and OTS fragments.
    /// Follows JavaScript canonical format while using Rust language patterns.
    /// # Arguments
    /// * `options` - Serialization options
    /// Result containing JSON-serializable Value
    pub fn to_json(
        &self,
        options: crate::types::MoleculeJsonOptions,
    ) -> crate::error::Result<serde_json::Value> {
        // Security check in secure mode
        if options.secure_mode && self.secret.is_some() {
            return Err(crate::error::KnishIOError::custom(
                "Cannot serialize molecule with secret in secure mode",
            ));
        }

        // Core molecule properties (always included) - JavaScript SDK compatible format
        let mut serialized = serde_json::json!({
            "status": self.status,
            "molecularHash": self.molecular_hash,
            "createdAt": self.created_at,
            "cellSlug": self.cell_slug,
            "version": self.version,
            "bundle": self.bundle
        });

        // Only include cellSlugOrigin when not null (JavaScript SDK compatibility)
        if let Some(ref cell_slug_origin) = self.cell_slug_origin {
            serialized["cellSlugOrigin"] = serde_json::json!(cell_slug_origin);
        }

        // Include parent hashes for DAG linkage (only when non-empty)
        if !self.parent_hashes.is_empty() {
            serialized["parentHashes"] = serde_json::json!(self.parent_hashes);
        }

        // Serialize atoms array with optional OTS fragments
        let atom_options = crate::types::AtomJsonOptions {
            include_ots_fragments: options.include_ots_fragments,
            validate_fields: false,
        };

        let atoms_json: std::result::Result<Vec<serde_json::Value>, _> = self
            .atoms
            .iter()
            .map(|atom| atom.to_json(atom_options.clone()))
            .collect();
        serialized["atoms"] = serde_json::Value::Array(atoms_json?);

        // Validation context (essential for cross-SDK validation)
        if options.include_validation_context {
            if let Some(ref source_wallet) = self.source_wallet {
                serialized["sourceWallet"] = serde_json::json!({
                    "address": source_wallet.address,
                    "position": source_wallet.position,
                    "token": source_wallet.token,
                    "balance": source_wallet.balance,
                    "bundle": source_wallet.bundle,
                    "batchId": source_wallet.batch_id,
                    "characters": source_wallet.characters,
                    "pubkey": source_wallet.pubkey,
                    "tokenUnits": serde_json::Value::Array(vec![]),  // JavaScript SDK compatibility: always empty array
                    "tradeRates": serde_json::Value::Object(serde_json::Map::new()),  // JavaScript SDK compatibility: always empty object
                    "molecules": serde_json::Value::Object(serde_json::Map::new())   // JavaScript SDK compatibility: always empty object
                });
            }

            if let Some(ref remainder_wallet) = self.remainder_wallet {
                serialized["remainderWallet"] = serde_json::json!({
                    "address": remainder_wallet.address,
                    "position": remainder_wallet.position,
                    "token": remainder_wallet.token,
                    "balance": remainder_wallet.balance,
                    "bundle": remainder_wallet.bundle,
                    "batchId": remainder_wallet.batch_id,
                    "characters": remainder_wallet.characters,
                    "pubkey": remainder_wallet.pubkey,
                    "tokenUnits": serde_json::Value::Array(vec![]),  // JavaScript SDK compatibility: always empty array
                    "tradeRates": serde_json::Value::Object(serde_json::Map::new()),  // JavaScript SDK compatibility: always empty object
                    "molecules": serde_json::Value::Object(serde_json::Map::new())   // JavaScript SDK compatibility: always empty object
                });
            }
        }

        Ok(serialized)
    }

    /// Enhanced JSON deserialization for cross-SDK compatibility (Rust 2025 best practices)
    /// Handles cross-SDK molecule deserialization with robust error handling.
    /// Essential for cross-platform molecule validation and compatibility testing.
    /// # Arguments
    /// * `json` - JSON Value to deserialize
    /// * `options` - Deserialization options
    /// Result containing reconstructed Molecule instance
    pub fn from_json(
        json: &serde_json::Value,
        options: crate::types::MoleculeFromJsonOptions,
    ) -> crate::error::Result<Self> {
        // Validate required fields in strict mode
        if (options.strict_mode || options.validate_structure)
            && (json.get("molecularHash").is_none()
                || !json
                    .get("atoms")
                    .and_then(|a| a.as_array())
                    .is_some_and(|a| !a.is_empty()))
        {
            return Err(crate::error::KnishIOError::custom(
                "Invalid molecule data: missing molecularHash or atoms array",
            ));
        }

        // Create minimal molecule instance (never include secret from JSON)
        let mut molecule = Molecule::with_params(
            None, // secret: never from JSON
            json.get("bundle")
                .and_then(|b| b.as_str())
                .map(|s| s.to_string()),
            None, // sourceWallet: reconstructed separately
            None, // remainderWallet: reconstructed separately
            json.get("cellSlug")
                .and_then(|c| c.as_str())
                .map(|s| s.to_string()),
            json.get("version")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        );

        // Populate core properties with graceful handling of missing fields
        if let Some(status) = json.get("status").and_then(|s| s.as_str()) {
            molecule.status = Some(status.to_string());
        }
        if let Some(hash) = json.get("molecularHash").and_then(|h| h.as_str()) {
            molecule.molecular_hash = Some(hash.to_string());
        }
        if let Some(created_at) = json.get("createdAt").and_then(|c| c.as_str()) {
            molecule.created_at = created_at.to_string();
        }
        // Handle cellSlugOrigin gracefully - may be missing in some SDKs (PHP/C)
        if let Some(cell_slug_origin) = json.get("cellSlugOrigin").and_then(|c| c.as_str()) {
            molecule.cell_slug_origin = Some(cell_slug_origin.to_string());
        } else {
            // Default to cellSlug if cellSlugOrigin is missing (PHP/C SDK compatibility)
            molecule.cell_slug_origin = molecule.cell_slug.clone();
        }

        // Reconstruct parent hashes for DAG linkage (may be absent in older molecules)
        if let Some(parent_hashes) = json.get("parentHashes").and_then(|p| p.as_array()) {
            molecule.parent_hashes = parent_hashes
                .iter()
                .filter_map(|h| h.as_str().map(|s| s.to_string()))
                .collect();
        }

        // Reconstruct atoms array with proper Atom instances
        if let Some(atoms_array) = json.get("atoms").and_then(|a| a.as_array()) {
            molecule.atoms = Vec::new();
            for atom_data in atoms_array {
                let atom_options = crate::types::AtomFromJsonOptions::default();
                let atom = Atom::from_json(atom_data, atom_options).map_err(|e| {
                    crate::error::KnishIOError::custom(format!("Failed to reconstruct atom: {}", e))
                })?;
                molecule.atoms.push(atom);
            }
        }

        // Reconstruct validation context if available and requested
        if options.include_validation_context {
            if let Some(source_wallet_data) = json.get("sourceWallet") {
                molecule.source_wallet = Some(reconstruct_wallet_from_json(source_wallet_data)?);
            }
            if let Some(remainder_wallet_data) = json.get("remainderWallet") {
                molecule.remainder_wallet =
                    Some(reconstruct_wallet_from_json(remainder_wallet_data)?);
            }
        }

        Ok(molecule)
    }
}

impl Default for Molecule {
    fn default() -> Self {
        Molecule::with_params(None, None, None, None, None, None)
    }
}

/// Helper function to reconstruct wallet from JSON data for validation context
///
/// Matches the JavaScript pattern of creating wallets with proper balances
/// for molecular validation.
fn reconstruct_wallet_from_json(
    wallet_data: &serde_json::Value,
) -> crate::error::Result<crate::wallet::Wallet> {
    let token = wallet_data
        .get("token")
        .and_then(|t| t.as_str())
        .unwrap_or("TEST");

    let position = wallet_data
        .get("position")
        .and_then(|p| p.as_str())
        .map(|s| s.to_string());

    let address = wallet_data
        .get("address")
        .and_then(|a| a.as_str())
        .map(|s| s.to_string());

    // Handle balance as string, integer, or float (precision-safe)
    let balance = match wallet_data.get("balance") {
        Some(v) if v.is_string() => v.as_str().unwrap_or("0").to_string(),
        Some(v) if v.is_number() => {
            if let Some(i) = v.as_i64() {
                i.to_string()
            } else {
                format!("{}", v.as_f64().unwrap_or(0.0) as i128)
            }
        }
        _ => "0".to_string(),
    };

    let bundle = wallet_data
        .get("bundle")
        .and_then(|b| b.as_str())
        .map(|s| s.to_string());

    let batch_id = wallet_data
        .get("batchId")
        .and_then(|b| b.as_str())
        .map(|s| s.to_string());

    // Provide default for characters if missing (PHP/C SDK compatibility)
    let characters = wallet_data
        .get("characters")
        .and_then(|c| c.as_str())
        .map(|s| s.to_string())
        .or_else(|| Some("BASE64".to_string())); // Default value for cross-SDK compatibility

    // Create wallet with minimal required information for validation
    // Handle cases where bundle is missing (PHP/C SDK compatibility)
    let mut wallet = if bundle.is_some() {
        // Normal case: use bundle
        crate::wallet::Wallet::create(
            None, // secret not needed for validation
            bundle.as_deref(),
            token,
            position.as_deref(),
            characters.as_deref(),
            None,
        )?
    } else {
        // Special case: PHP/C SDKs may not include bundle in sourceWallet
        // Create wallet using new() method directly to bypass credential validation
        crate::wallet::Wallet::new(
            None, // secret
            None, // bundle (missing in PHP)
            Some(token),
            address.as_deref(),
            position.as_deref(),
            batch_id.as_deref(),
            characters.as_deref(),
            None,
        )?
    };

    // Set additional properties from JSON (balance is already String)
    wallet.balance = balance;
    if let Some(addr) = address {
        wallet.address = Some(addr);
    }
    if let Some(pos) = position {
        wallet.position = Some(pos);
    }
    if let Some(batch) = batch_id {
        wallet.batch_id = Some(batch);
    }

    // Handle optional fields that might be missing in other SDK JSON (especially PHP/C)
    // Set default values to ensure compatibility
    if wallet.characters.is_none() {
        wallet.characters = Some("BASE64".to_string());
    }

    // Initialize empty collections for missing fields to match JavaScript structure
    if wallet.token_units.is_empty() {
        wallet.token_units = Vec::new(); // Already initialized as Vec::new() by default
    }

    if wallet.molecules.is_empty() {
        wallet.molecules = HashMap::new(); // Already initialized as HashMap::new() by default
    }

    // Extract optional pubkey if present (might be missing in some SDKs)
    if let Some(pubkey_val) = wallet_data.get("pubkey").and_then(|p| p.as_str()) {
        wallet.pubkey = Some(pubkey_val.to_string());
    }

    Ok(wallet)
}

// JavaScript-style convenience methods for cross-SDK validation
impl Molecule {
    /// Rust-style method (satisfies compiler warnings)
    pub fn to_json_string(&self) -> crate::error::Result<String> {
        self.toJSON()
    }

    /// Rust-style method (satisfies compiler warnings)  
    pub fn from_json_string(json: &str) -> crate::error::Result<Self> {
        Self::fromJSON(json)
    }

    /// JavaScript-style toJSON() convenience method
    /// Returns JSON string directly, matching JavaScript SDK pattern
    #[allow(non_snake_case)]
    pub fn toJSON(&self) -> crate::error::Result<String> {
        let options = crate::types::MoleculeJsonOptions::default();
        let json_value = self.to_json(options)?;

        let json_string = serde_json::to_string(&json_value).map_err(|e| {
            crate::error::KnishIOError::custom(format!("JSON serialization failed: {}", e))
        })?;

        Ok(json_string)
    }

    /// JavaScript-style fromJSON() convenience method  
    /// Creates Molecule instance from JSON string, matching JavaScript SDK pattern
    #[allow(non_snake_case)]
    pub fn fromJSON(json: &str) -> crate::error::Result<Self> {
        let json_value: serde_json::Value = serde_json::from_str(json).map_err(|e| {
            crate::error::KnishIOError::custom(format!("JSON parsing failed: {}", e))
        })?;

        // Use JavaScript-compatible default options for cross-SDK compatibility
        let options = crate::types::MoleculeFromJsonOptions {
            include_validation_context: true,
            validate_structure: false, // CRITICAL: Disable strict validation for cross-SDK compatibility
            strict_mode: false,        // Critical: Allow flexibility for cross-SDK compatibility
        };

        Self::from_json(&json_value, options)
    }

    /// Enhanced JavaScript-style fromJSON() method with options
    /// Matches the JavaScript SDK's fromJSON(json, options) signature exactly
    #[allow(non_snake_case)]
    pub fn fromJSON_with_options(
        json: &str,
        include_validation_context: bool,
        validate_structure: bool,
        strict_mode: bool,
    ) -> crate::error::Result<Self> {
        let json_value: serde_json::Value = serde_json::from_str(json).map_err(|e| {
            crate::error::KnishIOError::custom(format!("JSON parsing failed: {}", e))
        })?;

        let options = crate::types::MoleculeFromJsonOptions {
            include_validation_context,
            validate_structure,
            strict_mode,
        };

        Self::from_json(&json_value, options)
    }

    // ============================================================================
    // Server-compatible setter methods (RS-001 support)
    // ============================================================================

    /// Set the molecular_hash field
    pub fn set_molecular_hash(&mut self, hash: Option<String>) {
        self.molecular_hash = hash;
    }

    /// Set the bundle field
    pub fn set_bundle(&mut self, bundle: Option<String>) {
        self.bundle = bundle;
    }

    /// Set the cell_slug field
    pub fn set_cell_slug(&mut self, cell_slug: Option<String>) {
        self.cell_slug = cell_slug;
    }

    /// Set the status field
    pub fn set_status(&mut self, status: Option<String>) {
        self.status = status;
    }

    /// Set the created_at field
    pub fn set_created_at(&mut self, created_at: String) {
        self.created_at = created_at;
    }

    /// Set parent molecule hashes for DAG linkage
    pub fn set_parent_hashes(&mut self, hashes: Vec<String>) {
        self.parent_hashes = hashes;
    }
}

/// Every signature made by the test process
#[cfg(test)]
pub(crate) mod signatures {
    use super::Molecule;
    use std::sync::{Mutex, PoisonError};

    /// Bundle, signing position and molecular hash
    static LOG: Mutex<Vec<[String; 3]>> = Mutex::new(Vec::new());

    pub(super) fn record(molecule: &Molecule) {
        let entry = [
            molecule.bundle.clone().unwrap_or_default(),
            molecule.atoms[0].position.clone(),
            molecule.molecular_hash.clone().unwrap_or_default(),
        ];
        LOG.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry);
    }

    /// The signing position and molecular hash of every signature of `bundle`, in order
    pub(crate) fn of(bundle: &str) -> Vec<(String, String)> {
        LOG.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|entry| entry[0] == bundle)
            .map(|[_, position, hash]| (position.clone(), hash.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_molecule_creation() {
        let molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            Some("test-bundle".to_string()),
            None,
            None,
            None,
            None,
        );

        assert_eq!(molecule.bundle, Some("test-bundle".to_string()));
        assert_eq!(molecule.secret, Some("test-secret".to_string()));
        assert!(molecule.atoms.is_empty());
        assert!(molecule.molecular_hash.is_none());
    }

    #[test]
    fn test_enumerate() {
        let hash = "0123456789abcdef";
        let enumerated = Molecule::enumerate(hash);

        assert_eq!(enumerated.len(), 16);
        assert_eq!(enumerated[0], -8); // '0' -> -8
        assert_eq!(enumerated[1], -7); // '1' -> -7
        assert_eq!(enumerated[9], 1); // '9' -> 1
        assert_eq!(enumerated[10], 2); // 'a' -> 2
        assert_eq!(enumerated[15], 7); // 'f' -> 7
    }

    #[test]
    fn test_normalize() {
        let mapped = vec![-8, -7, -6, -5, -4, -3, -2, -1, 0, 1, 2, 3, 4, 5, 6, 7];
        let normalized = Molecule::normalize(mapped);

        // Sum should be zero
        let sum: i32 = normalized.iter().map(|&x| x as i32).sum();
        assert_eq!(sum, 0);
    }

    #[test]
    fn test_generate_next_atom_index() {
        let atoms = vec![
            Atom::new("pos1", "addr1", Isotope::V, "TEST"),
            Atom::new("pos2", "addr2", Isotope::V, "TEST"),
        ];

        let next_index = Molecule::generate_next_atom_index(&atoms);
        assert_eq!(next_index, 2);
    }

    #[test]
    fn test_isotope_filter() {
        let atoms = vec![
            Atom::new("pos1", "addr1", Isotope::V, "TEST"),
            Atom::new("pos2", "addr2", Isotope::M, "TEST"),
            Atom::new("pos3", "addr3", Isotope::V, "TEST"),
        ];

        let filtered = Molecule::isotope_filter(&[Isotope::V], &atoms);
        assert_eq!(filtered.len(), 2);
        assert!(filtered.iter().all(|atom| atom.isotope == Isotope::V));
    }

    #[test]
    fn test_add_atom() {
        let mut molecule = Molecule::default();
        let atom = Atom::new("pos1", "addr1", Isotope::V, "TEST");

        molecule.add_atom(atom);

        assert_eq!(molecule.atoms.len(), 1);
        assert_eq!(molecule.atoms[0].index, Some(0));
        assert!(molecule.molecular_hash.is_none()); // Should be reset
    }

    #[test]
    fn test_json_serialization() {
        let mut molecule = Molecule::default();
        molecule.bundle = Some("test-bundle".to_string());
        molecule.add_atom(Atom::new("pos1", "addr1", Isotope::V, "TEST"));

        let json = serde_json::to_string(&molecule).unwrap();
        assert!(json.contains("test-bundle"));
        assert!(json.contains("atoms"));

        // Secret should not be serialized
        assert!(!json.contains("secret"));
    }

    #[test]
    fn test_json_deserialization() {
        let json = r#"{
            "molecularHash": null,
            "bundle": "test-bundle",
            "createdAt": "1640995200000",
            "status": null,
            "cellSlug": null,
            "cellSlugOrigin": null,
            "version": null,
            "atoms": [
                {
                    "position": "pos1",
                    "walletAddress": "addr1",
                    "isotope": "V",
                    "token": "TEST",
                    "meta": [],
                    "createdAt": "1640995200000"
                }
            ]
        }"#;

        let molecule = Molecule::json_to_object(json).unwrap();
        assert_eq!(molecule.bundle, Some("test-bundle".to_string()));
        assert_eq!(molecule.atoms.len(), 1);
        assert_eq!(molecule.atoms[0].isotope, Isotope::V);
    }

    #[test]
    fn test_init_value() {
        let source_wallet =
            Wallet::create(Some("test-secret"), None, "TEST", None, None, None).unwrap();

        let mut source_wallet = source_wallet;
        source_wallet.balance = "100".to_string();

        let recipient_wallet =
            Wallet::create(Some("test-secret2"), None, "TEST", None, None, None).unwrap();

        let remainder_wallet =
            Wallet::create(Some("test-secret"), None, "TEST", None, None, None).unwrap();

        let mut molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            None,
            Some(source_wallet),
            Some(remainder_wallet),
            None,
            None,
        );

        molecule.init_value(&recipient_wallet, 50.0).unwrap();

        assert_eq!(molecule.atoms.len(), 3); // source, recipient, remainder
        assert_eq!(molecule.atoms[0].isotope, Isotope::V);
        assert_eq!(molecule.atoms[0].value, Some("-100".to_string())); // UTXO: full balance debit
        assert_eq!(molecule.atoms[1].value, Some("50".to_string()));
        assert_eq!(molecule.atoms[2].value, Some("50".to_string())); // remainder: 100 - 50
    }

    #[test]
    fn test_init_values_multi_recipient() {
        use crate::token_unit::TokenUnit;

        // Source holds 3 units (u1,u2,u3), balance 3; transfer u1->R1, u2->R2, keep u3.
        let mut source_wallet =
            Wallet::create(Some("mr-secret"), None, "STK", None, None, None).unwrap();
        source_wallet.set_balance_i128(3);
        source_wallet.batch_id = Some("b-mr".to_string());
        source_wallet.token_units = vec![
            TokenUnit::new("u1".to_string(), "Unit One".to_string(), None),
            TokenUnit::new("u2".to_string(), "Unit Two".to_string(), None),
            TokenUnit::new("u3".to_string(), "Unit Three".to_string(), None),
        ];

        let mut recipient_wallets = vec![
            Wallet::create(Some("mr-r1-secret"), None, "STK", None, None, None).unwrap(),
            Wallet::create(Some("mr-r2-secret"), None, "STK", None, None, None).unwrap(),
        ];
        let mut remainder_wallet =
            Wallet::create(Some("mr-secret"), None, "STK", None, None, None).unwrap();

        // N-way split: u1->R1, u2->R2, keep u3
        let recipient_unit_lists = vec![vec!["u1".to_string()], vec!["u2".to_string()]];
        source_wallet.split_units_multi(
            &recipient_unit_lists,
            &mut recipient_wallets,
            &mut remainder_wallet,
        );

        let ids = |w: &Wallet| {
            w.token_units
                .iter()
                .map(|u| u.id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            ids(&source_wallet),
            vec!["u1", "u2"],
            "source carries the SENT union"
        );
        assert_eq!(ids(&recipient_wallets[0]), vec!["u1"], "R1 gets u1");
        assert_eq!(ids(&recipient_wallets[1]), vec!["u2"], "R2 gets u2");
        assert_eq!(ids(&remainder_wallet), vec!["u3"], "remainder keeps u3");

        let r1_bundle = recipient_wallets[0].bundle.clone();
        let r2_bundle = recipient_wallets[1].bundle.clone();
        let rem_bundle = remainder_wallet.bundle.clone();

        let mut molecule = Molecule::with_params(
            Some("mr-secret".to_string()),
            None,
            Some(source_wallet),
            Some(remainder_wallet),
            None,
            None,
        );
        molecule
            .init_values(&recipient_wallets, &[1.0, 1.0])
            .unwrap();

        let v_atoms: Vec<&Atom> = molecule
            .atoms
            .iter()
            .filter(|a| a.isotope == Isotope::V)
            .collect();
        assert_eq!(v_atoms.len(), 4, "source + 2 recipients + remainder");

        // Conservation: -3 + 1 + 1 + 1 == 0
        let sum: i128 = v_atoms
            .iter()
            .map(|a| a.value.as_ref().unwrap().parse::<i128>().unwrap())
            .sum();
        assert_eq!(sum, 0, "V-atoms conserve");

        let units_of = |atom: &Atom| {
            atom.meta
                .iter()
                .find(|m| m.key == "tokenUnits")
                .and_then(|m| m.value.clone())
        };

        // Source atom: -3, carries the SENT union (u1 + u2)
        let source_atom = &molecule.atoms[0];
        assert_eq!(source_atom.value, Some("-3".to_string()));
        let src_units = units_of(source_atom).expect("source carries tokenUnits");
        assert!(
            src_units.contains("u1") && src_units.contains("u2"),
            "source union: {}",
            src_units
        );

        // Recipient atoms: +1 each, bonded to their bundle, carrying their own unit
        let r1_atom = molecule
            .atoms
            .iter()
            .find(|a| a.meta_id == r1_bundle)
            .expect("R1 atom");
        assert_eq!(r1_atom.value, Some("1".to_string()));
        assert!(units_of(r1_atom).unwrap().contains("u1"));
        let r2_atom = molecule
            .atoms
            .iter()
            .find(|a| a.meta_id == r2_bundle)
            .expect("R2 atom");
        assert_eq!(r2_atom.value, Some("1".to_string()));
        assert!(units_of(r2_atom).unwrap().contains("u2"));

        // Remainder atom: +1, carries the KEPT u3
        let rem_atom = molecule
            .atoms
            .iter()
            .find(|a| a.meta_id == rem_bundle)
            .expect("remainder atom");
        assert_eq!(rem_atom.value, Some("1".to_string()));
        assert!(units_of(rem_atom).unwrap().contains("u3"));
    }

    #[test]
    fn test_insufficient_balance() {
        let mut source_wallet =
            Wallet::create(Some("test-secret"), None, "TEST", None, None, None).unwrap();
        source_wallet.balance = "10".to_string();

        let recipient_wallet =
            Wallet::create(Some("test-secret2"), None, "TEST", None, None, None).unwrap();

        let mut molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            None,
            Some(source_wallet),
            None,
            None,
            None,
        );

        let result = molecule.init_value(&recipient_wallet, 50.0);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            KnishIOError::BalanceInsufficient
        ));
    }

    #[test]
    fn test_molecule_parent_hashes_default_empty() {
        let molecule = Molecule::default();
        assert!(
            molecule.parent_hashes.is_empty(),
            "New molecule should have empty parent_hashes"
        );
    }

    #[test]
    fn test_molecule_set_parent_hashes() {
        let mut molecule = Molecule::default();
        let hashes = vec!["abc123".to_string(), "def456".to_string()];
        molecule.set_parent_hashes(hashes.clone());
        assert_eq!(molecule.parent_hashes, hashes);
    }

    #[test]
    fn test_molecule_to_json_includes_parent_hashes() {
        let mut molecule = Molecule::default();
        molecule.set_parent_hashes(vec!["hash_a".to_string(), "hash_b".to_string()]);
        molecule.add_atom(Atom::new("pos1", "addr1", Isotope::V, "TEST"));

        let options = crate::types::MoleculeJsonOptions::default();
        let json = molecule.to_json(options).unwrap();

        let parent_hashes = json
            .get("parentHashes")
            .expect("parentHashes should be present");
        let arr = parent_hashes.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].as_str().unwrap(), "hash_a");
        assert_eq!(arr[1].as_str().unwrap(), "hash_b");
    }

    #[test]
    fn test_molecule_to_json_omits_empty_parent_hashes() {
        let mut molecule = Molecule::default();
        molecule.add_atom(Atom::new("pos1", "addr1", Isotope::V, "TEST"));

        let options = crate::types::MoleculeJsonOptions::default();
        let json = molecule.to_json(options).unwrap();

        assert!(
            json.get("parentHashes").is_none(),
            "Empty parent_hashes should be omitted from JSON"
        );
    }

    #[test]
    fn test_molecule_from_json_with_parent_hashes() {
        let json_str = r#"{
            "molecularHash": "test_hash",
            "bundle": "test-bundle",
            "createdAt": "1640995200000",
            "status": null,
            "cellSlug": null,
            "version": null,
            "parentHashes": ["parent_1", "parent_2", "parent_3"],
            "atoms": [
                {
                    "position": "pos1",
                    "walletAddress": "addr1",
                    "isotope": "V",
                    "token": "TEST",
                    "meta": [],
                    "createdAt": "1640995200000"
                }
            ]
        }"#;

        let json_value: serde_json::Value = serde_json::from_str(json_str).unwrap();
        let options = crate::types::MoleculeFromJsonOptions {
            include_validation_context: false,
            validate_structure: false,
            strict_mode: false,
        };
        let molecule = Molecule::from_json(&json_value, options).unwrap();

        assert_eq!(molecule.parent_hashes.len(), 3);
        assert_eq!(molecule.parent_hashes[0], "parent_1");
        assert_eq!(molecule.parent_hashes[1], "parent_2");
        assert_eq!(molecule.parent_hashes[2], "parent_3");
    }

    // ── GAP-07-002: ContinuID chain tracking tests ─────────────────────

    #[test]
    fn test_add_continuid_atom_includes_previous_position() {
        let source_pos = "a".repeat(64);
        let mut source_wallet = Wallet::create(
            Some("test-secret"),
            None,
            "USER",
            Some(&source_pos),
            None,
            None,
        )
        .unwrap();
        source_wallet.position = Some(source_pos.clone());

        let remainder_wallet =
            Wallet::create(Some("test-secret"), None, "USER", None, None, None).unwrap();

        let mut molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            None,
            Some(source_wallet),
            Some(remainder_wallet),
            None,
            None,
        );

        molecule.add_continuid_atom().unwrap();

        // Find the I-isotope atom
        let i_atom = molecule
            .atoms
            .iter()
            .find(|a| a.isotope == Isotope::I)
            .expect("Should have an I-isotope atom");

        // Assert previousPosition meta is present with source wallet's position
        let prev_pos_meta = i_atom
            .meta
            .iter()
            .find(|m| m.key == "previousPosition")
            .expect("I-atom should have previousPosition metadata");
        assert_eq!(
            prev_pos_meta.value.as_deref(),
            Some(source_pos.as_str()),
            "previousPosition must match source wallet position"
        );
    }

    #[test]
    fn test_add_continuid_atom_without_source_wallet() {
        let remainder_wallet =
            Wallet::create(Some("test-secret"), None, "USER", None, None, None).unwrap();

        let mut molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            None,
            None, // no source wallet
            Some(remainder_wallet),
            None,
            None,
        );

        molecule.add_continuid_atom().unwrap();

        let i_atom = molecule
            .atoms
            .iter()
            .find(|a| a.isotope == Isotope::I)
            .expect("Should have an I-isotope atom");

        // No source wallet → no previousPosition (graceful first-molecule behavior)
        let prev_pos = i_atom.meta.iter().find(|m| m.key == "previousPosition");
        assert!(
            prev_pos.is_none(),
            "First molecule (no source) should not have previousPosition"
        );
    }

    #[test]
    fn test_add_continuid_atom_includes_pubkey_when_present() {
        let mut remainder_wallet =
            Wallet::create(Some("test-secret"), None, "USER", None, None, None).unwrap();
        remainder_wallet.pubkey = Some("test-pubkey-hex".to_string());

        let mut molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            None,
            None,
            Some(remainder_wallet),
            None,
            None,
        );

        molecule.add_continuid_atom().unwrap();

        let i_atom = molecule
            .atoms
            .iter()
            .find(|a| a.isotope == Isotope::I)
            .expect("Should have an I-isotope atom");

        let pubkey_meta = i_atom
            .meta
            .iter()
            .find(|m| m.key == "pubkey")
            .expect("I-atom should have pubkey metadata when wallet has pubkey");
        assert_eq!(pubkey_meta.value.as_deref(), Some("test-pubkey-hex"));
    }

    #[test]
    fn test_add_continuid_atom_skips_pubkey_when_absent() {
        // Create remainder via Wallet::new with bundle (no secret) → no ML-KEM init → no pubkey
        let remainder_wallet = Wallet::new(
            None,                  // no secret
            Some("test-bundle"),   // bundle
            Some("USER"),          // token
            Some("test-address"),  // address
            Some(&"b".repeat(64)), // position (valid 64-hex)
            None,                  // batch_id
            None,                  // characters
            None,
        )
        .unwrap();
        assert!(
            remainder_wallet.pubkey.is_none(),
            "precondition: no pubkey on shadow wallet"
        );

        let mut molecule = Molecule::with_params(
            Some("test-secret".to_string()),
            None,
            None,
            Some(remainder_wallet),
            None,
            None,
        );

        molecule.add_continuid_atom().unwrap();

        let i_atom = molecule
            .atoms
            .iter()
            .find(|a| a.isotope == Isotope::I)
            .expect("Should have an I-isotope atom");

        let pubkey_meta = i_atom.meta.iter().find(|m| m.key == "pubkey");
        assert!(
            pubkey_meta.is_none(),
            "I-atom should NOT have pubkey when wallet has no pubkey"
        );
    }

    /// An auth molecule (the exact shape `request_profile_auth_token` builds: secret + AUTH source,
    /// NO explicit remainder) MUST register a ContinuID I-atom alongside the U-atom — this is the
    /// bundle's relay-race head, what lets subsequent molecules advance the chain instead of falling
    /// to fresh genesis. Settles the cycle-93 flag ("auth registers no I-atom"): `add_continuid_atom`'s
    /// secret-fallback creates the USER remainder when none is set, so the I-atom IS produced. (The
    /// cycle-107 client fix makes that remainder explicit; this molecule-layer test holds either way.)
    #[test]
    fn test_init_authorization_registers_continuid_atom() {
        let secret = "test-secret";
        // Mirror request_profile_auth_token's AUTH source wallet (Wallet::new generates a position,
        // derives the address, and initializes ML-KEM → pubkey).
        let auth_source = Wallet::new(
            Some(secret),
            None,
            Some("AUTH"),
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let source_pos = auth_source
            .position
            .clone()
            .expect("AUTH source must have a position");

        let mut molecule = Molecule::with_params(
            Some(secret.to_string()),
            None,
            Some(auth_source),
            None, // NO explicit remainder — exactly like request_profile_auth_token (pre-fix)
            None,
            None,
        );

        molecule
            .init_authorization(vec![MetaItem::new("encrypt", "false")])
            .unwrap();

        // U-atom (the auth/OTS signer) at index 0.
        assert_eq!(
            molecule.atoms[0].isotope,
            Isotope::U,
            "auth molecule must start with a U-atom"
        );

        // The ContinuID I-atom MUST be present (the cycle-93-settling assertion).
        let i_atom = molecule
            .atoms
            .iter()
            .find(|a| a.isotope == Isotope::I)
            .expect("auth molecule must register a ContinuID I-atom (relay head)");

        // The I-atom carries the remainder's ML-KEM pubkey (proves a real USER wallet was created,
        // not a position-less stub) + previousPosition == the AUTH source position.
        assert!(
            i_atom.meta.iter().any(|m| m.key == "pubkey"),
            "I-atom must carry the USER remainder's pubkey (chain-verification key)"
        );
        let prev = i_atom
            .meta
            .iter()
            .find(|m| m.key == "previousPosition")
            .expect("I-atom must carry previousPosition");
        assert_eq!(
            prev.value.as_deref(),
            Some(source_pos.as_str()),
            "previousPosition must equal the AUTH source position"
        );
    }

    #[test]
    fn test_position_format_validation() {
        // Valid: 64-char hex
        assert!(Wallet::is_valid_position(&"a".repeat(64)));
        assert!(Wallet::is_valid_position(&"0123456789abcdef".repeat(4)));
        assert!(Wallet::is_valid_position(&"ABCDEF0123456789".repeat(4)));

        // Invalid: too short
        assert!(!Wallet::is_valid_position("abc123"));
        // Invalid: too long
        assert!(!Wallet::is_valid_position(&"a".repeat(65)));
        // Invalid: non-hex characters
        assert!(!Wallet::is_valid_position(&format!("{}g", "a".repeat(63))));
        // Invalid: empty
        assert!(!Wallet::is_valid_position(""));
    }
}
