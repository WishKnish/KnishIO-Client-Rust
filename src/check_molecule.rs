//! Molecule validation and integrity checking
//!
//! This module contains the CheckMolecule implementation that provides comprehensive
//! validation of molecular transactions, ensuring exact compatibility with the
//! JavaScript SDK's CheckMolecule.js class.

use crate::atom::Atom;
use crate::crypto::shake256;
use crate::error::{KnishIOError, Result};
use crate::meta::Meta;
use crate::molecule::Molecule;
use crate::rules::Rule;
use crate::types::Isotope;
use crate::wallet::Wallet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// Smallest batch `verify_from_server_data_batch` spreads across threads: below it the
/// fan-out costs more than the verification work it splits.
#[cfg(feature = "parallel")]
const PARALLEL_MIN_MOLECULES: usize = 4;

/// Result of verifying a single molecule's integrity
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoleculeIntegrityResult {
    /// Molecular hash of the verified molecule
    pub molecular_hash: Option<String>,
    /// Whether the molecule passed integrity verification
    pub verified: bool,
    /// Error message if verification failed
    pub error: Option<String>,
}

/// Result of verifying integrity across all molecules in a response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    /// Whether all molecules passed verification
    pub verified: bool,
    /// Individual molecule verification results
    pub molecules: Vec<MoleculeIntegrityResult>,
}

/// Comprehensive molecule validation class
///
/// Equivalent to CheckMolecule.js, this class provides thorough validation
/// of molecular transactions including signature verification, balance checking,
/// isotope validation, and policy compliance.
#[derive(Debug)]
pub struct CheckMolecule<'a> {
    molecule: &'a Molecule,
}

impl<'a> CheckMolecule<'a> {
    /// Create a new CheckMolecule validator
    ///
    /// # Arguments
    ///
    /// * `molecule` - Molecule to validate
    ///
    /// # Returns
    ///
    /// CheckMolecule instance ready for validation
    ///
    /// # Errors
    ///
    /// Returns error if molecule is missing required components
    pub fn new(molecule: &'a Molecule) -> Result<Self> {
        // No molecular hash?
        if molecule.molecular_hash.is_none() {
            return Err(KnishIOError::MolecularHashMissing);
        }

        // No atoms?
        if molecule.atoms.is_empty() {
            return Err(KnishIOError::AtomsMissing);
        }

        // Check atom indexes
        for atom in &molecule.atoms {
            if atom.index.is_none() {
                return Err(KnishIOError::AtomIndex);
            }
        }

        Ok(CheckMolecule { molecule })
    }

    /// Comprehensive verification of the molecule
    ///
    /// Runs all validation checks in sequence, matching the JavaScript implementation.
    ///
    /// # Arguments
    ///
    /// * `sender_wallet` - Optional sender wallet for balance validation
    ///
    /// # Returns
    ///
    /// True if all validations pass, error otherwise
    pub fn verify(&self, sender_wallet: Option<&Wallet>) -> Result<bool> {
        // Run all validation checks in order (matching JS CheckMolecule.verify)
        self.molecular_hash()?;
        self.ots()?;
        self.payload_checks(sender_wallet)
    }

    /// Every check `verify` runs except the WOTS+ signature (`ots`): the molecular hash, then
    /// batch ID, ContinuID and all isotope rules. For callers that have already run `ots()` on
    /// this same molecule (the validator's Tier 2); it proves nothing about authorship.
    pub fn verify_payload(&self, sender_wallet: Option<&Wallet>) -> Result<bool> {
        self.molecular_hash()?;
        self.payload_checks(sender_wallet)
    }

    /// The checks after the signature, in `verify`'s order.
    fn payload_checks(&self, sender_wallet: Option<&Wallet>) -> Result<bool> {
        self.batch_id()?;
        self.continu_id()?;
        self.isotope_m()?;
        self.isotope_t()?;
        self.isotope_c()?;
        self.isotope_u()?;
        self.isotope_i()?;
        self.isotope_r()?;
        self.isotope_p()?;
        self.isotope_a()?;
        self.isotope_b()?;
        self.isotope_f()?;
        self.isotope_v(sender_wallet)?;

        Ok(true)
    }

    /// Validate ContinuID requirements
    ///
    /// Equivalent to CheckMolecule.continuId() in JavaScript
    fn continu_id(&self) -> Result<bool> {
        let first_atom = &self.molecule.atoms[0];

        if first_atom.token == "USER" && self.get_isotopes(&[Isotope::I]).is_empty() {
            return Err(KnishIOError::AtomsMissing);
        }

        Ok(true)
    }

    /// Validate batch ID consistency
    ///
    /// Equivalent to CheckMolecule.batchId() in JavaScript
    fn batch_id(&self) -> Result<bool> {
        if !self.molecule.atoms.is_empty() {
            let signing_atom = &self.molecule.atoms[0];

            if signing_atom.isotope == Isotope::V && signing_atom.batch_id.is_some() {
                let atoms = self.get_isotopes(&[Isotope::V]);
                let remainder_atom = &atoms[atoms.len() - 1];

                if signing_atom.batch_id != remainder_atom.batch_id {
                    return Err(KnishIOError::BatchId);
                }

                for atom in &atoms {
                    if atom.batch_id.is_none() {
                        return Err(KnishIOError::BatchId);
                    }
                }
            }

            return Ok(true);
        }

        Err(KnishIOError::BatchId)
    }

    /// Validate Identity isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeI() in JavaScript
    fn isotope_i(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::I]) {
            if atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            if atom.index == Some(0) {
                return Err(KnishIOError::AtomIndex);
            }
        }

        Ok(true)
    }

    /// Validate Authorization isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeU() in JavaScript. A first login is signed by a fresh
    /// AUTH wallet; a returning user's login is signed by the USER wallet at its ContinuID pointer.
    fn isotope_u(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::U]) {
            if atom.token != "AUTH" && atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            if atom.index != Some(0) {
                return Err(KnishIOError::AtomIndex);
            }
        }

        Ok(true)
    }

    /// Validate Metadata isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeM() in JavaScript
    fn isotope_m(&self) -> Result<bool> {
        let policy_array = ["readPolicy", "writePolicy"];

        for atom in self.get_isotopes(&[Isotope::M]) {
            if atom.meta.is_empty() {
                return Err(KnishIOError::MetaMissing);
            }

            if atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            let metas = Meta::aggregate_meta(&atom.meta);

            for key in &policy_array {
                if let Some(policy_json) = metas.get(*key) {
                    let policy: HashMap<String, serde_json::Value> =
                        serde_json::from_str(policy_json)
                            .map_err(|_| KnishIOError::PolicyInvalid)?;

                    for (policy_name, policy_value) in policy {
                        if !policy_array.contains(&policy_name.as_str()) {
                            if !metas.contains_key(&policy_name) {
                                return Err(KnishIOError::PolicyInvalid);
                            }

                            if let Some(values) = policy_value.as_array() {
                                for value in values {
                                    if let Some(val_str) = value.as_str() {
                                        if !Wallet::is_bundle_hash(val_str)
                                            && !["all", "self"].contains(&val_str)
                                        {
                                            return Err(KnishIOError::PolicyInvalid);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(true)
    }

    /// Validate Creation isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeC() in JavaScript
    fn isotope_c(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::C]) {
            if atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            if atom.index != Some(0) {
                return Err(KnishIOError::AtomIndex);
            }
        }

        Ok(true)
    }

    /// Validate Token isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeT() in JavaScript
    fn isotope_t(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::T]) {
            let meta = atom.aggregated_meta();
            let meta_type = atom.meta_type.as_deref().unwrap_or("").to_lowercase();

            if meta_type == "wallet" {
                for key in &["position", "bundle"] {
                    if !meta.contains_key(*key)
                        || meta.get(*key).unwrap_or(&String::new()).is_empty()
                    {
                        return Err(KnishIOError::MetaMissing);
                    }
                }
            }

            if !meta.contains_key("token") || meta.get("token").unwrap_or(&String::new()).is_empty()
            {
                return Err(KnishIOError::MetaMissing);
            }

            if atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            if atom.index != Some(0) {
                return Err(KnishIOError::AtomIndex);
            }
        }

        Ok(true)
    }

    /// Validate Rule isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeR() in JavaScript
    fn isotope_r(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::R]) {
            let metas = atom.aggregated_meta();

            if let Some(policy_json) = metas.get("policy") {
                let policy: HashMap<String, serde_json::Value> =
                    serde_json::from_str(policy_json).map_err(|_| KnishIOError::MetaMissing)?;

                for key in policy.keys() {
                    if !["read", "write"].contains(&key.as_str()) {
                        return Err(KnishIOError::MetaMissing);
                    }
                }
            }

            if let Some(rule_json) = metas.get("rule") {
                let rules: serde_json::Value =
                    serde_json::from_str(rule_json).map_err(|_| KnishIOError::MetaMissing)?;

                if !rules.is_array() {
                    return Err(KnishIOError::MetaMissing);
                }

                let rules_array = rules.as_array().unwrap();

                if rules_array.is_empty() {
                    return Err(KnishIOError::MetaMissing);
                }

                // Validate individual rules using Rule::from_object (equivalent to Rule.toObject in JS)
                for rule_data in rules_array {
                    // Validate that each rule can be properly parsed using Rule::from_object
                    Rule::from_object(rule_data).map_err(|_| KnishIOError::MetaMissing)?;
                }
            }
        }

        Ok(true)
    }

    /// Validate Peering isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeP() in JavaScript
    fn isotope_p(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::P]) {
            if atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            let metas = Meta::aggregate_meta(&atom.meta);

            match metas.get("peerHost") {
                Some(host) if !host.is_empty() => {}
                _ => return Err(KnishIOError::MetaMissing),
            }
        }

        Ok(true)
    }

    /// Validate Append-request isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeA() in JavaScript
    fn isotope_a(&self) -> Result<bool> {
        for atom in self.get_isotopes(&[Isotope::A]) {
            if atom.token != "USER" {
                return Err(KnishIOError::WrongTokenType);
            }

            if atom.meta_type.as_deref().unwrap_or("").is_empty() {
                return Err(KnishIOError::MetaMissing);
            }

            if atom.meta_id.as_deref().unwrap_or("").is_empty() {
                return Err(KnishIOError::MetaMissing);
            }

            let metas = Meta::aggregate_meta(&atom.meta);

            match metas.get("action") {
                Some(action) if !action.is_empty() => {}
                _ => return Err(KnishIOError::MetaMissing),
            }
        }

        Ok(true)
    }

    /// Validate Buffer/Exchange isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeB() in JavaScript.
    ///
    /// Buffer molecules are cross-isotope: their V atoms do not balance on their own
    /// because a B atom absorbs the difference. `isotope_v` therefore skips its V-only
    /// conservation checks whenever B (or F) atoms are present, and conservation is
    /// enforced here instead, over the combined V+B set.
    fn isotope_b(&self) -> Result<bool> {
        let isotope_b = self.get_isotopes(&[Isotope::B]);

        if isotope_b.is_empty() {
            return Ok(true);
        }

        for atom in &isotope_b {
            // B atoms must reference a wallet bundle
            if atom.meta_type.as_deref() != Some("walletBundle") {
                return Err(KnishIOError::MetaMissing);
            }

            if atom.meta_id.as_deref().unwrap_or("").is_empty() {
                return Err(KnishIOError::MetaMissing);
            }

            // Value must be parseable as a number
            let value: f64 = match atom.value.as_ref().map(|v| v.parse::<f64>()) {
                Some(Ok(parsed)) if !parsed.is_nan() => parsed,
                _ => return Err(KnishIOError::TransferMalformed),
            };
            let _ = value;
        }

        // V+B balance conservation: sum of all V and B atom values must equal zero
        let v_atoms = self.get_isotopes(&[Isotope::V]);
        if !v_atoms.is_empty() {
            let sum: f64 = v_atoms
                .iter()
                .chain(isotope_b.iter())
                .filter_map(|a| a.value.as_ref().and_then(|v| v.parse::<f64>().ok()))
                .filter(|v| !v.is_nan())
                .sum();

            if sum != 0.0 {
                return Err(KnishIOError::TransferUnbalanced);
            }
        }

        Ok(true)
    }

    /// Validate Fusion/NFT isotope atoms
    ///
    /// Equivalent to CheckMolecule.isotopeF() in JavaScript.
    ///
    /// Mirrors `isotope_b` and additionally forbids negative values. Must stay paired with
    /// the `has_cross_isotope` gate in `isotope_v`, which is keyed on B *or* F: without
    /// this check an F-isotope molecule would skip V-only conservation with nothing
    /// validating V+F conservation in its place.
    fn isotope_f(&self) -> Result<bool> {
        let isotope_f = self.get_isotopes(&[Isotope::F]);

        if isotope_f.is_empty() {
            return Ok(true);
        }

        for atom in &isotope_f {
            // F atoms must reference a wallet bundle
            if atom.meta_type.as_deref() != Some("walletBundle") {
                return Err(KnishIOError::MetaMissing);
            }

            if atom.meta_id.as_deref().unwrap_or("").is_empty() {
                return Err(KnishIOError::MetaMissing);
            }

            let value: f64 = match atom.value.as_ref().map(|v| v.parse::<f64>()) {
                Some(Ok(parsed)) if !parsed.is_nan() => parsed,
                _ => return Err(KnishIOError::TransferMalformed),
            };

            if value < 0.0 {
                return Err(KnishIOError::TransferMalformed);
            }
        }

        // V+F balance conservation: sum of all V and F atom values must equal zero
        let v_atoms = self.get_isotopes(&[Isotope::V]);
        if !v_atoms.is_empty() {
            let sum: f64 = v_atoms
                .iter()
                .chain(isotope_f.iter())
                .filter_map(|a| a.value.as_ref().and_then(|v| v.parse::<f64>().ok()))
                .filter(|v| !v.is_nan())
                .sum();

            if sum != 0.0 {
                return Err(KnishIOError::TransferUnbalanced);
            }
        }

        Ok(true)
    }

    /// Validate Value isotope atoms (transfer validation)
    ///
    /// Equivalent to CheckMolecule.isotopeV() in JavaScript
    fn isotope_v(&self, sender_wallet: Option<&Wallet>) -> Result<bool> {
        let isotope_v = self.get_isotopes(&[Isotope::V]);

        if isotope_v.is_empty() {
            return Ok(true);
        }

        // B/F isotope molecules have V-atoms that don't sum to zero on their own (the B/F
        // atom absorbs the difference), so the plain V-conservation check is skipped when a
        // cross-isotope is present — mirroring JS CheckMolecule's `!hasCrossIsotope` gate.
        let has_cross_isotope = !self.get_isotopes(&[Isotope::B, Isotope::F]).is_empty();

        let first_atom = &self.molecule.atoms[0];

        // Handle simple 2-atom transfer case (plain V-debit + V-remainder).
        //
        // Gated on !has_cross_isotope to mirror JS CheckMolecule.js:507. A buffer deposit
        // is [V, B, V] — two V atoms with a V first atom — so it would otherwise enter this
        // branch and return early. That happened to yield the right answer, but by a
        // shape coincidence rather than by the cross-isotope rule; a withdraw ([B, V, B])
        // has the same conservation semantics and does not match this shape at all.
        // Skipping the branch entirely for B/F molecules makes both directions take the
        // same path, which is what makes the behaviour isotope-driven instead of
        // shape-driven.
        if !has_cross_isotope && first_atom.isotope == Isotope::V && isotope_v.len() == 2 {
            let end_atom = &isotope_v[isotope_v.len() - 1];

            if first_atom.token != end_atom.token {
                return Err(KnishIOError::TransferMismatched);
            }

            let end_value: f64 = end_atom
                .value
                .as_ref()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);

            if end_value < 0.0 {
                return Err(KnishIOError::TransferMalformed);
            }

            // A plain 2-atom V transfer (no B/F isotope to absorb the difference) must
            // balance to zero, mirroring JS CheckMolecule.isotopeV's firstAtom+endAtom sum.
            if !has_cross_isotope {
                let first_value: f64 = first_atom
                    .value
                    .as_ref()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0.0);
                if first_value + end_value != 0.0 {
                    return Err(KnishIOError::TransferUnbalanced);
                }
            }

            return Ok(true);
        }

        let mut sum = 0.0;

        for (index, atom) in self.molecule.atoms.iter().enumerate() {
            // Not V? Next...
            if atom.isotope != Isotope::V {
                continue;
            }

            // Making sure we're in number land
            let value: f64 = atom
                .value
                .as_ref()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);

            if value.is_nan() {
                return Err(KnishIOError::Custom("Invalid isotope V values".to_string()));
            }

            // Making sure all V atoms of the same token
            if atom.token != first_atom.token {
                return Err(KnishIOError::TransferMismatched);
            }

            // Checking non-primary atoms
            if index > 0 {
                // Negative V atom in a non-primary position?
                if value < 0.0 {
                    return Err(KnishIOError::TransferMalformed);
                }

                // Cannot be sending and receiving from the same address
                if atom.wallet_address == first_atom.wallet_address {
                    return Err(KnishIOError::TransferToSelf);
                }
            }

            // Adding this Atom's value to the total sum
            sum += value;
        }

        // V-only conservation: all V atoms must sum to zero (skip for B/F cross-isotope,
        // where the balancing atom is a different isotope and conservation is enforced by
        // isotope_b()/isotope_f() instead).
        //
        // This gate was missing, which is what rejected buffer WITHDRAWALS: a withdraw is
        // [B, V, B], so its first atom is B, it never enters the two-V branch above, and it
        // fell through to here where a lone V atom cannot sum to zero. Deposits ([V, B, V])
        // entered that branch and returned early, so only one direction ever failed.
        if !has_cross_isotope && sum != 0.0 {
            return Err(KnishIOError::TransferUnbalanced);
        }

        // If we're provided with a senderWallet argument, we can perform additional checks
        if let Some(sender) = sender_wallet {
            let value: f64 = first_atom
                .value
                .as_ref()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);

            if value.is_nan() {
                return Err(KnishIOError::Custom("Invalid isotope V values".to_string()));
            }

            let remainder = sender.balance_as_i128() as f64 + value;

            // Is there enough balance to send?
            if remainder < 0.0 {
                return Err(KnishIOError::TransferBalance);
            }

            // Does the remainder match what should be there in the source wallet, if provided?
            // Skip for cross-isotope (B/F) — conservation is validated by isotope_b()/isotope_f()
            if !has_cross_isotope && remainder != sum {
                return Err(KnishIOError::TransferRemainder);
            }
        }
        // Without a sender wallet only V-only conservation (above) applies: the validator and
        // verify_from_server_data check served transfers this way, and a transfer's last V atom is
        // its remainder, which is normally non-zero.

        Ok(true)
    }

    /// Verify molecular hash integrity
    ///
    /// Equivalent to CheckMolecule.molecularHash() in JavaScript
    fn molecular_hash(&self) -> Result<bool> {
        let computed_hash = Atom::hash_atoms(&self.molecule.atoms, "base17")?;

        if let Some(ref stored_hash) = self.molecule.molecular_hash {
            if stored_hash != &computed_hash {
                return Err(KnishIOError::MolecularHashMismatch);
            }
        }

        Ok(true)
    }

    /// Verify one-time signature (OTS)
    ///
    /// Equivalent to CheckMolecule.ots() in JavaScript
    pub fn ots(&self) -> Result<bool> {
        // The declared hash must be exactly 64 base-17 characters before any chain work
        // (docs/OTS_V2_SPECIFICATION.md §5, step 0).
        if !self
            .molecule
            .molecular_hash
            .as_deref()
            .is_some_and(crate::crypto::is_signable_hash)
        {
            return Err(KnishIOError::SignatureMalformed);
        }

        // Convert Hm to numeric notation via EnumerateMolecule(Hm)
        let normalized_hash = self.molecule.normalized_hash()?;

        // Rebuilding OTS out of all the atoms
        let mut ots = String::new();
        for atom in &self.molecule.atoms {
            if let Some(ref fragment) = atom.ots_fragment {
                ots.push_str(fragment);
            }
        }

        // OTS v1 is 2048 hex characters (16 chains), OTS v2 8192 (64 chains); anything else is
        // the compressed (base64) form, and the decoded length decides the version
        if ots.len() != 2048 && ots.len() != 8192 {
            // Attempting decompression
            ots = Self::base64_to_hex(&ots)?;

            // Still neither size? That's a failure
            if ots.len() != 2048 && ots.len() != 8192 {
                return Err(KnishIOError::SignatureMalformed);
            }
        }

        // WOTS+ verification hashes chunk i (8 + normalized_hash[i]) times, the opposite of
        // signing's (8 - normalizedHash[i]); kcore advances every chain in one call, and on
        // None the SDK loop below runs unchanged.
        let kcore_fragments = crate::kcore::chains_hex_signed(
            &ots,
            normalized_hash
                .iter()
                .take(ots.len() / 128)
                .map(|&n| 8 + i32::from(n)),
        );
        let key_fragments = if let Some(fragments) = kcore_fragments {
            fragments
        } else {
            // Subdivide the signature into segments of 128 characters: 16 (v1) or 64 (v2)
            let ots_chunks = Self::chunk_substr(&ots, 128);

            let mut key_fragments = String::new();

            for (index, chunk) in ots_chunks.iter().enumerate() {
                let mut working_chunk = chunk.clone();

                // WOTS+ verification: condition should be 8 + normalized_hash[index]
                // This is opposite of signing which uses (8 - normalizedHash[index])
                // normalized_hash[index] is -8 to 8, so condition is 0 to 16
                let condition = (8 + normalized_hash[index] as i32) as usize;
                for _ in 0..condition {
                    working_chunk = shake256(&working_chunk, 512);
                }

                key_fragments.push_str(&working_chunk);
            }
            key_fragments
        };

        // The recovered chain endpoints are the signer's public key fragments; digest and address
        // follow generate_address (docs/OTS_V2_SPECIFICATION.md §3):
        // 1. Create digest from key_fragments (8192 bits)
        // 2. Create address from digest (256 bits)

        // Absorb the recovered public fragments into the sponge to receive the digest Dk
        let digest = shake256(&key_fragments, 8192);

        // Squeeze 256 bits (64 hex characters) that should match the sender's wallet address
        let address = shake256(&digest, 256);

        // The recovered address must be the address the signing atom claims. No atom meta may
        // substitute another wallet's address.
        if address != self.molecule.atoms[0].wallet_address {
            return Err(KnishIOError::SignatureMismatch);
        }

        Ok(true)
    }

    /// Helper method to get atoms by isotope type(s)
    fn get_isotopes(&self, isotopes: &[Isotope]) -> Vec<&Atom> {
        self.molecule
            .atoms
            .iter()
            .filter(|atom| isotopes.contains(&atom.isotope))
            .collect()
    }

    /// Convert base64 to hexadecimal string
    fn base64_to_hex(base64_str: &str) -> Result<String> {
        use base64::{engine::general_purpose, Engine as _};

        let decoded = general_purpose::STANDARD
            .decode(base64_str)
            .map_err(|_| KnishIOError::SignatureMalformed)?;

        Ok(hex::encode(decoded))
    }

    /// Split string into chunks of specified size
    fn chunk_substr(string: &str, size: usize) -> Vec<String> {
        let mut chunks = Vec::new();
        let mut chars = string.chars();

        loop {
            let chunk: String = chars.by_ref().take(size).collect();
            if chunk.is_empty() {
                break;
            }
            chunks.push(chunk);
        }

        chunks
    }

    /// Validators return createdAt as an RFC 3339 string; molecules are signed over epoch milliseconds.
    fn normalize_created_at(value: Option<&Value>) -> Option<String> {
        match value? {
            Value::Number(n) => n.as_i64().map(|v| v.to_string()),
            Value::String(s) if s.is_empty() => None,
            Value::String(s) if s.bytes().all(|b| b.is_ascii_digit()) => Some(s.clone()),
            Value::String(s) if s.as_bytes().get(10) == Some(&b'T') => Some(
                chrono::DateTime::parse_from_rfc3339(s)
                    .map(|dt| dt.timestamp_millis().to_string())
                    .unwrap_or_else(|_| s.clone()),
            ),
            Value::String(s) => Some(s.clone()),
            _ => None,
        }
    }

    /// Reconstruct a Molecule from server-side GraphQL response data.
    ///
    /// Maps server field names to SDK field names:
    /// - `tokenSlug` / `token` → `token`
    /// - `metasJson` (JSON string) → `meta` (array of key-value pairs)
    /// - `bundleHash` → `bundle`
    ///
    /// Equivalent to CheckMolecule.fromServerData() in JavaScript.
    pub fn from_server_data(molecule_data: &Value) -> Result<Molecule> {
        let molecular_hash = molecule_data
            .get("molecularHash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let bundle_hash = molecule_data
            .get("bundleHash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let cell_slug = molecule_data
            .get("cellSlug")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let status = molecule_data
            .get("status")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let created_at = Self::normalize_created_at(molecule_data.get("createdAt"));

        // Map server atoms to SDK atom JSON format
        let mapped_atoms: Vec<Value> = molecule_data.get("atoms")
            .and_then(|v| v.as_array())
            .map(|atoms| {
                atoms.iter().map(|server_atom| {
                    // Parse metasJson into meta array
                    let meta = Self::parse_metas_json(server_atom);

                    // Map tokenSlug → token (server uses tokenSlug)
                    let token = server_atom.get("tokenSlug")
                        .and_then(|v| v.as_str())
                        .or_else(|| server_atom.get("token").and_then(|v| v.as_str()))
                        .unwrap_or_default();

                    // Map value to string (server may send as number)
                    let value = if let Some(v) = server_atom.get("value") {
                        if v.is_null() {
                            Value::Null
                        } else if let Some(s) = v.as_str() {
                            Value::String(s.to_string())
                        } else {
                            Value::String(v.to_string())
                        }
                    } else {
                        Value::Null
                    };

                    serde_json::json!({
                        "position": server_atom.get("position").and_then(|v| v.as_str()).unwrap_or_default(),
                        "walletAddress": server_atom.get("walletAddress").and_then(|v| v.as_str()).unwrap_or_default(),
                        "isotope": server_atom.get("isotope").and_then(|v| v.as_str()).unwrap_or_default(),
                        "token": token,
                        "value": value,
                        "batchId": server_atom.get("batchId").and_then(|v| v.as_str()),
                        "metaType": server_atom.get("metaType").and_then(|v| v.as_str()),
                        "metaId": server_atom.get("metaId").and_then(|v| v.as_str()),
                        "meta": meta,
                        "index": server_atom.get("index").and_then(|v| v.as_u64()),
                        "otsFragment": server_atom.get("otsFragment").and_then(|v| v.as_str()),
                        "createdAt": Self::normalize_created_at(server_atom.get("createdAt")),
                        "version": server_atom.get("version").and_then(|v| v.as_str()),
                    })
                }).collect()
            })
            .unwrap_or_default();

        // Build molecule JSON in SDK format
        let molecule_json = serde_json::json!({
            "molecularHash": molecular_hash,
            "bundle": bundle_hash,
            "cellSlug": cell_slug,
            "status": status,
            "createdAt": created_at,
            "atoms": mapped_atoms,
        });

        let options = crate::types::MoleculeFromJsonOptions {
            include_validation_context: false,
            validate_structure: false,
            strict_mode: false,
        };

        Molecule::from_json(&molecule_json, options)
    }

    /// Parse metasJson field from a server atom into a meta array.
    ///
    /// Server atoms carry metadata as a JSON string in `metasJson`.
    /// This parses it into the `[{key, value}]` format the SDK expects. Values keep null
    /// and strings as they are; numbers and booleans become their JavaScript `String()`
    /// form.
    fn parse_metas_json(server_atom: &Value) -> Vec<Value> {
        let metas_json = match server_atom.get("metasJson").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return Vec::new(),
        };

        match serde_json::from_str::<Value>(metas_json) {
            Ok(Value::Array(arr)) => arr
                .into_iter()
                .map(|mut item| {
                    if let Some(value) = item.get_mut("value") {
                        *value = Self::served_meta_value(value);
                    }
                    item
                })
                .collect(),
            Ok(Value::Object(obj)) => {
                // Object format {key1: val1, ...} → [{key, value}]
                obj.into_iter()
                    .map(|(key, value)| {
                        serde_json::json!({
                            "key": key,
                            "value": Self::served_meta_value(&value)
                        })
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    /// A served meta value as the SDK's client format holds it: null and strings unchanged,
    /// numbers and booleans as JavaScript `String(v)`; other values are left for the atom
    /// parser to skip.
    fn served_meta_value(value: &Value) -> Value {
        match value {
            Value::Bool(b) => Value::String(b.to_string()),
            Value::Number(n) => Value::String(Self::js_number_string(n)),
            other => other.clone(),
        }
    }

    /// JavaScript `String(n)` for a JSON number: integers as decimal, whole-valued floats
    /// without a fraction (`1.0` → `"1"`), other floats in shortest round-trip form.
    fn js_number_string(n: &serde_json::Number) -> String {
        if n.is_i64() || n.is_u64() {
            return n.to_string();
        }
        match n.as_f64() {
            Some(f) if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e21 => format!("{f:.0}"),
            Some(f) => f.to_string(),
            None => n.to_string(),
        }
    }

    /// Verify a molecule reconstructed from server-side GraphQL data.
    ///
    /// Reconstructs the molecule from server data and runs full verification
    /// (molecular hash + OTS signature). Returns a result object indicating
    /// success or failure with error details.
    ///
    /// Equivalent to CheckMolecule.verifyFromServerData() in JavaScript.
    pub fn verify_from_server_data(molecule_data: &Value) -> MoleculeIntegrityResult {
        let molecular_hash = molecule_data
            .get("molecularHash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        match Self::try_verify_server_data(molecule_data) {
            Ok(_) => MoleculeIntegrityResult {
                molecular_hash,
                verified: true,
                error: None,
            },
            Err(e) => MoleculeIntegrityResult {
                molecular_hash,
                verified: false,
                error: Some(e.to_string()),
            },
        }
    }

    /// `verify_from_server_data`, then require the signer to be `expected_signer_address`.
    ///
    /// The signature binds only the one-time address in `atoms[0].walletAddress`; the
    /// molecule's `bundle` is copied unsigned from the server, so the signer address is the
    /// only identity this check can prove. Addresses compare as lowercase hex.
    pub fn verify_from_server_data_expecting(
        molecule_data: &Value,
        expected_signer_address: &str,
    ) -> MoleculeIntegrityResult {
        let molecular_hash = molecule_data
            .get("molecularHash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let error = match Self::try_verify_server_data(molecule_data) {
            Ok(molecule) => {
                let signer = molecule
                    .atoms
                    .first()
                    .map(|atom| atom.wallet_address.to_lowercase());
                if signer.as_deref() == Some(expected_signer_address.to_lowercase().as_str()) {
                    None
                } else {
                    Some("Signer address does not match the expected address".to_string())
                }
            }
            Err(e) => Some(e.to_string()),
        };

        MoleculeIntegrityResult {
            molecular_hash,
            verified: error.is_none(),
            error,
        }
    }

    /// `verify_from_server_data` for many molecules, results in input order. With the `parallel`
    /// feature and at least PARALLEL_MIN_MOLECULES inputs it runs on the current rayon pool (the
    /// global pool, or the caller's via `ThreadPool::install`); otherwise sequentially. It blocks
    /// the calling thread either way: from async code call it inside `spawn_blocking`.
    pub fn verify_from_server_data_batch(molecules: &[&Value]) -> Vec<MoleculeIntegrityResult> {
        #[cfg(feature = "parallel")]
        if molecules.len() >= PARALLEL_MIN_MOLECULES {
            use rayon::prelude::*;
            return molecules
                .par_iter()
                .map(|m| Self::verify_from_server_data(m))
                .collect();
        }
        molecules
            .iter()
            .map(|m| Self::verify_from_server_data(m))
            .collect()
    }

    /// Internal helper that attempts verification and returns the verified molecule.
    ///
    /// Validators before 0.8.5 do not serve atom versions, so when the hash mismatches and
    /// no served atom carries a version, the molecule is retried with each version in
    /// `UNSERVED_ATOM_VERSIONS` on every atom; the first verified result wins, otherwise
    /// the last failure is returned.
    fn try_verify_server_data(molecule_data: &Value) -> Result<Molecule> {
        let molecule = Self::from_server_data(molecule_data)?;
        let first = Self::verify_molecule(&molecule);
        if !matches!(first, Err(KnishIOError::MolecularHashMismatch))
            || Self::has_served_atom_version(molecule_data)
        {
            return first.map(|()| molecule);
        }
        let mut result = first;
        for version in crate::versions::UNSERVED_ATOM_VERSIONS {
            let mut retried = Self::from_server_data(molecule_data)?;
            for atom in &mut retried.atoms {
                atom.version = Some(version.to_string());
            }
            result = Self::verify_molecule(&retried);
            if result.is_ok() {
                return Ok(retried);
            }
        }
        result.map(|()| molecule)
    }

    fn verify_molecule(molecule: &Molecule) -> Result<()> {
        CheckMolecule::new(molecule)?.verify(None).map(|_| ())
    }

    fn has_served_atom_version(molecule_data: &Value) -> bool {
        molecule_data
            .get("atoms")
            .and_then(|v| v.as_array())
            .is_some_and(|atoms| {
                atoms
                    .iter()
                    .any(|a| a.get("version").is_some_and(|v| !v.is_null()))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atom::{Atom, AtomCreateParams};
    use crate::types::Isotope;

    #[test]
    fn test_check_molecule_creation() {
        let mut molecule = Molecule::new();
        molecule.molecular_hash = Some("test_hash".to_string());

        // Add a test atom
        let atom = Atom::create(AtomCreateParams {
            position: Some("test_position".to_string()),
            wallet_address: Some("test_address".to_string()),
            isotope: Isotope::V,
            token: Some("TEST".to_string()),
            value: Some(100.0),
            index: Some(0),
            ..Default::default()
        });
        molecule.atoms.push(atom);

        let check_molecule = CheckMolecule::new(&molecule);
        assert!(check_molecule.is_ok());
    }

    #[test]
    fn test_missing_molecular_hash() {
        let molecule = Molecule::new();
        let check_molecule = CheckMolecule::new(&molecule);
        assert!(matches!(
            check_molecule.unwrap_err(),
            KnishIOError::MolecularHashMissing
        ));
    }

    #[test]
    fn test_missing_atoms() {
        let mut molecule = Molecule::new();
        molecule.molecular_hash = Some("test_hash".to_string());

        let check_molecule = CheckMolecule::new(&molecule);
        assert!(matches!(
            check_molecule.unwrap_err(),
            KnishIOError::AtomsMissing
        ));
    }

    #[test]
    fn test_chunk_substr() {
        let result = CheckMolecule::chunk_substr("abcdefgh", 3);
        assert_eq!(result, vec!["abc", "def", "gh"]);
    }

    #[test]
    fn verify_payload_skips_only_the_signature() -> Result<()> {
        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/served-molecules.json"))?;

        // otsFragment is not hashed, so a forged signature keeps the molecular hash intact.
        let mut forged = CheckMolecule::from_server_data(&fixture["v1"])?;
        let fragment = forged.atoms[0].ots_fragment.clone().unwrap_or_default();
        let first = if fragment.starts_with('A') { "B" } else { "A" };
        forged.atoms[0].ots_fragment = Some(format!("{first}{}", &fragment[1..]));
        let check = CheckMolecule::new(&forged)?;
        assert!(
            check.verify(None).is_err(),
            "verify must reject a forged signature"
        );
        assert!(
            matches!(check.verify_payload(None), Ok(true)),
            "verify_payload must not check the signature"
        );

        let mut rehashed = CheckMolecule::from_server_data(&fixture["v1"])?;
        rehashed.molecular_hash = Some("0".repeat(64));
        let check = CheckMolecule::new(&rehashed)?;
        assert!(matches!(
            check.verify(None),
            Err(KnishIOError::MolecularHashMismatch)
        ));
        assert!(matches!(
            check.verify_payload(None),
            Err(KnishIOError::MolecularHashMismatch)
        ));
        Ok(())
    }

    #[test]
    fn test_from_server_data_maps_fields() {
        let server_data = serde_json::json!({
            "molecularHash": "abc123",
            "bundleHash": "bundle456",
            "cellSlug": "test_cell",
            "status": "accepted",
            "createdAt": "2026-01-01",
            "atoms": [
                {
                    "position": "pos1",
                    "walletAddress": "addr1",
                    "isotope": "M",
                    "tokenSlug": "USER",
                    "value": null,
                    "metaType": "TestMeta",
                    "metaId": "id1",
                    "metasJson": "[{\"key\":\"name\",\"value\":\"test\"}]",
                    "index": 0,
                    "otsFragment": "frag1"
                }
            ]
        });

        let molecule = CheckMolecule::from_server_data(&server_data).unwrap();
        assert_eq!(molecule.molecular_hash.as_deref(), Some("abc123"));
        assert_eq!(molecule.bundle.as_deref(), Some("bundle456"));
        assert_eq!(molecule.cell_slug.as_deref(), Some("test_cell"));
        assert_eq!(molecule.status.as_deref(), Some("accepted"));
        assert_eq!(molecule.atoms.len(), 1);
        assert_eq!(molecule.atoms[0].token, "USER");
        assert_eq!(molecule.atoms[0].meta_type.as_deref(), Some("TestMeta"));
        assert_eq!(molecule.atoms[0].ots_fragment.as_deref(), Some("frag1"));
        assert_eq!(molecule.atoms[0].meta.len(), 1);
        assert_eq!(molecule.atoms[0].meta[0].key, "name");
        assert_eq!(molecule.atoms[0].meta[0].value.as_deref(), Some("test"));
    }

    #[test]
    fn test_from_server_data_token_slug_fallback() {
        // When tokenSlug is absent, should fall back to token
        let server_data = serde_json::json!({
            "molecularHash": "hash1",
            "atoms": [{
                "position": "p", "walletAddress": "a",
                "isotope": "V", "token": "TEST",
                "index": 0
            }]
        });

        let molecule = CheckMolecule::from_server_data(&server_data).unwrap();
        assert_eq!(molecule.atoms[0].token, "TEST");
    }

    #[test]
    fn test_from_server_data_metas_json_object_format() {
        // metasJson as object {key: value} instead of array
        let server_data = serde_json::json!({
            "molecularHash": "hash2",
            "atoms": [{
                "position": "p", "walletAddress": "a",
                "isotope": "M", "tokenSlug": "USER",
                "metasJson": "{\"color\":\"red\",\"size\":\"large\"}",
                "index": 0
            }]
        });

        let molecule = CheckMolecule::from_server_data(&server_data).unwrap();
        assert_eq!(molecule.atoms[0].meta.len(), 2);
        let meta_keys: Vec<&str> = molecule.atoms[0]
            .meta
            .iter()
            .map(|m| m.key.as_str())
            .collect();
        assert!(meta_keys.contains(&"color"));
        assert!(meta_keys.contains(&"size"));
    }

    #[test]
    fn test_from_server_data_meta_values_null_empty_and_scalars() {
        let metas = |metas_json: &str| {
            let server_data = serde_json::json!({
                "molecularHash": "hash3",
                "atoms": [{
                    "position": "p", "walletAddress": "a",
                    "isotope": "M", "tokenSlug": "USER",
                    "metasJson": metas_json,
                    "index": 0
                }]
            });
            let mut meta = CheckMolecule::from_server_data(&server_data).unwrap().atoms[0]
                .meta
                .clone();
            meta.sort_by(|a, b| a.key.cmp(&b.key));
            meta
        };
        let expected = vec![
            MetaItem::new("b", "true"),
            MetaItem::new("e", ""),
            MetaItem::new("f", "1.5"),
            MetaItem::new("i", "7"),
            MetaItem {
                key: "n".to_string(),
                value: None,
            },
            MetaItem::new("w", "2"),
        ];
        assert_eq!(
            metas(r#"{"n":null,"e":"","i":7,"f":1.5,"w":2.0,"b":true}"#),
            expected
        );
        assert_eq!(
            metas(
                r#"[{"key":"n","value":null},{"key":"e","value":""},{"key":"i","value":7},
                     {"key":"f","value":1.5},{"key":"w","value":2.0},{"key":"b","value":true}]"#
            ),
            expected
        );
    }

    #[test]
    fn test_verify_from_server_data_invalid_hash() {
        // Molecule with mismatched hash should fail verification
        let server_data = serde_json::json!({
            "molecularHash": "wrong_hash",
            "atoms": [{
                "position": "p", "walletAddress": "a",
                "isotope": "V", "token": "TEST",
                "value": "100", "index": 0
            }]
        });

        let result = CheckMolecule::verify_from_server_data(&server_data);
        assert!(!result.verified);
        assert!(result.error.is_some());
        assert_eq!(result.molecular_hash.as_deref(), Some("wrong_hash"));
    }

    #[test]
    fn test_verify_from_server_data_empty_atoms() {
        // Molecule with no atoms should fail
        let server_data = serde_json::json!({
            "molecularHash": "hash",
            "atoms": []
        });

        let result = CheckMolecule::verify_from_server_data(&server_data);
        assert!(!result.verified);
        assert!(result.error.is_some());
    }

    #[test]
    fn test_integrity_report_empty_verified() {
        let report = IntegrityReport {
            verified: true,
            molecules: vec![],
        };
        assert!(report.verified);
        assert!(report.molecules.is_empty());
    }

    // ---------------------------------------------------------------------
    // Cross-isotope validators (isotope_a / isotope_b / isotope_f / isotope_p)
    //
    // These assert on the SPECIFIC error variant, not merely that something
    // errored. A validator that is never observed rejecting is indistinguishable
    // from one that does not exist — and an assertion that accepts any error can
    // pass on an unrelated guard firing first.
    // ---------------------------------------------------------------------

    use crate::types::MetaItem;

    /// Build a checkable molecule from atoms. A non-null molecular_hash is required
    /// or CheckMolecule::new rejects before any isotope method can run.
    fn checkable(atoms: Vec<Atom>) -> Molecule {
        let mut molecule = Molecule::new();
        molecule.molecular_hash = Some("0".repeat(64));
        molecule.atoms = atoms;
        molecule
    }

    fn v_atom(value: f64, address: &str, index: u32) -> Atom {
        Atom::create(AtomCreateParams {
            isotope: Isotope::V,
            position: Some("pos".to_string()),
            wallet_address: Some(address.to_string()),
            token: Some("TESTTOKEN".to_string()),
            value: Some(value),
            index: Some(index),
            ..Default::default()
        })
    }

    fn bundle_atom(
        isotope: Isotope,
        value: f64,
        meta_type: Option<&str>,
        meta_id: Option<&str>,
    ) -> Atom {
        Atom::create(AtomCreateParams {
            isotope,
            position: Some("pos".to_string()),
            wallet_address: Some("addr".to_string()),
            token: Some("TESTTOKEN".to_string()),
            value: Some(value),
            meta_type: meta_type.map(|s| s.to_string()),
            meta_id: meta_id.map(|s| s.to_string()),
            index: Some(0),
            ..Default::default()
        })
    }

    fn user_atom(
        isotope: Isotope,
        token: &str,
        meta_type: Option<&str>,
        meta_id: Option<&str>,
        meta: Vec<MetaItem>,
    ) -> Atom {
        Atom::create(AtomCreateParams {
            isotope,
            position: Some("pos".to_string()),
            wallet_address: Some("addr".to_string()),
            token: Some(token.to_string()),
            meta_type: meta_type.map(|s| s.to_string()),
            meta_id: meta_id.map(|s| s.to_string()),
            meta: Some(meta),
            index: Some(0),
            ..Default::default()
        })
    }

    fn meta_item(key: &str, value: &str) -> MetaItem {
        MetaItem::new(key, value)
    }

    #[test]
    fn test_isotope_b_rejects_wrong_meta_type() {
        let molecule = checkable(vec![bundle_atom(
            Isotope::B,
            5.0,
            Some("wrongType"),
            Some("b1"),
        )]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_b().unwrap_err(),
            KnishIOError::MetaMissing
        ));
    }

    #[test]
    fn test_isotope_b_rejects_missing_meta_id() {
        let molecule = checkable(vec![bundle_atom(
            Isotope::B,
            5.0,
            Some("walletBundle"),
            None,
        )]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_b().unwrap_err(),
            KnishIOError::MetaMissing
        ));
    }

    #[test]
    fn test_isotope_b_rejects_unbalanced_v_plus_b() {
        let molecule = checkable(vec![
            v_atom(-100.0, "src", 0),
            bundle_atom(Isotope::B, 30.0, Some("walletBundle"), Some("b1")),
        ]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_b().unwrap_err(),
            KnishIOError::TransferUnbalanced
        ));
    }

    #[test]
    fn test_isotope_b_accepts_balanced_v_plus_b() {
        // The buffer deposit shape: V(-100) -> B(+30) -> V(+70)
        let molecule = checkable(vec![
            v_atom(-100.0, "src", 0),
            bundle_atom(Isotope::B, 30.0, Some("walletBundle"), Some("b1")),
            v_atom(70.0, "rem", 2),
        ]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(checker.isotope_b().is_ok());
    }

    #[test]
    fn test_isotope_f_rejects_negative_value() {
        let molecule = checkable(vec![bundle_atom(
            Isotope::F,
            -5.0,
            Some("walletBundle"),
            Some("f1"),
        )]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_f().unwrap_err(),
            KnishIOError::TransferMalformed
        ));
    }

    #[test]
    fn test_isotope_f_rejects_unbalanced_v_plus_f() {
        let molecule = checkable(vec![
            v_atom(-100.0, "src", 0),
            bundle_atom(Isotope::F, 30.0, Some("walletBundle"), Some("f1")),
        ]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_f().unwrap_err(),
            KnishIOError::TransferUnbalanced
        ));
    }

    #[test]
    fn test_isotope_a_rejects_non_user_token() {
        let molecule = checkable(vec![user_atom(
            Isotope::A,
            "NOTUSER",
            Some("t"),
            Some("i"),
            vec![meta_item("action", "x")],
        )]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_a().unwrap_err(),
            KnishIOError::WrongTokenType
        ));
    }

    #[test]
    fn test_isotope_a_rejects_missing_action_meta() {
        let molecule = checkable(vec![user_atom(
            Isotope::A,
            "USER",
            Some("t"),
            Some("i"),
            vec![],
        )]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_a().unwrap_err(),
            KnishIOError::MetaMissing
        ));
    }

    #[test]
    fn test_isotope_p_rejects_non_user_token() {
        let molecule = checkable(vec![user_atom(
            Isotope::P,
            "NOTUSER",
            None,
            None,
            vec![meta_item("peerHost", "h")],
        )]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_p().unwrap_err(),
            KnishIOError::WrongTokenType
        ));
    }

    #[test]
    fn test_isotope_p_rejects_missing_peer_host() {
        let molecule = checkable(vec![user_atom(Isotope::P, "USER", None, None, vec![])]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_p().unwrap_err(),
            KnishIOError::MetaMissing
        ));
    }

    /// A returning user's login is signed from the ContinuID pointer with its USER wallet, so a
    /// U-atom may carry AUTH or USER; any other token is still refused.
    #[test]
    fn test_isotope_u_accepts_auth_and_user_tokens_only() -> Result<()> {
        for token in ["AUTH", "USER"] {
            let molecule = checkable(vec![user_atom(Isotope::U, token, None, None, vec![])]);
            let checker = CheckMolecule::new(&molecule)?;
            assert!(checker.isotope_u().is_ok(), "a {token} U-atom must pass");
        }
        let molecule = checkable(vec![user_atom(Isotope::U, "TEST", None, None, vec![])]);
        let checker = CheckMolecule::new(&molecule)?;
        assert!(matches!(
            checker.isotope_u(),
            Err(KnishIOError::WrongTokenType)
        ));
        Ok(())
    }

    /// The cross-isotope bypass must not become a blanket exemption: a plain V-only
    /// transfer that does not conserve value must still be rejected.
    #[test]
    fn test_bypass_not_over_broad_two_atom() {
        let molecule = checkable(vec![v_atom(-100.0, "src", 0), v_atom(30.0, "dst", 1)]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_v(None).unwrap_err(),
            KnishIOError::TransferUnbalanced
        ));
    }

    #[test]
    fn test_bypass_not_over_broad_three_atom() {
        let molecule = checkable(vec![
            v_atom(-100.0, "src", 0),
            v_atom(30.0, "d1", 1),
            v_atom(10.0, "d2", 2),
        ]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(matches!(
            checker.isotope_v(None).unwrap_err(),
            KnishIOError::TransferUnbalanced
        ));
    }

    /// Without a sender wallet only V-only conservation applies: the validator and served-molecule
    /// checks verify transfers this way, and a transfer's last V atom is its non-zero remainder.
    #[test]
    fn test_isotope_v_without_sender_accepts_a_balanced_remainder() {
        let molecule = checkable(vec![
            v_atom(-10.0, "src", 0),
            v_atom(4.0, "dst", 1),
            v_atom(6.0, "rem", 2),
        ]);
        let checker = CheckMolecule::new(&molecule).unwrap();
        assert!(checker.isotope_v(None).is_ok());
        let unbalanced = checkable(vec![
            v_atom(-10.0, "src", 0),
            v_atom(4.0, "dst", 1),
            v_atom(5.0, "rem", 2),
        ]);
        let checker = CheckMolecule::new(&unbalanced).unwrap();
        assert!(matches!(
            checker.isotope_v(None).unwrap_err(),
            KnishIOError::TransferUnbalanced
        ));
    }
}
