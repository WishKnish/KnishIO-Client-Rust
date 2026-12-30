//! What is known about a signed molecule once it was sent, and the receipt that finds it again.
//!
//! A molecule is dispatched once. When its reply is lost the ledger may still have recorded it, so
//! the attempt ends in [`KnishIOError::UnknownOutcome`]. Whatever the answer, no client of this
//! process signs another molecule with that one-time key. [`RecoveryHandle`] carries what
//! is needed to ask the validator later, also after a restart and without a session.

use crate::error::KnishIOError;
use num_bigint::BigUint;
use num_traits::Num;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

/// The digest that binds a recovery secret to one molecule: SHAKE256 (256 bits, lowercase hex) of
/// `knishio-recovery:v1:<molecularHash>:<recoverySecret>`. Only the digest travels with the
/// proposal.
pub fn recovery_digest(molecular_hash: &str, recovery_secret: &str) -> String {
    crate::crypto::shake256(
        &format!("knishio-recovery:v1:{molecular_hash}:{recovery_secret}"),
        256,
    )
}

/// Everything needed to find out what became of one dispatched molecule, or to send the identical
/// bytes again.
///
/// It can be serialized and stored. Keep it as safe as a credential: `recovery_secret` lets its
/// holder ask the validator about this molecule, and `molecule` is the signed request. Neither is
/// shown by `Debug`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryHandle {
    /// The molecular hash, computed before the molecule was sent
    pub molecular_hash: String,
    /// 32 random bytes as lowercase hex, generated for this molecule only
    pub recovery_secret: String,
    /// The validator the molecule was sent to
    pub uri: String,
    /// The cell the molecule was sent to
    pub cell_slug: Option<String>,
    /// The signed `MoleculeInput`, exactly as sent
    pub molecule: Value,
}

impl std::fmt::Debug for RecoveryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryHandle")
            .field("molecular_hash", &self.molecular_hash)
            .field("recovery_secret", &"[REDACTED]")
            .field("uri", &self.uri)
            .field("cell_slug", &self.cell_slug)
            .field("molecule", &"[REDACTED]")
            .finish()
    }
}

impl RecoveryHandle {
    /// A receipt with a fresh secret for `molecule`, or `None` when it carries no molecular hash
    /// (nothing signed, so nothing the ledger could record).
    pub(crate) fn issue(uri: &str, molecule: &Value) -> Option<Self> {
        let molecular_hash = molecule["molecularHash"]
            .as_str()
            .filter(|hash| !hash.is_empty())?;
        let mut secret = [0u8; 32];
        rand::rng().fill_bytes(&mut secret);
        Some(RecoveryHandle {
            molecular_hash: molecular_hash.to_string(),
            recovery_secret: hex::encode(secret),
            uri: uri.to_string(),
            cell_slug: molecule["cellSlug"].as_str().map(str::to_string),
            molecule: molecule.clone(),
        })
    }

    /// The digest sent with the proposal
    pub fn digest(&self) -> String {
        recovery_digest(&self.molecular_hash, &self.recovery_secret)
    }

    /// Whether the molecule is a login (U isotope)
    pub(crate) fn is_login(&self) -> bool {
        self.molecule["atoms"][0]["isotope"] == "U"
    }

    /// Whether the molecule is a login signed by a fresh AUTH wallet. The next login uses another
    /// random position, so this one stands in nobody's way.
    fn is_fresh_login(&self) -> bool {
        self.is_login() && self.molecule["atoms"][0]["token"] == "AUTH"
    }

    /// The one-time key that signed the molecule
    fn signer(&self) -> Signer {
        Signer::new(
            self.molecule["bundle"].as_str().unwrap_or_default(),
            self.position(),
        )
    }

    /// The one-time position that signed the molecule; its hash for a molecule without one
    fn position(&self) -> &str {
        self.molecule["atoms"][0]["position"]
            .as_str()
            .filter(|position| !position.is_empty())
            .unwrap_or(&self.molecular_hash)
    }
}

/// A dispatched molecule whose outcome is not known.
///
/// It may be recorded, refused or never received. Do not sign a replacement: ask
/// `KnishIOClient::resolve_outcome`, or send the identical molecule with
/// `KnishIOClient::resubmit`.
///
/// The client also returns it instead of signing at a position that an earlier molecule used. That
/// molecule may have been refused, rejected or not sent at all; the message says so.
#[derive(Debug, Clone)]
pub struct UnknownOutcome {
    handle: RecoveryHandle,
    reason: String,
    standing: Standing,
    /// An earlier or simultaneous request with the same molecule may have been executed
    doubtful: bool,
}

/// What is known about a signed molecule
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// It may be recorded
    Open,
    /// Signed, but nothing was sent
    Unsent,
    /// The validator refused the request without executing it
    Refused,
    Rejected,
}

impl UnknownOutcome {
    pub(crate) fn new(handle: RecoveryHandle, reason: impl Into<String>) -> Self {
        UnknownOutcome {
            handle,
            reason: reason.into(),
            standing: Standing::Open,
            doubtful: false,
        }
    }

    /// The hash of the molecule
    pub fn molecular_hash(&self) -> &str {
        &self.handle.molecular_hash
    }

    /// The recovery receipt, to resolve the outcome now or after storing it
    pub fn handle(&self) -> &RecoveryHandle {
        &self.handle
    }

    /// Why the outcome is not known, or why the molecule was refused or rejected
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Display for UnknownOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (hash, reason) = (&self.handle.molecular_hash, &self.reason);
        match self.standing {
            Standing::Open => write!(f, "The outcome of molecule {hash} is unknown: {reason}"),
            Standing::Unsent => write!(
                f,
                "Molecule {hash} was signed but not sent ({reason}). Its signing key is used: \
                 resubmit it before signing another molecule"
            ),
            Standing::Refused => write!(
                f,
                "Molecule {hash} was refused ({reason}). Its signing key is used: resubmit it \
                 before signing another molecule"
            ),
            Standing::Rejected => write!(
                f,
                "Molecule {hash} was rejected ({reason}) and the validator still reports its \
                 position. If the reason was temporary (the validator was catching up, had stopped \
                 storing, or the cell was inactive), resubmit it. Otherwise this process cannot use \
                 the position again"
            ),
        }
    }
}

/// A dispatched molecule that the validator refused without executing it: HTTP 400, 401, 403, 404,
/// 413 or 429.
///
/// Its signature was sent, so its one-time key is spent. Send the identical molecule again with
/// `KnishIOClient::resubmit`; the client signs nothing else at that position.
#[derive(Debug, Clone)]
pub struct RefusedMolecule {
    handle: RecoveryHandle,
    reason: String,
}

impl RefusedMolecule {
    pub(crate) fn new(handle: RecoveryHandle, reason: impl Into<String>) -> Self {
        RefusedMolecule {
            handle,
            reason: reason.into(),
        }
    }

    /// The recovery receipt, to send the molecule again now or after storing it
    pub fn handle(&self) -> &RecoveryHandle {
        &self.handle
    }

    /// The refusal, e.g. `HTTP error: 429 Too Many Requests`
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl std::fmt::Display for RefusedMolecule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// A molecule that was signed but could not be sent, e.g. because the validator refused the
/// connection. The ledger has not seen it.
///
/// Its one-time key is spent by the signature. Send the identical molecule with
/// `KnishIOClient::resubmit`; the client signs nothing else at that position.
#[derive(Debug, Clone)]
pub struct UnsentMolecule {
    handle: RecoveryHandle,
    error: KnishIOError,
}

impl UnsentMolecule {
    pub(crate) fn new(handle: RecoveryHandle, error: KnishIOError) -> Self {
        UnsentMolecule { handle, error }
    }

    /// The recovery receipt, to send the molecule now or after storing it
    pub fn handle(&self) -> &RecoveryHandle {
        &self.handle
    }

    /// What prevented sending, e.g. `KnishIOError::Network`
    pub fn error(&self) -> &KnishIOError {
        &self.error
    }
}

impl std::fmt::Display for UnsentMolecule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

/// The validator's decision on a molecule
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerStatus {
    /// Recorded on the ledger
    Accepted,
    /// Refused for good
    Rejected,
    /// Received, not decided yet
    Pending,
    /// The validator could not be asked, does not know the molecule or does not support the
    /// question. This is not a rejection.
    Unknown,
}

/// The answer of `KnishIOClient::resolve_outcome`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoleculeOutcome {
    /// The decision
    pub status: LedgerStatus,
    /// The validator's reason, or why the status is unknown
    pub reason: Option<String>,
}

impl MoleculeOutcome {
    /// Read a `{ molecularHash status reason }` reply about `molecular_hash`. `None` for a null
    /// reply, another molecule or a status outside the contract.
    pub(crate) fn from_reply(reply: &Value, molecular_hash: &str) -> Option<Self> {
        if reply["molecularHash"] != molecular_hash {
            return None;
        }
        let status = match reply["status"].as_str()? {
            "accepted" => LedgerStatus::Accepted,
            "rejected" => LedgerStatus::Rejected,
            "pending" => LedgerStatus::Pending,
            _ => return None,
        };
        Some(MoleculeOutcome {
            status,
            reason: reply["reason"].as_str().map(str::to_string),
        })
    }

    pub(crate) fn unknown(reason: impl Into<String>) -> Self {
        MoleculeOutcome {
            status: LedgerStatus::Unknown,
            reason: Some(reason.into()),
        }
    }

    /// Whether the ledger decided, so the signing position is no longer in doubt
    pub fn is_decided(&self) -> bool {
        matches!(self.status, LedgerStatus::Accepted | LedgerStatus::Rejected)
    }
}

/// Lock a mutex whose data stays valid even if a holder panicked
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A one-time signing key: the identity, and the position as the number the key derivation reads
/// (`crypto::generate_key`), so that another spelling of it is the same key
#[derive(Clone, PartialEq, Eq, Hash)]
struct Signer {
    bundle: String,
    position: String,
}

impl Signer {
    fn new(bundle: &str, position: &str) -> Self {
        let number = |hex: &str| BigUint::from_str_radix(hex, 16);
        let position = number(position)
            .or_else(|_| number(&crate::crypto::shake256(position, 256)))
            .map_or_else(|_| position.to_string(), |number| format!("{number:x}"));
        Signer {
            bundle: bundle.to_lowercase(),
            position,
        }
    }
}

/// The molecule a key signed
struct Spent {
    molecular_hash: String,
    accepted: bool,
}

/// Every signature of this process. A signature spends its one-time key whatever becomes of the
/// molecule, so `spent` only grows, by one small entry per molecule.
#[derive(Default)]
struct Record {
    spent: HashMap<Signer, Spent>,
    /// The molecules without a decision, and the latest rejection of each identity
    attempts: HashMap<Signer, UnknownOutcome>,
}

static RECORD: LazyLock<Mutex<Record>> = LazyLock::new(Mutex::default);

impl Record {
    /// The error that refuses another signature with the key
    fn refusal(&self, signer: &Signer) -> Option<KnishIOError> {
        if let Some(attempt) = self.attempts.get(signer) {
            return Some(attempt.clone().into());
        }
        let spent = self.spent.get(signer)?;
        Some(KnishIOError::PositionUsed {
            position: signer.position.clone(),
            molecular_hash: spent.molecular_hash.clone(),
        })
    }

    /// Record that the key signed this molecule. `true` when that is new.
    ///
    /// # Errors
    ///
    /// The key signed a different molecule.
    fn claim(&mut self, signer: &Signer, molecular_hash: &str) -> Result<bool, KnishIOError> {
        match self.spent.get(signer) {
            None => {
                let spent = Spent {
                    molecular_hash: molecular_hash.to_string(),
                    accepted: false,
                };
                self.spent.insert(signer.clone(), spent);
                Ok(true)
            }
            Some(spent) if spent.molecular_hash == molecular_hash => Ok(false),
            Some(_) => Err(self
                .refusal(signer)
                .unwrap_or(KnishIOError::InvalidResponse)),
        }
    }

    fn accepted(&self, signer: &Signer) -> bool {
        self.spent.get(signer).is_some_and(|spent| spent.accepted)
    }
}

/// Reserve the key of `bundle` at `position` for one molecule and sign it. Checking and reserving is
/// one step, so of two simultaneous calls one signs. Only a failed `sign` frees the key again.
///
/// # Errors
///
/// That of `sign`, or the refusal when the key signed a different molecule before.
pub(crate) fn sign_once<T>(
    bundle: &str,
    position: &str,
    molecular_hash: &str,
    sign: impl FnOnce() -> Result<T, KnishIOError>,
) -> Result<T, KnishIOError> {
    let signer = Signer::new(bundle, position);
    let new = lock(&RECORD).claim(&signer, molecular_hash)?;
    let signed = sign();
    if signed.is_err() && new {
        lock(&RECORD).spent.remove(&signer);
    }
    signed
}

/// The error that refuses a signature of `bundle` at `position`, if that key signed before
pub(crate) fn used_position(bundle: &str, position: &str) -> Option<KnishIOError> {
    lock(&RECORD).refusal(&Signer::new(bundle, position))
}

/// The receipt of a rejected molecule
pub(crate) fn rejected_molecule(molecular_hash: &str) -> Option<RecoveryHandle> {
    lock(&RECORD)
        .attempts
        .values()
        .find(|attempt| {
            attempt.standing == Standing::Rejected && attempt.molecular_hash() == molecular_hash
        })
        .map(|attempt| attempt.handle.clone())
}

/// A client's view of the record of this process: it notes the identities whose molecules the client
/// and its clones handled.
#[derive(Clone, Default)]
pub(crate) struct SentMolecules {
    bundles: Arc<Mutex<HashSet<String>>>,
}

impl SentMolecules {
    fn note(&self, signer: &Signer) {
        let mut bundles = lock(&self.bundles);
        if !bundles.contains(&signer.bundle) {
            bundles.insert(signer.bundle.clone());
        }
    }

    /// The first molecule of `bundle` in this standing, as the error that refuses a new one
    fn first(
        bundle: &str,
        standing: Standing,
        is: impl Fn(&RecoveryHandle) -> bool,
    ) -> Option<KnishIOError> {
        let bundle = bundle.to_lowercase();
        lock(&RECORD)
            .attempts
            .iter()
            .find(|(signer, attempt)| {
                signer.bundle == bundle && attempt.standing == standing && is(&attempt.handle)
            })
            .map(|(_, attempt)| attempt.clone().into())
    }

    /// A login of `bundle` without a known outcome, as the error that refuses to start a competing
    /// one
    pub(crate) fn login_of(&self, bundle: &str) -> Option<KnishIOError> {
        Self::first(bundle, Standing::Open, RecoveryHandle::is_login)
    }

    /// A molecule of `bundle` that was signed but not sent, as the error that refuses a new one
    pub(crate) fn unsent_of(&self, bundle: &str) -> Option<KnishIOError> {
        Self::first(bundle, Standing::Unsent, |_| true)
    }

    /// Keep the receipt of a molecule that was just signed and is not sent yet
    pub(crate) fn signed(&self, handle: &RecoveryHandle, reason: &str) {
        let signer = handle.signer();
        self.note(&signer);
        let mut record = lock(&RECORD);
        let ours = record.claim(&signer, &handle.molecular_hash).is_ok();
        if !ours || record.accepted(&signer) || handle.is_fresh_login() {
            return;
        }
        let mut attempt = UnknownOutcome::new(handle.clone(), reason);
        attempt.standing = Standing::Unsent;
        record.attempts.entry(signer).or_insert(attempt);
    }

    /// The receipts of all molecules the ledger has not decided
    pub(crate) fn undecided(&self) -> Vec<RecoveryHandle> {
        let bundles = lock(&self.bundles).clone();
        lock(&RECORD)
            .attempts
            .iter()
            .filter(|(signer, attempt)| {
                bundles.contains(&signer.bundle) && attempt.standing != Standing::Rejected
            })
            .map(|(_, attempt)| attempt.handle.clone())
            .collect()
    }

    /// Take over a receipt the caller kept: its position is reserved like after the original loss.
    /// What is known about the position already stays.
    pub(crate) fn restore(&self, handle: &RecoveryHandle, reason: &str) {
        let signer = handle.signer();
        self.note(&signer);
        let mut record = lock(&RECORD);
        if record.claim(&signer, &handle.molecular_hash).is_ok() && !record.accepted(&signer) {
            record
                .attempts
                .entry(signer)
                .or_insert_with(|| UnknownOutcome::new(handle.clone(), reason));
        }
    }

    /// `restore` for a molecule about to be sent again: the caller's receipt replaces one kept for
    /// the same molecule.
    ///
    /// # Errors
    ///
    /// The refusal, when the position signed a different molecule.
    pub(crate) fn resend(&self, handle: &RecoveryHandle) -> Result<(), KnishIOError> {
        let signer = handle.signer();
        lock(&RECORD).claim(&signer, &handle.molecular_hash)?;
        self.restore(handle, "the molecule was not sent again");
        if let Some(attempt) = lock(&RECORD).attempts.get_mut(&signer) {
            attempt.handle = handle.clone();
        }
        Ok(())
    }

    /// Reserve the signing position of `handle` before its molecule is sent. The outcome counts as
    /// unknown from here on, so a caller that is cancelled leaves the reservation behind.
    ///
    /// Sending the same molecule again keeps the first receipt.
    ///
    /// # Errors
    ///
    /// The refusal, when the position signed a different molecule.
    pub(crate) fn reserve(&self, handle: RecoveryHandle) -> Result<Dispatch, KnishIOError> {
        let signer = handle.signer();
        self.note(&signer);
        let mut record = lock(&RECORD);
        record.claim(&signer, &handle.molecular_hash)?;
        let earlier = record.attempts.get(&signer).cloned();
        let handle = earlier
            .as_ref()
            .map_or(handle, |earlier| earlier.handle.clone());
        if !record.accepted(&signer) {
            let mut attempt = UnknownOutcome::new(handle.clone(), "no reply was received");
            attempt.doubtful = earlier
                .as_ref()
                .is_some_and(|earlier| earlier.standing == Standing::Open);
            record.attempts.insert(signer.clone(), attempt);
        }
        Ok(Dispatch {
            signer,
            earlier,
            handle,
        })
    }

    /// Record the ledger's decision on the molecule of `handle`
    pub(crate) fn decide(&self, handle: &RecoveryHandle, outcome: &MoleculeOutcome) {
        let signer = handle.signer();
        self.note(&signer);
        decide(signer, handle, outcome);
    }
}

/// The receipt of a decided molecule is kept only for the latest rejection of an identity, which may
/// be sent again. The position itself stays in the record.
fn decide(signer: Signer, handle: &RecoveryHandle, outcome: &MoleculeOutcome) {
    let mut record = lock(&RECORD);
    if record.claim(&signer, &handle.molecular_hash).is_err() {
        return;
    }
    record.attempts.retain(|other, attempt| {
        other.bundle != signer.bundle || attempt.standing != Standing::Rejected
    });
    if outcome.status == LedgerStatus::Accepted {
        record.attempts.remove(&signer);
        if let Some(spent) = record.spent.get_mut(&signer) {
            spent.accepted = true;
        }
    } else if !record.accepted(&signer) {
        let reason = outcome.reason.as_deref().unwrap_or("no reason given");
        let mut attempt = UnknownOutcome::new(handle.clone(), reason);
        attempt.standing = Standing::Rejected;
        record.attempts.insert(signer, attempt);
    }
}

/// One molecule being sent, holding its signing position
pub(crate) struct Dispatch {
    signer: Signer,
    /// What was known about the same molecule before this request
    earlier: Option<UnknownOutcome>,
    handle: RecoveryHandle,
}

impl Dispatch {
    pub(crate) fn handle(&self) -> &RecoveryHandle {
        &self.handle
    }

    /// The ledger decided
    pub(crate) fn decided(self, outcome: &MoleculeOutcome) {
        decide(self.signer, &self.handle, outcome);
    }

    /// No byte of this request left: the position stays reserved
    pub(crate) fn not_sent(self, error: KnishIOError) -> KnishIOError {
        let handle = self.handle.clone();
        self.not_executed(Standing::Unsent, &error.to_string());
        UnsentMolecule::new(handle, error).into()
    }

    /// The validator refused this request without executing it: the position stays reserved
    pub(crate) fn refused(self, reason: String) -> KnishIOError {
        let handle = self.handle.clone();
        self.not_executed(Standing::Refused, &reason);
        RefusedMolecule::new(handle, reason).into()
    }

    /// Record a request that had no effect. What an earlier or simultaneous request with the same
    /// molecule may have done is still what it was: an unknown outcome stays unknown.
    fn not_executed(self, standing: Standing, reason: &str) {
        let mut record = lock(&RECORD);
        let settled = record
            .attempts
            .get(&self.signer)
            .is_none_or(|current| current.doubtful || current.standing == Standing::Rejected);
        if settled {
            return;
        }
        let attempt = match self.earlier {
            Some(earlier) if earlier.standing != Standing::Unsent => earlier,
            _ if self.handle.is_fresh_login() => {
                record.attempts.remove(&self.signer);
                return;
            }
            _ => {
                let mut attempt = UnknownOutcome::new(self.handle, reason);
                attempt.standing = standing;
                attempt
            }
        };
        record.attempts.insert(self.signer, attempt);
    }

    /// Keep the position reserved and report why
    pub(crate) fn unknown(self, reason: String) -> KnishIOError {
        let outcome = UnknownOutcome::new(self.handle, reason);
        let mut record = lock(&RECORD);
        if !record.accepted(&self.signer) {
            record.attempts.insert(self.signer, outcome.clone());
        }
        outcome.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The vector shared by all SDKs and the validator
    #[test]
    fn digest_matches_the_shared_vector() {
        assert_eq!(
            recovery_digest(
                "0340dad0f2eg0cb28e0ae95f218ed1c21b69c00150725da778993692cfgf70aa",
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            "18c0118e040558b2397ebf518dd0c7e26422e42749f9122cc01cd5dd1898edff"
        );
    }

    #[test]
    fn a_receipt_survives_storage_and_never_prints_its_secret() -> Result<(), KnishIOError> {
        let molecule = json!({ "molecularHash": "h", "cellSlug": "c", "atoms": [
            { "position": "p", "otsFragment": "SIGNATURE" }
        ] });
        let handle = RecoveryHandle::issue("http://localhost/graphql", &molecule)
            .ok_or(KnishIOError::MolecularHashMissing)?;
        assert_eq!(handle.recovery_secret.len(), 64);
        let other = RecoveryHandle::issue("http://localhost/graphql", &molecule)
            .ok_or(KnishIOError::MolecularHashMissing)?;
        assert_ne!(
            handle.recovery_secret, other.recovery_secret,
            "single use secrets"
        );

        let stored = serde_json::to_string(&handle)?;
        for key in ["molecularHash", "recoverySecret", "uri", "cellSlug"] {
            assert!(stored.contains(key), "{key} is missing: the stored form");
        }
        assert_eq!(serde_json::from_str::<RecoveryHandle>(&stored)?, handle);

        let error = KnishIOError::from(UnknownOutcome::new(handle.clone(), "timed out"));
        for text in [
            format!("{handle:?}"),
            format!("{error:?}"),
            error.to_string(),
        ] {
            assert!(!text.contains(&handle.recovery_secret), "{text}");
            assert!(!text.contains("SIGNATURE"), "{text}");
        }
        Ok(())
    }
}
