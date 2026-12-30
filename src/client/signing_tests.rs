//! A one-time key signs one molecule. These tests watch every signature the client makes, not only
//! the molecules that reach the validator.

#[path = "../../tests/common/mod.rs"]
mod common;

use super::KnishIOClient;
use crate::auth::AuthToken;
use crate::error::KnishIOError;
use crate::molecule::signatures;
use crate::mutation::create_meta::CreateMetaParams;
use crate::mutation::MutationCreateMeta;
use crate::recovery::{RecoveryHandle, SentMolecules};
use crate::types::MetaItem;
use crate::wallet::Wallet;
use common::{session, write_meta, Fault, HeadMode, Ledger, TestResult};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

type Boxed<T> = Result<T, Box<dyn std::error::Error>>;

/// The door to a ledger. Nothing listens while it is shut, so connections are refused.
struct Door {
    address: SocketAddr,
    ledger: String,
    open: Option<JoinHandle<()>>,
}

impl Door {
    async fn new(ledger: &Ledger) -> Boxed<Door> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let ledger = ledger.url.trim_start_matches("http://");
        Ok(Door {
            address: listener.local_addr()?,
            ledger: ledger.trim_end_matches("/graphql").to_string(),
            open: None,
        })
    }

    fn url(&self) -> String {
        format!("http://{}/graphql", self.address)
    }

    /// Let `requests` requests through, one per connection, then shut before the last reply
    async fn open_for(&mut self, requests: usize) -> Boxed<()> {
        self.shut().await;
        let listener = TcpListener::bind(self.address).await?;
        let ledger = self.ledger.clone();
        self.open = Some(tokio::spawn(async move {
            let mut listener = Some(listener);
            for left in (0..requests).rev() {
                let Some(Ok((mut socket, _))) = (match &listener {
                    Some(listener) => Some(listener.accept().await),
                    None => None,
                }) else {
                    return;
                };
                let reply = forward(&mut socket, &ledger).await.unwrap_or_default();
                if left == 0 {
                    listener = None;
                }
                let _ = socket.write_all(&reply).await;
            }
        }));
        Ok(())
    }

    async fn shut(&mut self) {
        if let Some(open) = self.open.take() {
            open.abort();
            let _ = open.await;
        }
    }
}

/// Pass one request to the ledger and return its reply, which closes the connection
async fn forward(socket: &mut TcpStream, ledger: &str) -> std::io::Result<Vec<u8>> {
    let request = read_message(socket).await?;
    let mut upstream = TcpStream::connect(ledger).await?;
    upstream.write_all(&request).await?;
    let reply = String::from_utf8_lossy(&read_message(&mut upstream).await?).into_owned();
    Ok(reply
        .replacen("\r\n", "\r\nconnection: close\r\n", 1)
        .into_bytes())
}

/// One HTTP message with a content-length
async fn read_message(socket: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut message = Vec::new();
    let mut chunk = [0; 16384];
    loop {
        let head = message.windows(4).position(|w| w == b"\r\n\r\n");
        if let Some(head) = head {
            let headers = String::from_utf8_lossy(&message[..head]).to_lowercase();
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if message.len() >= head + 4 + length {
                return Ok(message);
            }
        }
        match socket.read(&mut chunk).await? {
            0 => return Ok(message),
            read => message.extend_from_slice(&chunk[..read]),
        }
    }
}

/// A client of a registered identity behind a door
async fn behind_a_door(name: &str) -> Boxed<(Ledger, Door, KnishIOClient, String)> {
    let ledger = Ledger::start().await?;
    let secret = common::secret(name);
    ledger.register(&secret)?;
    let door = Door::new(&ledger).await?;
    let mut client = ledger.client(&secret);
    client.set_uri(door.url())?;
    Ok((ledger, door, client, secret))
}

fn signed_by(secret: &str) -> Vec<(String, String)> {
    signatures::of(&crate::crypto::generate_bundle_hash(secret))
}

/// Every position signed one molecule
fn assert_one_molecule_per_position(secret: &str) {
    let mut molecules = HashMap::new();
    for (position, hash) in signed_by(secret) {
        let first = molecules.entry(position).or_insert_with(|| hash.clone());
        assert_eq!(*first, hash, "one key signed two molecules");
    }
}

/// The receipt and the cause of a molecule that could not be sent
fn not_sent<T: std::fmt::Debug>(result: crate::Result<T>) -> Boxed<(RecoveryHandle, String)> {
    match result {
        Err(KnishIOError::MoleculeNotSent(unsent)) => {
            Ok((unsent.handle().clone(), format!("{:?}", unsent.error())))
        }
        other => Err(format!("expected an unsent molecule, got {other:?}").into()),
    }
}

/// The write or login was refused because of the unsent molecule of `handle`
fn assert_blocked<T: std::fmt::Debug>(result: crate::Result<T>, handle: &RecoveryHandle) {
    match result {
        Err(KnishIOError::UnknownOutcome(blocked)) => {
            assert_eq!(blocked.handle(), handle);
            let text = blocked.to_string();
            assert!(text.contains("signed but not sent"), "{text}");
        }
        other => panic!("expected the guard, got {other:?}"),
    }
}

#[tokio::test]
async fn a_write_that_cannot_connect_keeps_its_position() -> TestResult {
    let (ledger, mut door, mut client, secret) = behind_a_door("unsent-write").await?;
    client.set_auth_token(session(&secret, "valid", 3600)?);
    let mut clone = client.clone();

    // The head is read, then the validator is gone
    door.open_for(1).await?;
    let (handle, cause) = not_sent(write_meta(&mut client, "1").await)?;
    assert!(cause.starts_with("Network("), "{cause}");
    assert_eq!(signed_by(&secret).len(), 1);
    assert_eq!(signed_by(&secret)[0].1, handle.molecular_hash);

    // Neither client signs anything else, whether the validator is away or back
    door.shut().await;
    assert_blocked(write_meta(&mut client, "2").await, &handle);
    door.open_for(usize::MAX).await?;
    assert_blocked(write_meta(&mut client, "2").await, &handle);
    assert_blocked(write_meta(&mut clone, "3").await, &handle);
    let login = client.request_profile_auth_token(&secret, Some(false));
    assert_blocked(login.await, &handle);
    assert_eq!(signed_by(&secret).len(), 1, "no second signature");
    assert!(ledger.proposals().is_empty());
    assert_eq!(client.unresolved_molecules(), std::slice::from_ref(&handle));

    // The way out
    assert!(client.resubmit(&handle).await?.success());
    let sent = ledger.proposals();
    assert_eq!(sent[0].molecule(), &handle.molecule, "identical bytes");
    let head = ledger.head(&secret);
    assert!(write_meta(&mut clone, "4").await?);
    assert_eq!(Some(ledger.proposals()[1].position()), head.as_deref());
    assert_eq!(signed_by(&secret).len(), 2);
    assert_one_molecule_per_position(&secret);
    door.shut().await;
    Ok(())
}

#[tokio::test]
async fn a_failure_between_signing_and_sending_keeps_the_position() -> TestResult {
    // The envelope cannot be sealed for this validator key
    let ledger = Ledger::start().await?;
    let secret = common::secret("unsealed");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);
    let wallet = Wallet::create(Some(&secret), None, "AUTH", None, None, None)?;
    client.set_encrypt(true);
    client.set_auth_token(AuthToken::create(
        "valid".to_string(),
        Some(chrono::Utc::now().timestamp() + 3600),
        Some(true),
        Some("not a key".to_string()),
        wallet,
    ));
    let (handle, _) = not_sent(write_meta(&mut client, "1").await)?;
    client.set_encrypt(false);
    client.set_auth_token(session(&secret, "valid", 3600)?);
    assert_blocked(write_meta(&mut client, "2").await, &handle);
    assert!(ledger.proposals().is_empty());
    assert!(client.resubmit(&handle).await?.success());
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(signed_by(&secret).len(), 2);
    assert_one_molecule_per_position(&secret);

    // The client's own check fails
    let mut molecule = client.create_molecule(None, None, None, None).await?;
    let unsigned = client.signed(&molecule, Err(KnishIOError::AtomsMissing));
    assert!(matches!(unsigned, Err(KnishIOError::AtomsMissing)));
    assert!(client.unresolved_molecules().is_empty(), "nothing signed");
    molecule.init_meta(vec![MetaItem::new("k", "v")], "test", "one", None)?;
    molecule.sign(None, false, true)?;
    let checked = client.signed(&molecule, Err(KnishIOError::BalanceInsufficient));
    let (handle, cause) = not_sent(checked)?;
    assert_eq!(cause, "BalanceInsufficient");
    assert_blocked(write_meta(&mut client, "3").await, &handle);
    assert_one_molecule_per_position(&secret);
    Ok(())
}

/// What the caller passed is checked before the key is used
#[tokio::test]
async fn invalid_input_is_not_signed() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("invalid-input");
    ledger.register(&secret)?;
    let head = ledger.head(&secret);
    let mut client = ledger.client(&secret);
    let empty = client.create_meta("test", "one", Vec::new(), None).await;
    assert!(matches!(empty, Err(KnishIOError::MetaMissing)));
    assert!(signed_by(&secret).is_empty());

    assert!(write_meta(&mut client, "1").await?);
    let signed = signed_by(&secret);
    assert_eq!(signed.len(), 1);
    assert_eq!(Some(&signed[0].0), head.as_ref(), "at the same head");
    Ok(())
}

#[tokio::test]
async fn cancelling_reserves_the_position_only_once_it_signed() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("cancelled");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);
    let limit = Duration::from_millis(500);

    // Before signing: the head read hangs, or fails
    ledger.state().head_mode = HeadMode::Hang;
    let write = tokio::time::timeout(limit, write_meta(&mut client, "1")).await;
    assert!(write.is_err(), "cancelled");
    ledger.state().head_mode = HeadMode::Ledger;
    let door = Door::new(&ledger).await?;
    client.set_uri(door.url())?;
    let failed = write_meta(&mut client, "1").await;
    assert!(
        matches!(failed, Err(KnishIOError::Network(_))),
        "{failed:?}"
    );
    client.set_uri(ledger.url.as_str())?;
    assert!(signed_by(&secret).is_empty());
    assert!(client.unresolved_molecules().is_empty());

    // After signing: the reply hangs and the molecule is not recorded for the time being
    ledger.fault(Fault::Hang);
    let write = tokio::time::timeout(limit, write_meta(&mut client, "1")).await;
    assert!(write.is_err(), "cancelled");
    let signed = signed_by(&secret);
    assert_eq!(signed.len(), 1);
    let open = client.unresolved_molecules();
    assert_eq!(open[0].molecular_hash, signed[0].1);
    let blocked = write_meta(&mut client, "2").await;
    assert!(matches!(blocked, Err(KnishIOError::UnknownOutcome(_))));
    assert_eq!(signed_by(&secret).len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_login_that_cannot_connect_blocks_only_the_head() -> TestResult {
    // Signed from the head
    let (ledger, mut door, mut client, secret) = behind_a_door("unsent-login").await?;
    door.open_for(1).await?;
    let login = client.request_profile_auth_token(&secret, Some(false));
    let (handle, _) = not_sent(login.await)?;
    door.open_for(usize::MAX).await?;
    let login = client.request_profile_auth_token(&secret, Some(false));
    assert_blocked(login.await, &handle);
    assert_blocked(write_meta(&mut client, "1").await, &handle);
    assert_eq!(signed_by(&secret).len(), 1);
    assert!(client.resubmit(&handle).await?.success());
    client.ensure_authentication(None).await?;
    assert!(write_meta(&mut client, "1").await?);
    assert_eq!(ledger.proposals().len(), 3);
    assert_one_molecule_per_position(&secret);

    // A first login: a fresh wallet at a random position, after two head reads
    let ledger = Ledger::start().await?;
    let secret = common::secret("unsent-first-login");
    let mut door = Door::new(&ledger).await?;
    let mut client = ledger.client(&secret);
    client.set_uri(door.url())?;
    door.open_for(2).await?;
    let login = client.request_profile_auth_token(&secret, Some(false));
    not_sent(login.await)?;
    assert!(client.unresolved_molecules().is_empty(), "nothing waits");
    door.open_for(usize::MAX).await?;
    client.ensure_authentication(None).await?;
    assert!(write_meta(&mut client, "1").await?);
    let signed = signed_by(&secret);
    assert_ne!(signed[0].0, signed[1].0, "another position");
    assert_one_molecule_per_position(&secret);
    door.shut().await;
    Ok(())
}

/// Nothing was signed, because the position already signed another molecule
fn assert_guarded<T: std::fmt::Debug>(case: &str, result: crate::Result<T>) -> String {
    let text = match result {
        Err(error) => error.to_string(),
        Ok(value) => panic!("{case}: signed again, {value:?}"),
    };
    let guard = [
        "already signed",
        "is unknown",
        "was accepted",
        "was rejected",
        "was refused",
    ];
    assert!(guard.iter().any(|g| text.contains(g)), "{case}: {text}");
    text
}

/// Let the SDK sign a metadata molecule that the caller put together
fn fill(mutation: &mut MutationCreateMeta, value: &str) -> crate::Result<()> {
    mutation.fill_molecule(CreateMetaParams {
        meta_type: "test".to_string(),
        meta_id: "one".to_string(),
        meta: vec![MetaItem::new("value", value)],
        policy: None,
    })
}

#[tokio::test]
async fn a_molecule_of_the_caller_is_signed_once_per_position() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("caller-built");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);

    // Built one after the other on the same head, then signed at the same moment by two threads
    let mut drafts = Vec::new();
    for _ in 0..2 {
        let molecule = client.create_molecule(None, None, None, None).await?;
        drafts.push(MutationCreateMeta::from_molecule(molecule));
    }
    let barrier = std::sync::Barrier::new(2);
    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = drafts
            .iter_mut()
            .zip(["1", "2"])
            .map(|(draft, value)| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    fill(draft, value)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().map_err(|_| "a thread panicked"))
            .collect::<Result<Vec<_>, _>>()
    })?;
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(signed_by(&secret).len(), 1);

    // Also after the first one is accepted
    let signed = drafts
        .iter()
        .zip(&results)
        .find(|(_, result)| result.is_ok())
        .map(|(draft, _)| draft.molecule().clone())
        .ok_or("nothing signed")?;
    let mut late = MutationCreateMeta::from_molecule({
        let mut molecule = signed.clone();
        molecule.atoms.clear();
        molecule.molecular_hash = None;
        molecule
    });
    assert!(client.propose_molecule(signed).await?.success());
    assert_guarded("late", fill(&mut late, "3"));
    assert!(write_meta(&mut client, "4").await?);
    assert_eq!(signed_by(&secret).len(), 2);
    assert_one_molecule_per_position(&secret);
    Ok(())
}

#[tokio::test]
async fn independent_clients_share_the_record() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("independent");
    ledger.register(&secret)?;
    let mut one = ledger.client(&secret);
    let mut two = ledger.client(&secret);

    // Both read the same head before either signs
    let readers = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    ledger.state().head_mode = HeadMode::Meet(readers);
    let (first, second) = tokio::join!(write_meta(&mut one, "1"), write_meta(&mut two, "2"));
    ledger.state().head_mode = HeadMode::Ledger;
    let (won, lost, winner, loser) = match first {
        Ok(accepted) => (accepted, second, &mut one, &mut two),
        lost => (second?, lost, &mut two, &mut one),
    };
    assert!(won);
    assert_guarded("the slower one", lost);
    assert_eq!(signed_by(&secret).len(), 1);
    assert_eq!(ledger.proposals().len(), 1);

    // Both can go on. The winner still holds the head that the loser then uses
    assert!(write_meta(loser, "3").await?);
    assert!(write_meta(winner, "4").await?);
    assert_one_molecule_per_position(&secret);
    Ok(())
}

#[tokio::test]
async fn an_early_position_is_remembered_after_many_molecules() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("long-history");
    ledger.register(&secret)?;
    let bundle = crate::crypto::generate_bundle_hash(&secret);
    let mut client = ledger.client(&secret);
    let mut heads = Vec::new();
    for round in 0..24 {
        heads.push(ledger.state().heads[&bundle].clone());
        if round % 3 == 1 {
            ledger.fault(Fault::RejectAndMove("no"));
        }
        write_meta(&mut client, &round.to_string()).await?;
    }
    let latest = ledger.state().heads[&bundle].clone();
    let signed = signed_by(&secret).len();
    assert_eq!(signed, 24);
    for (round, head) in heads.into_iter().enumerate() {
        ledger.state().heads.insert(bundle.clone(), head);
        let mut other = ledger.client(&secret);
        let write = write_meta(&mut other, "again").await;
        assert_guarded(&format!("position {round}"), write);
    }
    assert_eq!(signed_by(&secret).len(), signed);
    ledger.state().heads.insert(bundle, latest);
    assert!(write_meta(&mut ledger.client(&secret), "next").await?);
    assert_one_molecule_per_position(&secret);
    Ok(())
}

#[tokio::test]
async fn changing_the_client_does_not_clear_the_record() -> TestResult {
    let ledger = Ledger::start().await?;
    let elsewhere = Ledger::start().await?;
    let secret = common::secret("changed-client");
    ledger.register(&secret)?;
    let first = ledger.state().heads.clone();
    let mut client = ledger.client(&secret);
    assert!(write_meta(&mut client, "1").await?);
    ledger.state().heads = first.clone();
    elsewhere.state().heads = first;
    // Read the head again instead of going on from the accepted molecule
    let identity = client.identity(client.get_bundle());
    super::lock(&identity.state).head = None;

    client.set_uri(elsewhere.url.as_str())?;
    assert_guarded("another validator", write_meta(&mut client, "2").await);
    client.set_uri(ledger.url.as_str())?;
    client.set_secret(common::secret("somebody-else"));
    client.set_secret(secret.as_str());
    assert_guarded("another identity", write_meta(&mut client, "2").await);
    client.set_cell_slug("another-cell");
    assert_guarded("another cell", write_meta(&mut client, "2").await);
    client.reset();
    client.set_secret(secret.as_str());
    assert_guarded("logout", write_meta(&mut client, "2").await);
    assert_eq!(signed_by(&secret).len(), 1);
    Ok(())
}

#[tokio::test]
async fn an_unknown_outcome_stays_unknown_after_a_refusal() -> TestResult {
    // A write, then the sign-in that a further write needs
    let ledger = Ledger::start().await?;
    let secret = common::secret("sticky-write");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);
    client.set_auth_token(session(&secret, "valid", 3600)?);
    ledger.fault(Fault::Drop);
    let lost = write_meta(&mut client, "1").await;
    let handle = lost.err().and_then(|e| e.recovery_handle().cloned());
    let handle = handle.ok_or("no handle")?;
    ledger.fault(Fault::Http(429));
    assert!(client.resubmit(&handle).await.is_err());
    client.set_auth_token(session(&secret, "ended", -60)?);
    let text = assert_guarded("sign-in", write_meta(&mut client, "2").await);
    assert!(text.contains("is unknown"), "{text}");
    assert_eq!(signed_by(&secret).len(), 1);

    // A first login, by a fresh wallet: another login would compete with it
    let ledger = Ledger::start().await?;
    let secret = common::secret("sticky-login");
    let mut client = ledger.client(&secret);
    ledger.fault(Fault::Drop);
    let lost = client.request_profile_auth_token(&secret, Some(false));
    let handle = lost.await.err().and_then(|e| e.recovery_handle().cloned());
    let handle = handle.ok_or("no handle")?;
    ledger.fault(Fault::Http(429));
    assert!(client.resubmit(&handle).await.is_err());
    assert_guarded("implicit login", client.ensure_authentication(None).await);
    assert_eq!(signed_by(&secret).len(), 1);

    // Two requests with one molecule at the same time: one is refused, the other never answered
    let sent = SentMolecules::default();
    let mut molecule = handle.molecule.clone();
    molecule["atoms"][0]["position"] = "simultaneous".into();
    let handle = RecoveryHandle { molecule, ..handle };
    let refused = sent.reserve(handle.clone())?;
    let hanging = sent.reserve(handle)?;
    refused.refused("HTTP error: 429".to_string());
    drop(hanging);
    let bundle = crate::crypto::generate_bundle_hash(&secret);
    let open = sent.login_of(&bundle).map(|e| e.to_string());
    assert!(open.is_some_and(|text| text.contains("is unknown")));
    Ok(())
}

#[tokio::test]
async fn a_rejection_carries_the_receipt() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("rejection-receipt");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);
    client.set_auth_token(session(&secret, "valid", 3600)?);
    ledger.fault(Fault::Reject("the validator is catching up"));
    let rejection = client
        .create_meta("test", "one", vec![MetaItem::new("k", "v")], None)
        .await?;
    assert!(!rejection.success());
    let handle = rejection.recovery_handle().ok_or("no receipt")?;
    assert_eq!(handle.molecular_hash, ledger.proposals()[0].hash());
    assert!(!rejection
        .to_json()
        .to_string()
        .contains(&handle.recovery_secret));
    let text = assert_guarded("write", write_meta(&mut client, "2").await);
    assert!(text.contains("temporary") && text.contains("resubmit"));

    // The reason is gone
    let accepted = client.resubmit(handle).await?;
    assert!(accepted.success() && accepted.recovery_handle().is_none());
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(signed_by(&secret).len(), 2);
    assert_one_molecule_per_position(&secret);
    Ok(())
}

/// The key derivation reads a position as a number, so its spelling makes no other key
#[tokio::test]
async fn another_spelling_of_a_position_is_the_same_key() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = common::secret("spelling");
    ledger.register(&secret)?;
    let bundle = crate::crypto::generate_bundle_hash(&secret);
    let (position, address) = ledger.state().heads[&bundle].clone();
    let mut client = ledger.client(&secret);
    ledger.fault(Fault::Http(429));
    assert!(write_meta(&mut client, "1").await.is_err());
    let upper = position.to_uppercase();
    assert_ne!(upper, position);

    // Reported by the validator
    let head = |position: &str| (position.to_string(), address.clone());
    ledger.state().heads.insert(bundle.clone(), head(&upper));
    let text = assert_guarded("upper case", write_meta(&mut client, "2").await);
    assert!(text.contains("was refused"), "{text}");
    let login = client.request_profile_auth_token(&secret, Some(false));
    assert_guarded("login", login.await);
    // Any other length is not a head
    ledger
        .state()
        .heads
        .insert(bundle.clone(), head(&format!("0{position}")));
    let malformed = write_meta(&mut client, "2").await;
    assert!(matches!(malformed, Err(KnishIOError::InvalidResponse)));

    // Given by the caller
    for spelling in [upper, format!("00{position}"), format!("+{position}")] {
        let wallet = Wallet::create(Some(&secret), None, "USER", Some(&spelling), None, None)?;
        assert_eq!(wallet.address.as_ref(), Some(&address), "{spelling}");
        let draft = client.create_molecule(None, None, Some(wallet.clone()), None);
        assert_guarded(&spelling, draft.await.map(|_| ()));
        let molecule = crate::molecule::Molecule::with_params(
            Some(secret.clone()),
            None,
            Some(wallet.clone()),
            Some(wallet),
            None,
            None,
        );
        let mut draft = MutationCreateMeta::from_molecule(molecule);
        assert_guarded(&spelling, fill(&mut draft, "3"));
    }
    assert_eq!(signed_by(&secret).len(), 1);
    Ok(())
}

/// Also without the high-level client
#[tokio::test]
async fn a_rejection_of_an_executed_mutation_carries_the_receipt() -> TestResult {
    use crate::mutation::{Mutation, MutationProposeMolecule};
    let ledger = Ledger::start().await?;
    let secret = common::secret("executed-rejection");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);
    let transport = crate::graphql::GraphQLClient::new(ledger.url.as_str());
    let molecule = client.create_molecule(None, None, None, None).await?;
    let mut mutation = MutationCreateMeta::from_molecule(molecule);
    fill(&mut mutation, "1")?;
    ledger.fault(Fault::Reject("no"));
    let rejection = Mutation::execute(&mutation, &transport, None, None).await?;
    let handle = rejection.recovery_handle().ok_or("no receipt")?;
    assert_eq!(handle.molecular_hash, ledger.proposals()[0].hash());
    ledger.fault(Fault::Reject("no"));
    let again = MutationProposeMolecule::from_molecule(mutation.molecule().clone());
    let rejection = Mutation::execute(&again, &transport, None, None).await?;
    assert!(rejection.recovery_handle().is_some());
    Ok(())
}
