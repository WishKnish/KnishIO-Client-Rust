//! What the client makes of the reply to a signed molecule, and how it finds a lost one again.

mod common;

use common::{
    secret, secret as secret_of, session, write_meta, Fault, Ledger, TestResult, DUPLICATE,
};
use knishio_client::auth::AuthToken;
use knishio_client::graphql::{ClientConfig, RetryConfig};
use knishio_client::{
    create_mutation_request, create_query_request, BaseQuery, GraphQLClient, KnishIOClient,
    KnishIOError, LedgerStatus, MetaItem, Query, RecoveryHandle, RetryCondition, RetryPolicy,
    UnknownOutcome, Wallet,
};
use std::time::Duration;

/// The unknown outcome `result` must carry
fn unknown<T: std::fmt::Debug>(
    case: &str,
    result: knishio_client::Result<T>,
) -> Result<UnknownOutcome, String> {
    match result {
        Err(KnishIOError::UnknownOutcome(outcome)) => Ok(*outcome),
        other => Err(format!(
            "{case}: expected an unknown outcome, got {other:?}"
        )),
    }
}

/// The receipt an HTTP refusal of a molecule must carry
fn refused<T: std::fmt::Debug>(
    case: &str,
    result: knishio_client::Result<T>,
) -> Result<RecoveryHandle, String> {
    match result {
        Err(KnishIOError::MoleculeRefused(refused)) => Ok(refused.handle().clone()),
        other => Err(format!("{case}: expected a refusal, got {other:?}")),
    }
}

const REFUSALS: [u16; 6] = [400, 401, 403, 404, 413, 429];

async fn fixture(
    name: &str,
) -> Result<(Ledger, KnishIOClient, String), Box<dyn std::error::Error>> {
    // The record of used positions belongs to the process, so every fixture is a new identity
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ledger = Ledger::start().await?;
    let secret = secret(&format!("{name}-{number}"));
    ledger.register(&secret)?;
    let client = ledger.client(&secret);
    Ok((ledger, client, secret))
}

#[tokio::test]
async fn replies_without_a_decision_are_unknown() -> TestResult {
    let result =
        |fields: &str| Fault::Body(format!(r#"{{"data":{{"ProposeMolecule":{{{fields}}}}}}}"#));
    let cases = vec![
        ("lost after the commit", Fault::CommitAndDrop),
        ("lost before the commit", Fault::Drop),
        ("truncated", Fault::CommitAndTruncate),
        ("HTTP 408", Fault::Http(408)),
        ("HTTP 500", Fault::Http(500)),
        ("HTTP 503", Fault::Http(503)),
        ("not JSON", Fault::Body("<html>".into())),
        ("no data", Fault::Body("{}".into())),
        (
            "errors without a result",
            Fault::Body(r#"{"data":null,"errors":[{"message":"aborted"}]}"#.into()),
        ),
        (
            "a null result",
            Fault::Body(r#"{"data":{"ProposeMolecule":null}}"#.into()),
        ),
        (
            "another hash",
            result(r#""molecularHash":"other","status":"accepted""#),
        ),
        ("no hash", result(r#""status":"accepted""#)),
        ("no status", result(r#""molecularHash":"$HASH""#)),
        (
            "pending",
            result(r#""molecularHash":"$HASH","status":"pending""#),
        ),
        ("a duplicate", Fault::Reject(DUPLICATE)),
        (
            "a duplicate with details",
            Fault::Reject("Molecule with this hash already exists (status: pending)"),
        ),
    ];
    for (case, fault) in cases {
        let (ledger, mut client, _) = fixture("undecided").await?;
        ledger.fault(fault);
        let outcome = unknown(case, write_meta(&mut client, "1").await)?;

        let sent = ledger.proposals();
        assert_eq!(sent.len(), 1, "{case}: sent once");
        assert_eq!(outcome.molecular_hash(), sent[0].hash(), "{case}");
        assert_eq!(outcome.handle().uri, ledger.url, "{case}");
        assert_eq!(outcome.handle().cell_slug.as_deref(), Some("cell"));
        assert_eq!(&outcome.handle().molecule, sent[0].molecule(), "{case}");
        assert_eq!(client.unresolved_molecules().len(), 1, "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn decisions_and_refusals_are_not_unknown() -> TestResult {
    for status in REFUSALS {
        let (ledger, mut client, _) = fixture("refused").await?;
        ledger.fault(Fault::Http(status));
        let error = write_meta(&mut client, "1").await.err().ok_or("refused")?;
        assert!(matches!(error, KnishIOError::MoleculeRefused(_)));
        assert!(error
            .to_string()
            .starts_with(&format!("HTTP error: {status}")));
        let handle = error.recovery_handle().ok_or("no handle")?;
        assert_eq!(handle.molecular_hash, ledger.proposals()[0].hash());
        assert!(!format!("{error:?}").contains(&handle.recovery_secret));
    }

    let (ledger, mut client, _) = fixture("rejected").await?;
    ledger.fault(Fault::RejectAndMove("policy"));
    assert!(!write_meta(&mut client, "1").await?);
    // A result that decides, next to an unrelated error
    ledger.fault(Fault::Body(
        r#"{"data":{"ProposeMolecule":{"molecularHash":"$HASH","status":"accepted"}},"errors":[{"message":"late"}]}"#.into(),
    ));
    assert!(write_meta(&mut client, "2").await?);
    // The same with error entries that are not in the usual form
    ledger.fault(Fault::Body(
        r#"{"data":{"ProposeMolecule":{"molecularHash":"$HASH","status":"rejected","reason":"no"}},"errors":[{}]}"#.into(),
    ));
    assert!(!write_meta(&mut client, "3").await?);
    assert!(client.unresolved_molecules().is_empty());

    // Nothing listens: the ledger has not seen it, but its key is spent all the same
    let (ledger, mut client, _) = fixture("refused-connection").await?;
    let port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await?
        .local_addr()?;
    let mut molecule = client.create_molecule(None, None, None, None).await?;
    molecule.init_meta(Vec::new(), "test", "one", None)?;
    molecule.sign(None, false, true)?;
    client.set_uri(format!("http://{port}/graphql"))?;
    let result = client.propose_molecule(molecule).await.map(|r| r.status());
    let Err(KnishIOError::MoleculeNotSent(unsent)) = &result else {
        return Err(format!("expected an unsent molecule, got {result:?}").into());
    };
    assert!(matches!(unsent.error(), KnishIOError::Network(_)));
    client.set_uri(ledger.url.as_str())?;
    let blocked = unknown("write", write_meta(&mut client, "1").await)?;
    assert_eq!(blocked.handle(), unsent.handle());
    assert_says(&blocked, "signed but not sent");
    assert_eq!(ledger.proposals().len(), 0);
    Ok(())
}

/// The guard error of a molecule that was not lost says what happened to it
fn assert_says(outcome: &UnknownOutcome, what: &str) {
    let text = outcome.to_string();
    assert!(text.contains(what) && !text.contains("unknown"), "{text}");
}

/// The signature of a refused molecule was sent: nothing else is signed with that key, by a write
/// or a login, in this client or a clone.
#[tokio::test]
async fn a_refused_molecule_keeps_its_signing_position() -> TestResult {
    for status in REFUSALS {
        let (ledger, mut client, secret) = fixture("refused-position").await?;
        client.set_auth_token(session(&secret, "valid", 3600)?);
        let mut clone = client.clone();
        ledger.fault(Fault::Http(status));
        let handle = refused("write", write_meta(&mut client, "1").await)?;

        for client in [&mut client, &mut clone] {
            for value in ["2", "3"] {
                let blocked = unknown("write", write_meta(client, value).await)?;
                assert_eq!(blocked.molecular_hash(), handle.molecular_hash, "{status}");
                assert_eq!(blocked.handle(), &handle);
                assert_says(&blocked, "refused");
            }
            let login = client
                .request_profile_auth_token(&secret, Some(false))
                .await;
            let blocked = unknown("login", login)?;
            assert_eq!(blocked.handle(), &handle, "{status}: login");
        }
        assert_eq!(
            ledger.proposals().len(),
            1,
            "{status}: nothing else is sent"
        );
        assert_eq!(client.unresolved_molecules(), std::slice::from_ref(&handle));

        // The way out: the identical molecule, then the new head
        assert!(clone.resubmit(&handle).await?.success(), "{status}");
        assert!(client.unresolved_molecules().is_empty());
        let head = ledger.head(&secret);
        let before = ledger.proposals().len();
        assert!(write_meta(&mut client, "2").await?, "{status}: next write");
        assert_eq!(
            Some(ledger.proposals()[before].position()),
            head.as_deref(),
            "{status}: signed at the new head"
        );
        assert_eq!(ledger.reused_position(), None, "{status}");
    }
    Ok(())
}

/// A write that waited for its turn behind the refused one is refused too, before it is signed.
#[tokio::test]
async fn a_queued_write_is_not_signed_behind_a_refused_one() -> TestResult {
    let (ledger, mut client, _) = fixture("refused-queue").await?;
    let mut clone = client.clone();
    ledger.fault(Fault::Http(429));
    let (first, second) = tokio::join!(write_meta(&mut client, "1"), write_meta(&mut clone, "2"));
    let handle = refused("first", first)?;
    assert_eq!(unknown("second", second)?.handle(), &handle);
    assert_eq!(ledger.proposals().len(), 1);
    Ok(())
}

/// The ledger rejected the molecule: the next one is signed at the moved head, or not at all.
#[tokio::test]
async fn a_rejected_molecule_keeps_its_signing_position() -> TestResult {
    let (ledger, mut client, secret) = fixture("rejected-moved").await?;
    ledger.fault(Fault::RejectAndMove("no"));
    assert!(!write_meta(&mut client, "1").await?);
    let head = ledger.head(&secret);
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(Some(ledger.proposals()[1].position()), head.as_deref());
    assert_eq!(ledger.reused_position(), None);

    let (ledger, mut client, secret) = fixture("rejected-same-head").await?;
    ledger.fault(Fault::Reject("no"));
    assert!(!write_meta(&mut client, "1").await?);
    let blocked = unknown("write", write_meta(&mut client, "2").await)?;
    assert_eq!(blocked.molecular_hash(), ledger.proposals()[0].hash());
    assert_says(&blocked, "rejected");
    let login = client
        .request_profile_auth_token(&secret, Some(false))
        .await;
    unknown("login", login)?;
    assert_eq!(ledger.proposals().len(), 1);
    assert!(
        client.unresolved_molecules().is_empty(),
        "a rejection is a decision: there is nothing to resolve"
    );

    // The same when the rejection is learned later
    let (ledger, mut client, secret) = fixture("rejected-later").await?;
    client.set_auth_token(session(&secret, "valid", 3600)?);
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    ledger.fault(Fault::Reject("no"));
    assert!(!client.resubmit(lost.handle()).await?.success());
    assert_says(
        &unknown("write", write_meta(&mut client, "2").await)?,
        "rejected",
    );
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

#[tokio::test]
async fn a_refused_login_reserves_the_head_but_not_a_fresh_wallet() -> TestResult {
    // From the head: only the identical login may follow
    let (ledger, mut client, secret) = fixture("refused-login").await?;
    ledger.fault(Fault::Http(429));
    let login = client
        .request_profile_auth_token(&secret, Some(false))
        .await;
    let handle = refused("login", login)?;
    let login = client
        .request_profile_auth_token(&secret, Some(false))
        .await;
    assert_eq!(unknown("again", login)?.handle(), &handle);
    assert_eq!(ledger.proposals().len(), 1, "no login by another wallet");
    assert!(client.resubmit(&handle).await?.success());
    client.ensure_authentication(None).await?;
    assert!(write_meta(&mut client, "1").await?);
    assert_eq!(ledger.reused_position(), None);

    // A first login, by a fresh wallet: another one takes another position
    let ledger = Ledger::start().await?;
    let secret = secret_of("refused-first-login");
    let mut client = ledger.client(&secret);
    ledger.fault(Fault::Http(429));
    let login = client
        .request_profile_auth_token(&secret, Some(false))
        .await;
    refused("first login", login)?;
    assert!(client.unresolved_molecules().is_empty(), "nothing waits");
    client.ensure_authentication(None).await?;
    assert!(write_meta(&mut client, "1").await?);
    let sent = ledger.proposals();
    assert_ne!(sent[0].position(), sent[1].position());
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// A molecule the caller signed is treated like one of the client's own.
#[tokio::test]
async fn a_refused_molecule_of_the_caller_reserves_its_position() -> TestResult {
    let (ledger, mut client, _) = fixture("refused-prebuilt").await?;
    let mut molecule = client.create_molecule(None, None, None, None).await?;
    molecule.init_meta(vec![MetaItem::new("k", "v")], "test", "one", None)?;
    molecule.sign(None, false, true)?;
    ledger.fault(Fault::Http(403));
    let result = client.propose_molecule(molecule.clone()).await;
    let handle = refused("prebuilt", result.map(|r| r.status()))?;
    assert_eq!(
        unknown("write", write_meta(&mut client, "2").await)?.handle(),
        &handle
    );
    // The identical molecule may be sent again
    assert!(client.propose_molecule(molecule).await?.success());
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// The ledger accepted the molecule, but a lagging server still reports the head it was signed from.
#[tokio::test]
async fn an_accepted_molecule_keeps_its_signing_position() -> TestResult {
    let (ledger, mut client, _) = fixture("lagging-head").await?;
    let old_heads = ledger.state().heads.clone();
    let mut molecule = client.create_molecule(None, None, None, None).await?;
    molecule.init_meta(vec![MetaItem::new("k", "v")], "test", "one", None)?;
    molecule.sign(None, false, true)?;
    assert!(client.propose_molecule(molecule).await?.success());
    let new_heads = std::mem::replace(&mut ledger.state().heads, old_heads);
    let refused = write_meta(&mut client, "2").await;
    assert!(
        matches!(refused, Err(KnishIOError::PositionUsed { .. })),
        "{refused:?}"
    );
    assert!(client.unresolved_molecules().is_empty());
    ledger.state().heads = new_heads;
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// The digest travels in the body, the secret does not travel at all.
#[tokio::test]
async fn every_molecule_carries_its_own_recovery_digest() -> TestResult {
    let (ledger, mut client, secret) = fixture("digest").await?;
    client
        .request_profile_auth_token(&secret, Some(false))
        .await?;
    ledger.fault(Fault::CommitAndDrop);
    let outcome = unknown("digest", write_meta(&mut client, "1").await)?;

    let sent = ledger.proposals();
    assert_eq!(sent[0].isotope(), "U");
    assert_eq!(sent[1].digest(), Some(outcome.handle().digest().as_str()));
    assert_ne!(sent[0].digest(), sent[1].digest());
    for request in &sent {
        assert_eq!(request.digest().map(str::len), Some(64));
        assert!(!request
            .body
            .to_string()
            .contains(&outcome.handle().recovery_secret));
        assert!(
            request.molecule()["extensions"].is_null(),
            "the molecule stays as signed"
        );
    }
    assert!(ledger.all("ContinuId")[0].digest().is_none());
    Ok(())
}

#[tokio::test]
async fn an_unresolved_position_signs_nothing_else_until_it_is_resolved() -> TestResult {
    let (ledger, mut client, secret) = fixture("guard").await?;
    let mut clone = client.clone();
    ledger.fault(Fault::PendAndDrop);
    let first = unknown("first", write_meta(&mut client, "1").await)?;

    // The head has not moved: no other molecule and no login from it, in any clone
    for value in ["2", "3"] {
        let blocked = unknown("blocked", write_meta(&mut clone, value).await)?;
        assert_eq!(blocked.molecular_hash(), first.molecular_hash());
    }
    assert!(
        clone.get_remainder_wallet().is_none(),
        "refused before a molecule was built, so nothing was signed"
    );
    let login = client
        .request_profile_auth_token(&secret, Some(false))
        .await;
    let blocked = unknown("login", login)?;
    assert_eq!(blocked.molecular_hash(), first.molecular_hash());
    assert_eq!(ledger.proposals().len(), 1);

    let outcome = clone.resolve_outcome(first.handle()).await?;
    assert_eq!(outcome.status, LedgerStatus::Accepted);
    assert!(client.unresolved_molecules().is_empty());
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// The ledger recorded the lost molecule, so the head moved: the next write may proceed.
#[tokio::test]
async fn a_moved_head_does_not_wait_for_the_lost_molecule() -> TestResult {
    let (ledger, mut client, _) = fixture("moved-head").await?;
    ledger.fault(Fault::CommitAndDrop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.reused_position(), None);
    assert_eq!(ledger.status(lost.molecular_hash()), Some("accepted"));
    Ok(())
}

#[tokio::test]
async fn resubmitting_sends_the_identical_molecule_once() -> TestResult {
    let (ledger, mut client, secret) = fixture("resubmit").await?;
    client.set_auth_token(session(&secret, "valid", 3600)?);
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    assert_eq!(ledger.status(lost.molecular_hash()), None);

    // Survives storage
    let stored = serde_json::to_string(lost.handle())?;
    let handle: RecoveryHandle = serde_json::from_str(&stored)?;
    // Refused before execution: nothing is decided, the position stays reserved
    ledger.fault(Fault::Http(429));
    assert!(client.resubmit(&handle).await.is_err());
    assert_eq!(client.unresolved_molecules().len(), 1);
    // Accepted, and the reply is lost again
    ledger.fault(Fault::CommitAndDrop);
    unknown("lost again", client.resubmit(&handle).await.map(|_| ()))?;
    // A copy exists now
    let again = unknown("duplicate", client.resubmit(&handle).await.map(|_| ()))?;
    assert!(again.reason().contains("already exists"));

    let sent = ledger.proposals();
    assert_eq!(sent.len(), 4);
    assert!(sent.iter().all(|p| p.body == sent[0].body), "same request");
    assert_eq!(ledger.accepted(), 1);
    assert_eq!(
        client.resolve_outcome(&handle).await?.status,
        LedgerStatus::Accepted
    );

    // The plain case: received nothing, accepted on the second try
    let (ledger, mut client, _) = fixture("resubmit-accepted").await?;
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    let response = client.resubmit(lost.handle()).await?;
    assert!(response.success());
    assert!(client.unresolved_molecules().is_empty());
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// A client started later, with the stored handle, is bound by it as the first one was.
#[tokio::test]
async fn a_restored_handle_reserves_its_position() -> TestResult {
    let (ledger, mut client, secret) = fixture("restored").await?;
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    let handle = lost.handle();

    for case in ["unknown", "pending", "refused", "unreachable", "elsewhere"] {
        let mut client = ledger.client(&secret);
        client.set_auth_token(session(&secret, "valid", 3600)?);
        match case {
            "unknown" => {
                let outcome = client.resolve_outcome(handle).await?;
                assert_eq!(outcome.status, LedgerStatus::Unknown);
            }
            "pending" => {
                // Known as pending, to a session only
                ledger.state().no_receipts = true;
                ledger.fault(Fault::PendAndDrop);
                unknown(case, client.resubmit(handle).await.map(|_| ()))?;
                client = ledger.client(&secret);
                client.set_auth_token(session(&secret, "valid", 3600)?);
                let outcome = client.resolve_outcome(handle).await?;
                assert_eq!(outcome.status, LedgerStatus::Pending);
            }
            "refused" => {
                ledger.fault(Fault::Http(429));
                assert!(client.resubmit(handle).await.is_err());
            }
            "unreachable" => {
                ledger.fault(Fault::Http(503));
                assert!(client.resubmit(handle).await.is_err());
            }
            _ => {
                client.set_uri("http://127.0.0.1:1/graphql")?;
                assert!(client.resubmit(handle).await.is_err());
                client.set_uri(ledger.url.as_str())?;
            }
        }
        let sent = ledger.proposals().len();
        let blocked = unknown(case, write_meta(&mut client, "2").await)?;
        assert_eq!(blocked.molecular_hash(), handle.molecular_hash, "{case}");
        assert_eq!(ledger.proposals().len(), sent, "{case}: nothing is sent");
    }

    ledger.state().no_receipts = false;
    let mut client = ledger.client(&secret);
    client.set_auth_token(session(&secret, "valid", 3600)?);
    let outcome = client.resolve_outcome(handle).await?;
    assert_eq!(outcome.status, LedgerStatus::Accepted);
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// The session ended with the process: one login by a fresh AUTH wallet, for this request only.
#[tokio::test]
async fn resubmitting_without_a_session_signs_in_once_with_a_fresh_wallet() -> TestResult {
    for expired in [false, true] {
        let (ledger, mut client, secret) = fixture("no-session").await?;
        ledger.state().needs_session = true;
        client.set_auth_token(session(&secret, "valid", 3600)?);
        ledger.fault(Fault::Drop);
        let lost = unknown("lost", write_meta(&mut client, "1").await)?;

        let mut client = ledger.client(&secret);
        if expired {
            client.set_auth_token(session(&secret, "stale", -60)?);
        }
        // The sign-in fails: nothing is submitted, and the position stays reserved
        for fault in [Fault::Reject("no"), Fault::Http(429), Fault::Drop] {
            ledger.fault(fault);
            assert!(client.resubmit(lost.handle()).await.is_err());
            let last = ledger.proposals().pop().ok_or("no proposal")?;
            assert_eq!(last.isotope(), "U");
            unknown("reserved", write_meta(&mut client, "2").await)?;
            // The dropped sign-in is open itself: a further one would compete with it
            for open in client.unresolved_molecules() {
                if open.molecular_hash != lost.molecular_hash() {
                    ledger.state().needs_session = true;
                    unknown("open", client.resubmit(lost.handle()).await.map(|_| ()))?;
                    let mut other = ledger.client(&secret);
                    unknown("other", other.resubmit(lost.handle()).await.map(|_| ()))?;
                    assert!(client.resubmit(&open).await?.success(), "the lost login");
                }
            }
        }

        let before = ledger.proposals().len();
        assert!(client.resubmit(lost.handle()).await?.success());
        let sent = ledger.proposals().split_off(before);
        assert_eq!(sent.len(), 2, "one login, one molecule");
        assert_eq!(sent[0].molecule()["atoms"][0]["token"], "AUTH");
        assert_ne!(sent[0].position(), sent[1].position());
        assert_eq!(sent[1].molecule(), &lost.handle().molecule);
        assert_eq!(sent[1].digest(), Some(lost.handle().digest().as_str()));
        assert!(!client.is_authenticated(), "the session is not kept");

        // The next sign-in is the usual one, from the new head
        client.ensure_authentication(None).await?;
        let login = ledger.proposals().pop().ok_or("no login")?;
        assert_eq!(login.molecule()["atoms"][0]["token"], "USER");
        assert!(write_meta(&mut client, "2").await?);
        assert_eq!(ledger.reused_position(), None);
    }

    // Another identity's molecule, or no secret: nothing is sent
    let (ledger, mut client, _) = fixture("foreign").await?;
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    let mut stranger = ledger.client(&common::secret("stranger"));
    let refused = stranger.resubmit(lost.handle()).await.map(|_| ());
    assert!(matches!(refused, Err(KnishIOError::WalletCredential)));
    let mut anonymous = KnishIOClient::new(ledger.url.as_str(), None, None, None, None, None);
    let refused = anonymous.resubmit(lost.handle()).await.map(|_| ());
    assert!(matches!(refused, Err(KnishIOError::MissingSecret)));
    assert_eq!(ledger.proposals().len(), 1);
    Ok(())
}

/// The validator forgot the session before its time: the refusal is reported once, and the next
/// call no longer uses that token.
#[tokio::test]
async fn a_session_the_validator_ended_is_replaced_on_the_next_call() -> TestResult {
    let (ledger, mut client, secret) = fixture("ended-session").await?;
    ledger.state().needs_session = true;
    client
        .request_profile_auth_token(&secret, Some(false))
        .await?;
    let mut clone = client.clone();
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    ledger.state().dead_token = Some("jwt-1".to_string());

    let result = client.resubmit(lost.handle()).await.map(|_| ());
    assert_eq!(&refused("ended session", result)?, lost.handle());
    assert!(!client.is_authenticated());
    assert_eq!(client.unresolved_molecules().len(), 1);
    assert!(client.resubmit(lost.handle()).await?.success());

    // Each client signs in again as usual, the clone too
    assert!(write_meta(&mut client, "2").await?);
    assert!(write_meta(&mut clone, "3").await?);
    let isotopes: Vec<String> = ledger
        .proposals()
        .iter()
        .map(|p| p.isotope().to_string())
        .collect();
    assert_eq!(isotopes, ["U", "M", "M", "U", "M", "U", "M", "M"]);

    // An ordinary write is refused as well. Neither the next write nor the login it needs signs
    // from the same head: the refused molecule has to be sent first.
    ledger.state().dead_token = client.get_auth_token().map(|t| t.get_token().to_string());
    let handle = refused("write", write_meta(&mut client, "4").await)?;
    let sent = ledger.proposals().len();
    assert_eq!(
        unknown("next", write_meta(&mut client, "5").await)?.handle(),
        &handle
    );
    assert_eq!(ledger.proposals().len(), sent);
    assert!(client.resubmit(&handle).await?.success());
    assert!(write_meta(&mut client, "5").await?);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// While a login is open, only a login the caller asks for by name may start.
#[tokio::test]
async fn an_open_login_is_not_joined_by_an_implicit_one() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("implicit-login");
    let mut client = ledger.client(&secret);
    ledger.fault(Fault::Drop);
    let login = client
        .request_profile_auth_token(&secret, Some(false))
        .await;
    let lost = unknown("login", login)?;

    let token = client
        .create_token("NEW", Some(5.0), Vec::new(), None, Vec::new())
        .await
        .map(|_| ());
    let ensured = client.ensure_authentication(None).await;
    client.set_auth_token(session(&secret, "stale", -60)?);
    let refresh = write_meta(&mut client, "1").await.map(|_| ());
    for (case, result) in [("token", token), ("ensure", ensured), ("refresh", refresh)] {
        let blocked = unknown(case, result)?;
        assert_eq!(blocked.molecular_hash(), lost.molecular_hash(), "{case}");
    }
    assert_eq!(ledger.proposals().len(), 1, "no competing login");

    // A lost login is resubmitted without the session this client has
    client.set_auth_token(session(&secret, "valid", 3600)?);
    ledger.fault(Fault::Http(429));
    assert!(client.resubmit(lost.handle()).await.is_err());
    assert_eq!(ledger.proposals()[1].token, None);

    client
        .request_profile_auth_token(&secret, Some(false))
        .await?;
    assert!(write_meta(&mut client, "1").await?);
    Ok(())
}

/// The first login is lost: resolving needs no session and brings no token; then log in again.
#[tokio::test]
async fn a_lost_first_login_is_recovered_without_a_session() -> TestResult {
    for fault in [Fault::PendAndDrop, Fault::CommitAndDrop] {
        let ledger = Ledger::start().await?;
        let secret = secret("lost-login");
        let mut client = ledger.client(&secret);
        ledger.fault(fault);
        let login = client
            .request_profile_auth_token(&secret, Some(false))
            .await;
        let lost = unknown("login", login)?;
        assert!(client.get_auth_token().is_none());

        // A client started later, with the stored handle only
        let restarted = KnishIOClient::new(ledger.url.as_str(), None, None, None, None, None);
        let outcome = restarted.resolve_outcome(lost.handle()).await?;
        assert_eq!(outcome.status, LedgerStatus::Accepted);
        let asked = ledger.all("RecoverMolecule");
        assert_eq!((asked.len(), &asked[0].token), (1, &None));

        client
            .request_profile_auth_token(&secret, Some(false))
            .await?;
        assert!(write_meta(&mut client, "1").await?);
        assert_eq!(ledger.reused_position(), None);
    }
    Ok(())
}

/// No answer is not a rejection: the position stays reserved.
#[tokio::test]
async fn an_unanswered_question_stays_unknown() -> TestResult {
    let (ledger, mut client, secret) = fixture("unanswered").await?;
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    let handle = lost.handle();

    let mut wrong = handle.clone();
    wrong.recovery_secret = "0".repeat(64);
    ledger.state().old_validator = true;
    client.set_auth_token(session(&secret, "valid", 3600)?);
    for (case, handle) in [("old validator", handle), ("wrong secret", &wrong)] {
        let outcome = client.resolve_outcome(handle).await?;
        assert_eq!(outcome.status, LedgerStatus::Unknown, "{case}");
        ledger.state().old_validator = false;
    }
    unknown("still reserved", write_meta(&mut client, "2").await)?;
    assert_eq!(ledger.proposals().len(), 1, "resolving never submits");

    // The validator has gone
    let mut gone = handle.clone();
    gone.uri = "http://127.0.0.1:1/graphql".to_string();
    let outcome = client.resolve_outcome(&gone).await?;
    assert_eq!(outcome.status, LedgerStatus::Unknown);
    assert!(matches!(
        client.resubmit(&gone).await.map(|_| ()),
        Err(KnishIOError::ConfigurationError(_))
    ));
    Ok(())
}

/// Without a receipt the session asks for the status.
#[tokio::test]
async fn the_status_query_answers_when_the_receipt_does_not() -> TestResult {
    let (ledger, mut client, secret) = fixture("status").await?;
    client.set_auth_token(session(&secret, "valid", 3600)?);
    ledger.state().no_receipts = true;
    ledger.fault(Fault::PendAndDrop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    let outcome = client.resolve_outcome(lost.handle()).await?;
    assert_eq!(outcome.status, LedgerStatus::Pending);
    assert_eq!(client.unresolved_molecules().len(), 1, "pending is open");
    let asked = ledger.all("moleculeStatus");
    assert_eq!(asked[0].token.as_deref(), Some("valid"));
    Ok(())
}

/// The secret is never sent over plain HTTP to another machine.
#[tokio::test]
async fn the_recovery_secret_needs_a_protected_connection() -> TestResult {
    let (ledger, mut client, _) = fixture("protected").await?;
    ledger.fault(Fault::Drop);
    let lost = unknown("lost", write_meta(&mut client, "1").await)?;
    let mut remote = lost.handle().clone();
    // TEST-NET-1: were it tried, this would take until the connection timeout
    remote.uri = "http://192.0.2.1/graphql".to_string();
    let asked = tokio::time::timeout(Duration::from_secs(2), client.resolve_outcome(&remote));
    let outcome = asked.await??;
    assert_eq!(outcome.status, LedgerStatus::Unknown);
    assert!(outcome.reason.is_some_and(|r| r.contains("unprotected")));
    Ok(())
}

#[tokio::test]
async fn a_write_dropped_after_it_was_sent_can_be_resolved() -> TestResult {
    let (ledger, mut client, _) = fixture("dropped-late").await?;
    ledger.fault(Fault::CommitAndDelay(Duration::from_secs(20)));
    let write = tokio::time::timeout(Duration::from_secs(1), write_meta(&mut client, "1"));
    assert!(write.await.is_err());

    let open = client.unresolved_molecules();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].molecular_hash, ledger.proposals()[0].hash());
    // The turn is free and the head is read again
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.all("ContinuId").len(), 2);
    assert_eq!(
        client.resolve_outcome(&open[0]).await?.status,
        LedgerStatus::Accepted
    );
    assert!(client.unresolved_molecules().is_empty());
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

#[tokio::test]
async fn a_timeout_after_dispatch_is_unknown() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("late-reply");
    ledger.register(&secret)?;
    let config = ClientConfig {
        request_timeout: Duration::from_millis(500),
        ..ClientConfig::default()
    };
    let transport = GraphQLClient::with_config(&ledger.url, config, RetryConfig::default());
    let mut client = KnishIOClient::new(
        ledger.url.as_str(),
        None,
        None,
        Some(transport),
        None,
        Some(false),
    );
    client.set_secret(secret.as_str());
    ledger.fault(Fault::CommitAndDelay(Duration::from_secs(20)));
    unknown("timeout", write_meta(&mut client, "1").await)?;
    assert_eq!(ledger.proposals().len(), 1);
    Ok(())
}

/// One dispatch on a reused connection, through a redirect and through the retry helper, for both
/// entry points of the transport.
#[tokio::test]
async fn a_molecule_is_never_sent_twice() -> TestResult {
    let (ledger, mut client, _) = fixture("once").await?;
    // The connection is kept alive by this accepted write, then dropped on reuse
    assert!(write_meta(&mut client, "1").await?);
    ledger.fault(Fault::Drop);
    unknown("reused connection", write_meta(&mut client, "2").await)?;
    assert_eq!(ledger.proposals().len(), 2);

    let (ledger, mut client, _) = fixture("redirect").await?;
    let other = Ledger::start().await?;
    ledger.fault(Fault::Redirect(other.url.clone()));
    let lost = unknown("redirect", write_meta(&mut client, "1").await)?;
    assert!(
        other.state().requests.is_empty(),
        "the redirect was followed"
    );

    let (ledger, _, _) = fixture("raw").await?;
    let transport = GraphQLClient::new(&ledger.url);
    let document =
        "mutation($molecule:MoleculeInput!){ProposeMolecule(molecule:$molecule){molecularHash status}}";
    let variables = Some(serde_json::json!({ "molecule": lost.handle().molecule }));
    ledger.fault(Fault::Http(503));
    let sent = transport
        .query(create_query_request(document, variables.clone()))
        .await;
    unknown("query entry point", sent)?;

    ledger.fault(Fault::Body(
        r#"{"data":null,"errors":[{"message":"timeout: aborted"}]}"#.into(),
    ));
    let policy = RetryPolicy::network_optimized().add_condition(RetryCondition::GraphQLError {
        message_contains: "timeout".to_string(),
    });
    let retried = policy
        .executor(false)
        .execute(|| transport.mutate(create_mutation_request(document, variables.clone())))
        .await;
    unknown("mutate entry point, with retries", retried)?;

    // An abort message is not a cancelled query
    ledger.fault(Fault::Body(
        r#"{"data":null,"errors":[{"message":"aborted"}]}"#.into(),
    ));
    let generic = BaseQuery::new(document)
        .execute(&transport, variables, None)
        .await
        .map(|response| response.to_json());
    unknown("generic query", generic)?;
    assert_eq!(ledger.proposals().len(), 3);
    Ok(())
}

/// In an encrypted session the digest is inside the envelope, a reply that cannot be opened is
/// unknown, and the secret travels encrypted.
#[tokio::test]
async fn an_encrypted_session_hides_the_digest_and_the_secret() -> TestResult {
    let (ledger, mut client, secret) = fixture("encrypted").await?;
    let server = Wallet::create(Some(&secret), None, "NODE", None, None, None)?;
    let own = Wallet::create(Some(&secret), None, "AUTH", None, None, None)?;
    ledger.state().cipher = Some((server.clone(), own.pubkey.clone().ok_or("pubkey")?));
    client.set_auth_token(AuthToken::create(
        "sealed".to_string(),
        Some(chrono::Utc::now().timestamp() + 3600),
        Some(true),
        server.pubkey.clone(),
        own,
    ));
    client.set_encrypt(true);

    assert!(write_meta(&mut client, "1").await?);
    ledger.fault(Fault::CommitAndDrop);
    let lost = unknown("dropped", write_meta(&mut client, "2").await)?;
    let outcome = client.resolve_outcome(lost.handle()).await?;
    assert_eq!(outcome.status, LedgerStatus::Accepted);

    let digest = lost.handle().digest();
    let envelopes = ledger.all("CipherHash");
    assert_eq!(envelopes.len(), 3, "two writes and one question");
    for envelope in &envelopes {
        let wire = envelope.body.to_string();
        assert!(!wire.contains(&digest) && !wire.contains(&lost.handle().recovery_secret));
        assert!(envelope.body["extensions"].is_null());
    }
    assert_eq!(ledger.proposals()[1].digest(), Some(digest.as_str()));

    // Data outside the envelope is not a decision
    ledger.state().cipher_off = true;
    unknown("plaintext reply", write_meta(&mut client, "3").await)?;
    Ok(())
}
