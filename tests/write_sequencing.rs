//! One write at a time per identity, across the clones of a client.

mod common;

use common::{secret, session, write_meta, Fault, HeadMode, Ledger, TestResult};
use std::time::Duration;

#[tokio::test]
async fn simultaneous_writes_of_two_clones_are_both_accepted() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("two-clones");
    ledger.register(&secret)?;
    let mut one = ledger.client(&secret);
    let mut two = one.clone();

    // The first write of each, and one that follows an accepted write
    for round in 1..=2 {
        let (first, second) = tokio::join!(write_meta(&mut one, "1"), write_meta(&mut two, "2"));
        assert!(first?, "round {round}: first clone");
        assert!(second?, "round {round}: second clone");
        assert_eq!(ledger.accepted(), 2 * round);
    }

    assert_eq!(ledger.reused_position(), None);
    let last = ledger.proposals()[3].molecule().clone();
    let atoms = last["atoms"].as_array().ok_or("atoms")?;
    let next = atoms.iter().find(|a| a["isotope"] == "I").ok_or("I atom")?;
    assert_eq!(ledger.head(&secret).as_deref(), next["position"].as_str());
    assert_eq!(
        ledger.all("ContinuId").len(),
        1,
        "accepted writes hand the head over between clones"
    );
    Ok(())
}

#[tokio::test]
async fn different_operations_of_two_clones_take_turns() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("two-clones-mixed");
    ledger.register(&secret)?;
    let mut one = ledger.client(&secret);
    one.set_auth_token(session(&secret, "valid", 3600)?);
    let mut two = one.clone();
    let mut three = one.clone();

    let (wallet, token, meta) = tokio::join!(
        one.create_wallet("TKN"),
        two.create_token("NEW", Some(5.0), Vec::new(), None, Vec::new()),
        write_meta(&mut three, "3"),
    );
    assert!(wallet?.success() && token?.success() && meta?);
    assert_eq!(ledger.accepted(), 3);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

#[tokio::test]
async fn an_expired_token_is_refreshed_once_before_the_write_is_signed() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("expired-token");
    ledger.register(&secret)?;
    let mut one = ledger.client(&secret);
    // A relayed head must not survive the refresh either
    assert!(write_meta(&mut one, "0").await?);
    one.set_auth_token(session(&secret, "stale", -60)?);
    let mut two = one.clone();

    let (first, second) = tokio::join!(write_meta(&mut one, "1"), write_meta(&mut two, "2"));
    assert!(first?);
    assert!(second?);

    let sent = ledger.proposals();
    let isotopes: Vec<&str> = sent.iter().map(|p| p.isotope()).collect();
    assert_eq!(
        isotopes,
        ["M", "U", "M", "M"],
        "one login, before the writes"
    );
    assert_eq!(ledger.accepted(), 4);
    assert_eq!(ledger.reused_position(), None);
    for write in &sent[2..] {
        assert_eq!(write.token.as_deref(), Some("jwt-1"), "the fresh token");
    }
    Ok(())
}

#[tokio::test]
async fn an_unexpired_token_is_kept() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("valid-token");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);
    client.set_auth_token(session(&secret, "valid", 3600)?);

    assert!(write_meta(&mut client, "1").await?);
    let sent = ledger.proposals();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].token.as_deref(), Some("valid"));
    Ok(())
}

#[tokio::test]
async fn a_rejected_write_makes_the_next_one_read_the_head() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("rejected-first");
    ledger.register(&secret)?;
    let mut client = ledger.client(&secret);

    ledger.fault(Fault::RejectAndMove("no"));
    assert!(!write_meta(&mut client, "1").await?);
    assert!(write_meta(&mut client, "2").await?);
    assert_eq!(ledger.all("ContinuId").len(), 2);
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}

/// A write that waits for its turn or for the head can be dropped without a trace, and lets the
/// next one through.
#[tokio::test]
async fn a_write_dropped_before_it_is_signed_sends_nothing() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("dropped-early");
    ledger.register(&secret)?;
    let mut one = ledger.client(&secret);
    let mut two = one.clone();
    let mut three = one.clone();

    ledger.state().head_mode = HeadMode::Hang;
    let limit = Duration::from_millis(300);
    let (reading, queued) = tokio::join!(
        tokio::time::timeout(limit, write_meta(&mut one, "1")),
        tokio::time::timeout(limit, write_meta(&mut two, "2")),
    );
    assert!(reading.is_err() && queued.is_err(), "both were cancelled");
    assert_eq!(ledger.proposals().len(), 0);

    ledger.state().head_mode = HeadMode::Ledger;
    let next = tokio::time::timeout(Duration::from_secs(10), write_meta(&mut three, "3")).await??;
    assert!(next);
    assert_eq!(ledger.proposals().len(), 1);
    Ok(())
}

/// A login that is cancelled does not leave the client believing that one is still running.
#[tokio::test]
async fn a_dropped_login_can_be_repeated() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("dropped-login");
    let mut client = ledger.client(&secret);

    ledger.state().head_mode = HeadMode::Hang;
    let login = client.request_auth_token(Some(&secret), None, None, Some(false));
    assert!(tokio::time::timeout(Duration::from_millis(300), login)
        .await
        .is_err());
    assert!(!client.is_auth_in_progress());

    ledger.state().head_mode = HeadMode::Ledger;
    client.ensure_authentication(None).await?;
    assert!(client.is_authenticated());
    Ok(())
}

#[tokio::test]
async fn other_identities_do_not_wait() -> TestResult {
    let ledger = Ledger::start().await?;
    let (slow, fast) = (secret("slow-identity"), secret("fast-identity"));
    ledger.register(&slow)?;
    ledger.register(&fast)?;
    let mut first = ledger.client(&slow);
    let mut second = first.clone();
    second.set_secret(fast.as_str());

    ledger.fault(Fault::CommitAndDelay(Duration::from_secs(20)));
    let blocked = tokio::spawn(async move { write_meta(&mut first, "1").await });
    while ledger.proposals().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let written = tokio::time::timeout(Duration::from_secs(10), write_meta(&mut second, "2"));
    assert!(written.await??);
    assert!(!blocked.is_finished());
    blocked.abort();
    Ok(())
}

/// The relayed head belongs to an identity: after a switch the new one reads its own.
#[tokio::test]
async fn switching_the_identity_switches_the_head() -> TestResult {
    let ledger = Ledger::start().await?;
    let (one, two) = (secret("switch-one"), secret("switch-two"));
    ledger.register(&one)?;
    ledger.register(&two)?;
    let mut client = ledger.client(&one);
    for (round, identity) in [&one, &two, &one].into_iter().enumerate() {
        client.set_secret(identity.as_str());
        assert!(write_meta(&mut client, "v").await?, "round {round}");
    }
    assert_eq!(ledger.reused_position(), None);
    Ok(())
}
