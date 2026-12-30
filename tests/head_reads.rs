//! Nothing is signed or sent unless the ContinuID head was read: a usable USER head, or the
//! ledger's explicit statement that there is none.

mod common;

use common::{head_json, secret, session, write_meta, HeadMode, Ledger, TestResult};
use knishio_client::graphql::{ClientConfig, RetryConfig};
use knishio_client::{generate_bundle_hash, GraphQLClient, KnishIOClient, Wallet};
use serde_json::json;
use std::time::Duration;

fn failures(bundle: &str) -> Vec<(&'static str, HeadMode)> {
    let reply = |value: serde_json::Value| HeadMode::Reply(200, value.to_string());
    let hash = "a".repeat(64);
    let head = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut head = head_json(bundle, &"b".repeat(64), &hash);
        change(&mut head);
        reply(json!({ "data": { "ContinuId": head } }))
    };
    let null = json!({ "data": { "ContinuId": null } });
    let error = json!([{ "message": "database is down" }]);
    vec![
        (
            "HTTP 500 with a clean null",
            HeadMode::Reply(500, null.to_string()),
        ),
        (
            "HTTP 404 with a clean null",
            HeadMode::Reply(404, null.to_string()),
        ),
        (
            "errors and a null field",
            reply(json!({ "data": { "ContinuId": null }, "errors": error })),
        ),
        (
            "errors and null data",
            reply(json!({ "data": null, "errors": error })),
        ),
        ("errors only", reply(json!({ "errors": error }))),
        ("no field", reply(json!({ "data": {} }))),
        (
            "another field",
            reply(json!({ "data": { "Balance": null } })),
        ),
        ("null data", reply(json!({ "data": null }))),
        ("empty object", reply(json!({}))),
        (
            "false for a head",
            reply(json!({ "data": { "ContinuId": false } })),
        ),
        (
            "an empty head",
            reply(json!({ "data": { "ContinuId": {} } })),
        ),
        (
            "a list for a head",
            reply(json!({ "data": { "ContinuId": [] } })),
        ),
        (
            "another bundle",
            head(&|h| h["bundleHash"] = json!("c".repeat(64))),
        ),
        ("another token", head(&|h| h["tokenSlug"] = json!("AUTH"))),
        ("no token", head(&|h| h["tokenSlug"] = json!(null))),
        ("no position", head(&|h| h["position"] = json!(null))),
        ("an empty position", head(&|h| h["position"] = json!(""))),
        ("a short position", head(&|h| h["position"] = json!("abc"))),
        (
            "a position that is not hex",
            head(&|h| h["position"] = json!("z".repeat(64))),
        ),
        ("no address", head(&|h| h["address"] = json!(null))),
        ("an unusable address", head(&|h| h["address"] = json!("x"))),
        (
            "malformed JSON",
            HeadMode::Reply(200, "{\"data\":{\"ContinuId\":null}".into()),
        ),
        ("a web page", HeadMode::Reply(200, "<html></html>".into())),
        ("an empty body", HeadMode::Reply(200, String::new())),
        ("a dropped connection", HeadMode::Drop),
        ("no answer", HeadMode::Hang),
    ]
}

/// A client that waits 400 ms for a reply.
fn impatient_client(ledger: &Ledger, secret: &str) -> KnishIOClient {
    let config = ClientConfig {
        request_timeout: Duration::from_millis(400),
        ..ClientConfig::default()
    };
    let transport = GraphQLClient::with_config(&ledger.url, config, RetryConfig::default());
    let mut client = KnishIOClient::new(
        ledger.url.as_str(),
        Some("cell".to_string()),
        None,
        Some(transport),
        None,
        Some(false),
    );
    client.set_ots_version(knishio_client::OtsVersion::V1);
    client.set_secret(secret);
    client
}

#[tokio::test]
async fn a_failed_head_read_signs_and_sends_nothing() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("head-failures");
    let recipient = "d".repeat(64);
    let mut funds = Wallet::create(Some(&secret), None, "TKN", None, None, None)?;
    funds.balance = "10".to_string();

    for (case, mode) in failures(&generate_bundle_hash(&secret)) {
        ledger.state().head_mode = mode;

        // Two different intended messages in a row
        let mut client = impatient_client(&ledger, &secret);
        for value in ["first", "second"] {
            let result = write_meta(&mut client, value).await;
            assert!(result.is_err(), "{case}: create_meta returned {result:?}");
        }
        assert!(
            client.get_remainder_wallet().is_none(),
            "{case}: no molecule was built"
        );

        // A write in another token names the USER head in its I atom
        let mut client = impatient_client(&ledger, &secret);
        client.set_auth_token(session(&secret, "valid", 3600)?);
        let transfer = client
            .transfer_token(
                &recipient,
                "TKN",
                Some(1.0),
                Vec::new(),
                None,
                Some(funds.clone()),
            )
            .await;
        assert!(transfer.is_err(), "{case}: transfer");

        // The login signs from the head too, and must not fall back to a fresh wallet
        let mut client = impatient_client(&ledger, &secret);
        let login = client.request_profile_auth_token(&secret, Some(false));
        assert!(login.await.is_err(), "{case}: login");

        assert_eq!(ledger.proposals().len(), 0, "{case}: something was sent");
    }
    Ok(())
}

/// A head read is not redirected: the token and the head stay with the configured server.
#[tokio::test]
async fn a_redirected_head_read_is_a_failure() -> TestResult {
    let (ledger, other) = (Ledger::start().await?, Ledger::start().await?);
    let secret = secret("head-redirect");
    other.register(&secret)?;
    ledger.state().head_mode = HeadMode::Redirect(other.url.clone());
    let mut client = ledger.client(&secret);
    client.set_auth_token(session(&secret, "valid", 3600)?);
    assert!(write_meta(&mut client, "1").await.is_err());
    assert!(other.state().requests.is_empty(), "the read was redirected");
    assert_eq!(ledger.proposals().len(), 0);
    Ok(())
}

/// The controls: a head is signed from, and an explicit null starts at a fresh position each time.
#[tokio::test]
async fn a_head_and_an_explicit_null_are_signed_from() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("head-control");
    let registered = ledger.register(&secret)?;
    assert!(write_meta(&mut ledger.client(&secret), "1").await?);
    assert_eq!(
        Some(ledger.proposals()[0].position()),
        registered.position.as_deref()
    );

    let mut fresh = Vec::new();
    for _ in 0..2 {
        let ledger = Ledger::start().await?;
        assert!(write_meta(&mut ledger.client(&secret), "1").await?);
        fresh.push(ledger.proposals()[0].position().to_string());
    }
    assert_eq!(fresh[0].len(), 64);
    assert_ne!(fresh[0], fresh[1], "independent genesis writes");
    Ok(())
}
