//! Requests go to the current endpoint, with its own credentials, headers and deadline.

mod common;

use common::{secret, session, write_meta, Ledger, TestResult};
use knishio_client::{create_query_request, ClientBuilder, GraphQLClient};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[tokio::test]
async fn a_new_endpoint_gets_the_requests_and_not_the_old_token() -> TestResult {
    let (a, b) = (Ledger::start().await?, Ledger::start().await?);
    let secret = secret("endpoint-switch");
    a.register(&secret)?;
    b.register(&secret)?;
    let mut client = a.client(&secret);
    client.set_auth_token(session(&secret, "token-of-a", 3600)?);
    assert!(write_meta(&mut client, "1").await?);

    client.set_uri(b.url.as_str())?;
    assert_eq!(client.get_uri().as_ref(), Some(&b.url));
    assert_eq!(client.get_current_uri().as_ref(), Some(&b.url));
    assert!(!client.is_authenticated(), "a's token is not valid at b");
    assert!(
        write_meta(&mut client, "2").await?,
        "b's head, not a's relayed one"
    );
    client
        .request_profile_auth_token(&secret, Some(false))
        .await?;
    assert!(write_meta(&mut client, "3").await?);

    assert_eq!(a.proposals().len(), 1, "nothing more goes to a");
    let at_b = b.state().requests.clone();
    assert_eq!(b.proposals().len(), 3);
    assert!(at_b
        .iter()
        .all(|r| r.token.as_deref() != Some("token-of-a")));
    assert_eq!(b.proposals()[2].token.as_deref(), Some("jwt-1"));

    // Back at a, a's session is used again
    client.set_uri(a.url.as_str())?;
    assert!(write_meta(&mut client, "4").await?);
    let sent = a.proposals();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].token.as_deref(), Some("token-of-a"));
    Ok(())
}

#[tokio::test]
async fn the_transport_forgets_its_token_when_it_moves() -> TestResult {
    let (a, b) = (Ledger::start().await?, Ledger::start().await?);
    let mut client = GraphQLClient::new(&a.url);
    client.set_auth_data("token-of-a".to_string(), None, None);
    client.set_uri(&a.url);
    client
        .query(create_query_request("{ __typename }", None))
        .await?;
    client.set_uri(&b.url);
    client
        .query(create_query_request("{ __typename }", None))
        .await?;

    assert_eq!(
        a.state().requests[0].token.as_deref(),
        Some("token-of-a"),
        "setting the same endpoint keeps the session"
    );
    assert_eq!(b.state().requests[0].token, None);
    Ok(())
}

/// The deadline of one request ends it and closes its connection; the client stays usable.
#[tokio::test]
async fn a_request_timeout_applies_to_that_request() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = GraphQLClient::new(format!("http://{}/graphql", listener.local_addr()?));
    let closed = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await?;
        // Never answers; ends when the client closes the connection
        tokio::io::copy(&mut (&mut socket).take(1 << 20), &mut tokio::io::sink()).await
    });

    let mut request = create_query_request("{ __typename }", None);
    request.timeout = Some(Duration::from_millis(300));
    let started = Instant::now();
    assert!(client.query(request).await.is_err());
    assert!(started.elapsed() < Duration::from_secs(5));
    tokio::time::timeout(Duration::from_secs(5), closed).await???;

    let ledger = Ledger::start().await?;
    let mut client = client;
    client.set_uri(&ledger.url);
    client
        .query(create_query_request("{ __typename }", None))
        .await?;
    Ok(())
}

#[tokio::test]
async fn headers_are_sent_and_cannot_replace_the_session() -> TestResult {
    let ledger = Ledger::start().await?;
    let secret = secret("headers");
    ledger.register(&secret)?;
    let mut client = ClientBuilder::new()
        .uri(ledger.url.as_str())
        .custom_header("X-Client-Version", "1.0.0")
        .secret(secret.as_str())
        .build()?;
    client.set_auth_token(session(&secret, "valid", 3600)?);
    assert!(write_meta(&mut client, "1").await?);
    assert_eq!(
        ledger.proposals()[0]
            .headers
            .get("x-client-version")
            .map(String::as_str),
        Some("1.0.0")
    );

    let mut transport = GraphQLClient::new(&ledger.url);
    transport.set_auth_data("valid".to_string(), None, None);
    let mut request = create_query_request("{ __typename }", None);
    for (name, value) in [
        ("X-Request-ID", "42"),
        ("X-Auth-Token", "other"),
        ("Content-Type", "text/plain"),
    ] {
        request.headers.insert(name.to_string(), value.to_string());
    }
    transport.query(request).await?;
    let sent = ledger.all("__typename").remove(0);
    assert_eq!(sent.headers["x-request-id"], "42");
    assert_eq!(sent.token.as_deref(), Some("valid"));
    assert_eq!(sent.headers["content-type"], "application/json");

    let mut request = create_query_request("{ __typename }", None);
    request
        .headers
        .insert("bad name".to_string(), String::new());
    assert!(transport.query(request).await.is_err());
    assert_eq!(ledger.all("__typename").len(), 1);
    Ok(())
}
