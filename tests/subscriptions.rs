//! The four public feeds over one real `graphql-transport-ws` socket, against a loopback server.

mod common;

use common::{secret, session, TestResult};
use futures_util::{SinkExt, StreamExt};
use knishio_client::subscribe::SubscriptionEvent;
use knishio_client::{generate_bundle_hash, KnishIOClient, SocketConfig};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

const PROTOCOL: &str = "graphql-transport-ws";

#[derive(Clone, Copy, PartialEq)]
enum Behaviour {
    Normal,
    /// Close instead of acknowledging
    Refuse,
    /// Never acknowledge
    Silent,
    /// Do not name the protocol
    NoProtocol,
}

#[derive(Default)]
struct Seen {
    /// Every message of the client, with the number of its connection
    messages: Vec<(usize, Value)>,
    /// A sender to each connection; dropping it closes the connection
    connections: Vec<Option<mpsc::UnboundedSender<Value>>>,
}

#[derive(Clone)]
struct Server {
    address: String,
    seen: Arc<Mutex<Seen>>,
}

impl Server {
    async fn start(behaviour: Behaviour) -> std::io::Result<Server> {
        Self::on(TcpListener::bind("127.0.0.1:0").await?, behaviour)
    }

    fn on(listener: TcpListener, behaviour: Behaviour) -> std::io::Result<Server> {
        let server = Server {
            address: listener.local_addr()?.to_string(),
            seen: Arc::default(),
        };
        let accepting = server.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let server = accepting.clone();
                tokio::spawn(async move { server.serve(stream, behaviour).await });
            }
        });
        Ok(server)
    }

    #[allow(clippy::result_large_err)] // the callback's signature is tungstenite's
    async fn serve(self, stream: tokio::net::TcpStream, behaviour: Behaviour) -> Option<()> {
        let mut socket = accept_hdr_async(stream, |request: &Request, mut response: Response| {
            if request.headers().get("Sec-WebSocket-Protocol")
                == Some(&HeaderValue::from_static(PROTOCOL))
                && behaviour != Behaviour::NoProtocol
            {
                response
                    .headers_mut()
                    .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(PROTOCOL));
            }
            Ok(response)
        })
        .await
        .ok()?;

        let (sender, mut outgoing) = mpsc::unbounded_channel();
        let number = {
            let mut seen = self.seen();
            seen.connections.push(Some(sender));
            seen.connections.len() - 1
        };
        loop {
            let reply = tokio::select! {
                message = socket.next() => {
                    let Message::Text(text) = message?.ok()? else { continue };
                    let message: Value = serde_json::from_str(&text).ok()?;
                    self.seen().messages.push((number, message.clone()));
                    match (message["type"].as_str()?, behaviour) {
                        ("connection_init", Behaviour::Refuse) => return None,
                        ("connection_init", Behaviour::Silent) => continue,
                        ("connection_init", _) => json!({ "type": "connection_ack" }),
                        ("ping", _) => json!({ "type": "pong" }),
                        _ => continue,
                    }
                }
                frame = outgoing.recv() => frame?,
            };
            socket
                .send(Message::Text(reply.to_string().into()))
                .await
                .ok()?;
        }
    }

    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn connections(&self) -> usize {
        self.seen().connections.len()
    }

    /// The messages of one type
    fn all(&self, kind: &str) -> Vec<Value> {
        let seen = self.seen();
        seen.messages
            .iter()
            .filter(|(_, message)| message["type"] == kind)
            .map(|(_, message)| message.clone())
            .collect()
    }

    /// Send a frame on the newest connection
    fn push(&self, frame: Value) {
        if let Some(Some(connection)) = self.seen().connections.last() {
            let _ = connection.send(frame);
        }
    }

    fn close_connection(&self) {
        if let Some(connection) = self.seen().connections.last_mut() {
            *connection = None;
        }
    }

    /// The id the client gave to the subscription of `field`
    fn id(&self, field: &str) -> Option<String> {
        self.all("subscribe")
            .iter()
            .rev()
            .find(|m| {
                let document = m["payload"]["query"].as_str().unwrap_or("");
                document.contains(&format!("{field}("))
            })
            .and_then(|m| m["id"].as_str().map(str::to_string))
    }

    fn event(&self, field: &str, data: Value) -> Result<(), String> {
        let id = self.id(field).ok_or(format!("no {field} subscription"))?;
        self.push(json!({ "id": id, "type": "next", "payload": { "data": { field: data } } }));
        Ok(())
    }
}

fn socket_config(address: &str) -> SocketConfig {
    SocketConfig {
        socket_uri: format!("ws://{address}/graphql/ws"),
        connect_timeout: Some(Duration::from_millis(800)),
        reconnect_delay: Some(Duration::from_millis(50)),
        max_reconnect_attempts: Some(3),
        ..SocketConfig::default()
    }
}

fn client(address: &str) -> KnishIOClient {
    KnishIOClient::new(
        format!("http://{address}/graphql"),
        None,
        Some(socket_config(address)),
        None,
        None,
        Some(false),
    )
}

/// A callback that queues its events, and the queue
fn queue() -> (
    impl Fn(SubscriptionEvent) + Send + Sync + 'static,
    mpsc::UnboundedReceiver<SubscriptionEvent>,
) {
    let (sender, receiver) = mpsc::unbounded_channel();
    (
        move |event| {
            let _ = sender.send(event);
        },
        receiver,
    )
}

async fn next(events: &mut mpsc::UnboundedReceiver<SubscriptionEvent>) -> Result<Value, String> {
    tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .map_err(|_| "no event within 5 s".to_string())?
        .map(|event| event.data)
        .ok_or("the subscription ended".to_string())
}

async fn until(what: &str, condition: impl Fn() -> bool) -> Result<(), String> {
    for _ in 0..500 {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err(format!("timed out waiting for {what}"))
}

/// Long enough for a frame that was sent to arrive
async fn settle() {
    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn four_feeds_share_one_socket_and_stop_independently() -> TestResult {
    let server = Server::start(Behaviour::Normal).await?;
    let secret = secret("four-feeds");
    let bundle = generate_bundle_hash(&secret);
    let mut client = client(&server.address);
    client.set_secret(secret.as_str());
    client.set_auth_token(session(&secret, "the-token", 3600)?);
    assert!(!client.is_subscription_websocket_connected().await);

    let (callback, mut molecules) = queue();
    let molecule = client.subscribe_create_molecule(None, callback).await?;
    let (callback, mut statuses) = queue();
    let status = client
        .subscribe_wallet_status(None, "TKN".to_string(), callback)
        .await?;
    let (callback, mut wallets) = queue();
    client.subscribe_active_wallet(None, callback).await?;
    let (callback, mut sessions) = queue();
    client
        .subscribe_active_session("type".to_string(), "id".to_string(), callback)
        .await?;

    assert_eq!(server.connections(), 1);
    assert!(client.is_subscription_websocket_connected().await);
    assert_eq!(client.active_subscription_count().await, 4);
    let init = server.all("connection_init");
    assert_eq!(init[0]["payload"]["authToken"], "the-token");

    until("four subscriptions", || server.all("subscribe").len() == 4).await?;
    let sent = server.all("subscribe");
    assert_eq!(sent[0]["payload"]["variables"], json!({ "bundle": bundle }));
    assert_eq!(
        sent[1]["payload"]["variables"],
        json!({ "bundle": bundle, "token": "TKN" })
    );
    assert_eq!(
        sent[3]["payload"]["variables"],
        json!({ "metaType": "type", "metaId": "id" })
    );

    for field in [
        "CreateMolecule",
        "WalletStatus",
        "ActiveWallet",
        "ActiveUser",
    ] {
        server.event(field, json!({ "from": field }))?;
    }
    assert_eq!(next(&mut molecules).await?["from"], "CreateMolecule");
    assert_eq!(next(&mut statuses).await?["from"], "WalletStatus");
    assert_eq!(next(&mut wallets).await?["from"], "ActiveWallet");
    assert_eq!(next(&mut sessions).await?["from"], "ActiveUser");

    // One stops, through its handle; the others go on
    molecule.unsubscribe();
    assert_eq!(client.active_subscription_count().await, 3);
    until("complete", || server.all("complete").len() == 1).await?;
    assert_eq!(server.all("complete")[0]["id"], molecule.operation_name);
    server.event("CreateMolecule", json!({ "late": true }))?;
    server.event("WalletStatus", json!({ "n": 2 }))?;
    assert_eq!(next(&mut statuses).await?["n"], 2);
    assert!(molecules.try_recv().is_err(), "an event after unsubscribe");

    // Another one through the client, the rest at once
    client.unsubscribe(&status.operation_name).await;
    assert_eq!(client.active_subscription_count().await, 2);
    client.unsubscribe_all().await;
    assert_eq!(client.active_subscription_count().await, 0);
    for field in ["WalletStatus", "ActiveWallet", "ActiveUser"] {
        server.event(field, json!({}))?;
    }
    settle().await;
    for events in [&mut statuses, &mut wallets, &mut sessions] {
        assert!(events.try_recv().is_err(), "an event after unsubscribe");
    }
    assert_eq!(server.connections(), 1);
    Ok(())
}

/// Two subscriptions to the same feed are two subscriptions, also across clones.
#[tokio::test]
async fn identical_feeds_are_independent() -> TestResult {
    let server = Server::start(Behaviour::Normal).await?;
    let one = client(&server.address);
    let two = one.clone();
    let (callback, mut first) = queue();
    let handle = one
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await?;
    let (callback, mut second) = queue();
    two.subscribe_active_wallet(Some("b".to_string()), callback)
        .await?;
    assert_eq!(server.connections(), 1);
    assert_eq!(one.active_subscription_count().await, 2);

    until("both", || server.all("subscribe").len() == 2).await?;

    handle.unsubscribe();
    server.event("ActiveWallet", json!({ "bundleHash": "b" }))?;
    assert_eq!(next(&mut second).await?["bundleHash"], "b");
    assert!(first.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn a_server_that_ends_a_subscription_removes_it() -> TestResult {
    let server = Server::start(Behaviour::Normal).await?;
    let client = client(&server.address);
    let (callback, mut events) = queue();
    client
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await?;
    let (callback, _other) = queue();
    client
        .subscribe_create_molecule(Some("a".to_string()), callback)
        .await?;
    until("both", || server.all("subscribe").len() == 2).await?;

    server.push(json!({ "id": server.id("ActiveWallet"), "type": "error",
        "payload": [{ "message": "no access" }] }));
    server.push(json!({ "id": server.id("CreateMolecule"), "type": "complete" }));
    server.push(json!({ "type": "ping" }));
    until("pong", || server.all("pong").len() == 1).await?;
    assert_eq!(client.active_subscription_count().await, 0);
    let last = events.try_recv()?;
    assert_eq!(last.errors().ok_or("no errors")?[0]["message"], "no access");
    assert!(events.try_recv().is_err(), "told once");
    assert!(client.is_subscription_websocket_connected().await);
    Ok(())
}

#[tokio::test]
async fn a_socket_that_cannot_be_opened_is_an_error() -> TestResult {
    for behaviour in [Behaviour::Refuse, Behaviour::Silent, Behaviour::NoProtocol] {
        let server = Server::start(behaviour).await?;
        let client = client(&server.address);
        let (callback, _) = queue();
        let result = client
            .subscribe_create_molecule(Some("a".to_string()), callback)
            .await;
        assert!(result.is_err());
        assert!(client.connect_subscription_websocket().await.is_err());
        assert!(!client.is_subscription_websocket_connected().await);
        assert_eq!(client.active_subscription_count().await, 0);
    }

    // Nothing listens
    let address = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let absent = client(&address.to_string());
    let (callback, _) = queue();
    assert!(absent
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await
        .is_err());

    // No socket is configured
    let bare = KnishIOClient::new("http://127.0.0.1:1", None, None, None, None, Some(false));
    let (callback, _) = queue();
    assert!(bare
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await
        .is_err());
    Ok(())
}

#[tokio::test]
async fn plaintext_subscriptions_stay_refused_while_encrypting() -> TestResult {
    let server = Server::start(Behaviour::Normal).await?;
    let mut client = client(&server.address);
    client.set_encrypt(true);
    let (callback, _) = queue();
    let refused = client.subscribe_create_molecule(Some("a".to_string()), callback);
    assert!(refused.await.is_err());
    assert!(client.connect_subscription_websocket().await.is_err());
    assert_eq!(server.connections(), 0);

    client.set_allow_plaintext_subscriptions(true);
    let (callback, _) = queue();
    client
        .subscribe_create_molecule(Some("a".to_string()), callback)
        .await?;
    assert_eq!(server.connections(), 1);
    Ok(())
}

/// A lost socket is reopened with the current token and resumes the active subscriptions only.
#[tokio::test]
async fn a_lost_socket_resumes_its_subscriptions() -> TestResult {
    let server = Server::start(Behaviour::Normal).await?;
    let secret = secret("reconnect");
    let mut client = client(&server.address);
    client.set_secret(secret.as_str());
    client.set_auth_token(session(&secret, "first", 3600)?);
    let (callback, mut events) = queue();
    client.subscribe_active_wallet(None, callback).await?;
    let (callback, mut ended) = queue();
    let handle = client.subscribe_create_molecule(None, callback).await?;
    handle.unsubscribe();
    client.set_auth_token(session(&secret, "second", 3600)?);
    until("unsubscribe", || server.all("complete").len() == 1).await?;

    server.close_connection();
    until("the second subscription", || {
        server.all("subscribe").len() == 3
    })
    .await?;
    assert_eq!(server.connections(), 2);
    assert_eq!(
        server.all("connection_init")[1]["payload"]["authToken"],
        "second"
    );
    server.event("ActiveWallet", json!({ "n": 1 }))?;
    assert_eq!(next(&mut events).await?["n"], 1);
    settle().await;
    assert!(events.try_recv().is_err(), "delivered twice");
    assert!(ended.try_recv().is_err());
    assert!(client.is_subscription_websocket_connected().await);
    Ok(())
}

#[tokio::test]
async fn reconnection_gives_up_after_the_configured_attempts() -> TestResult {
    // Acknowledges, then hangs up, every time
    let server = Server::start(Behaviour::Normal).await?;
    let client = client(&server.address);
    let (callback, mut events) = queue();
    client
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await?;
    for connection in 1..=4 {
        until("a connection", || {
            server.all("subscribe").len() == connection
        })
        .await?;
        server.close_connection();
    }
    settle().await;
    settle().await;
    assert_eq!(server.connections(), 4, "the first and three attempts");
    assert!(!client.is_subscription_websocket_connected().await);
    assert_eq!(client.active_subscription_count().await, 0);
    let last = events.try_recv()?;
    assert!(last.errors().is_some(), "the caller learns of the loss");
    assert!(events.try_recv().is_err(), "told once");

    // A new subscription starts over
    let (callback, _events) = queue();
    client
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await?;
    assert_eq!(server.connections(), 5);
    Ok(())
}

#[tokio::test]
async fn a_deliberate_disconnect_is_final() -> TestResult {
    let server = Server::start(Behaviour::Normal).await?;
    let client = client(&server.address);
    let (callback, mut events) = queue();
    client
        .subscribe_active_wallet(Some("a".to_string()), callback)
        .await?;
    client.disconnect_subscription_websocket().await?;
    assert!(!client.is_subscription_websocket_connected().await);
    assert_eq!(client.active_subscription_count().await, 0);
    let _ = server.event("ActiveWallet", json!({}));
    settle().await;
    settle().await;
    assert_eq!(server.connections(), 1, "it was reopened");
    assert!(events.try_recv().is_err());

    client.connect_subscription_websocket().await?;
    assert_eq!(server.connections(), 2);
    assert!(client.is_subscription_websocket_connected().await);
    Ok(())
}
