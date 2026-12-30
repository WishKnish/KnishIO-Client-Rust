//! GraphQL subscriptions over one WebSocket (`graphql-transport-ws`)
//!
//! A [`WebSocketManager`] owns one socket and the registry of the subscriptions it carries. The
//! socket opens on first use, reopens a bounded number of times when it is lost, and stays closed
//! after a deliberate disconnect.
//!
//! The socket is an HTTP upgrade made by the SDK's own HTTP client, so `wss` uses the same TLS
//! settings as GraphQL requests.

use crate::error::{KnishIOError, Result};
use crate::recovery::lock;
use crate::{GraphQLError, GraphQLResponse};
use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, CONNECTION, UPGRADE};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{interval_at, sleep, timeout, Instant};
use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
use tokio_tungstenite::tungstenite::{protocol::Role, Message};
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, warn};
use uuid::Uuid;

const PROTOCOL: &str = "graphql-transport-ws";

type Socket = WebSocketStream<reqwest::Upgraded>;
/// Receives each frame of one subscription; `false` ends the subscription
type Sink = Arc<dyn Fn(GraphQLResponse) -> bool + Send + Sync>;

/// WebSocket connection state
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Failed,
}

/// Configuration for WebSocket reconnection behavior
#[derive(Debug, Clone)]
pub struct ReconnectConfig {
    /// How many times in a row a lost socket is reopened before its subscriptions end
    pub max_attempts: u32,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub backoff_multiplier: f64,
    /// Limit for opening the socket, including the validator's acknowledgement
    pub connection_timeout: Duration,
    pub keep_alive_interval: Duration,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        ReconnectConfig {
            max_attempts: 5,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            backoff_multiplier: 2.0,
            connection_timeout: Duration::from_secs(10),
            keep_alive_interval: Duration::from_secs(30),
        }
    }
}

impl ReconnectConfig {
    /// The wait before reconnection number `attempt` (from 1)
    fn delay(&self, attempt: u32) -> Duration {
        let factor = self.backoff_multiplier.powi(attempt as i32 - 1);
        Duration::try_from_secs_f64(self.initial_delay.as_secs_f64() * factor)
            .map_or(self.max_delay, |delay| delay.min(self.max_delay))
    }
}

/// Handle of one active subscription
pub struct SubscriptionHandle {
    /// The subscription's unique id
    pub operation_name: String,
    unsubscribe_fn: Box<dyn Fn() + Send + Sync>,
}

// Manual Debug implementation since function pointers don't implement Debug
impl std::fmt::Debug for SubscriptionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionHandle")
            .field("operation_name", &self.operation_name)
            .field("unsubscribe_fn", &"<function>")
            .finish()
    }
}

impl SubscriptionHandle {
    pub fn new(operation_name: String, unsubscribe_fn: Box<dyn Fn() + Send + Sync>) -> Self {
        Self {
            operation_name,
            unsubscribe_fn,
        }
    }

    /// End this subscription. Its callback is not called for any event handled afterwards.
    pub fn unsubscribe(&self) {
        (self.unsubscribe_fn)();
    }
}

/// One WebSocket and the subscriptions it carries. Clones share both; the socket closes when the
/// last clone and subscription handle are dropped.
#[derive(Clone)]
pub struct WebSocketManager(Arc<Shared>);

struct Shared {
    socket_uri: String,
    app_key: String,
    http: reqwest::Client,
    headers: HeaderMap,
    auth_token: Mutex<Option<String>>,
    reconnect: ReconnectConfig,
    debug: bool,
    /// Held while a socket is being opened, so concurrent subscribers share one
    opening: tokio::sync::Mutex<()>,
    state: watch::Sender<ConnectionState>,
    connection: Mutex<Connection>,
}

#[derive(Default)]
struct Connection {
    /// Incremented by every new socket and every deliberate disconnect; a driver with an older
    /// number is no longer in charge
    epoch: u64,
    /// The running driver, if any
    commands: Option<mpsc::UnboundedSender<Command>>,
    subscriptions: HashMap<String, Subscription>,
}

#[derive(Clone)]
struct Subscription {
    payload: Value,
    sink: Sink,
}

enum Command {
    Subscribe(String, Value, oneshot::Sender<()>),
    Unsubscribe(String),
    Reconnect,
    Disconnect,
}

/// Why a socket stopped being served
enum Ended {
    Deliberately,
    ReconnectRequested,
    Lost(String),
}

/// Bearer tokens are never printed
impl std::fmt::Debug for WebSocketManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token = lock(&self.0.auth_token).as_ref().map(|_| "[REDACTED]");
        f.debug_struct("WebSocketManager")
            .field("socket_uri", &self.0.socket_uri)
            .field("auth_token", &token)
            .field("state", &*self.0.state.borrow())
            .finish()
    }
}

impl WebSocketManager {
    /// Create a new WebSocket manager. No connection is made until it is needed.
    pub fn new(
        socket_uri: String,
        auth_token: Option<String>,
        app_key: String,
        reconnect_config: ReconnectConfig,
        debug: bool,
    ) -> Self {
        Self::with_http(
            reqwest::Client::new(),
            HeaderMap::new(),
            socket_uri,
            auth_token,
            app_key,
            reconnect_config,
            debug,
        )
    }

    /// `new` with the HTTP client and headers that open the socket
    pub(crate) fn with_http(
        http: reqwest::Client,
        headers: HeaderMap,
        socket_uri: String,
        auth_token: Option<String>,
        app_key: String,
        reconnect: ReconnectConfig,
        debug: bool,
    ) -> Self {
        WebSocketManager(Arc::new(Shared {
            socket_uri,
            app_key,
            http,
            headers,
            auth_token: Mutex::new(auth_token),
            reconnect,
            debug,
            opening: tokio::sync::Mutex::new(()),
            state: watch::Sender::new(ConnectionState::Disconnected),
            connection: Mutex::default(),
        }))
    }

    /// Set the token for the next connection. An open socket keeps the one it was opened with.
    pub fn set_auth_token(&self, token: Option<String>) {
        *lock(&self.0.auth_token) = token;
    }

    /// Open the socket and wait until the validator acknowledged it. Does nothing when it is open.
    pub async fn start(&self) -> Result<()> {
        let shared = &self.0;
        let _opening = shared.opening.lock().await;

        let (epoch, reopening) = {
            let connection = lock(&shared.connection);
            (connection.epoch, connection.commands.is_some())
        };
        if reopening {
            // The driver may be reopening a lost socket: wait for its result
            let mut state = shared.state.subscribe();
            let settled = timeout(
                shared.reconnect.connection_timeout,
                state.wait_for(|state| *state != ConnectionState::Reconnecting),
            )
            .await
            .map_err(|_| KnishIOError::WebSocketError("The socket is reconnecting".into()))?
            .is_ok_and(|state| *state == ConnectionState::Connected);
            if settled {
                return Ok(());
            }
        }

        shared.state.send_replace(ConnectionState::Connecting);
        let socket = match shared.open().await {
            Ok(socket) => socket,
            Err(error) => {
                shared.state.send_replace(ConnectionState::Failed);
                return Err(error);
            }
        };

        let (commands, receiver) = mpsc::unbounded_channel();
        let mut connection = lock(&shared.connection);
        if connection.epoch != epoch {
            shared.state.send_replace(ConnectionState::Disconnected);
            return Err(KnishIOError::WebSocketError(
                "Disconnected while connecting".into(),
            ));
        }
        connection.epoch += 1;
        connection.commands = Some(commands);
        shared.state.send_replace(ConnectionState::Connected);
        tokio::spawn(drive(
            Arc::downgrade(shared),
            socket,
            receiver,
            connection.epoch,
        ));
        Ok(())
    }

    /// Subscribe, opening the socket if needed, and call `callback` with every event until the
    /// subscription ends. A subscription the validator refuses, or one lost with its socket, ends
    /// with a response that carries `errors`.
    ///
    /// The callback runs on the socket's task: hand long work to another task.
    ///
    /// # Errors
    ///
    /// The socket could not be opened, was not acknowledged, or was lost before the request left.
    pub async fn subscribe_with<F>(
        &self,
        query: String,
        variables: Option<Value>,
        operation_name: Option<String>,
        callback: F,
    ) -> Result<SubscriptionHandle>
    where
        F: Fn(GraphQLResponse) + Send + Sync + 'static,
    {
        let sink: Sink = Arc::new(move |response| {
            callback(response);
            true
        });
        self.register(query, variables, operation_name, sink).await
    }

    /// Subscribe and receive the events on a channel. Dropping the receiver ends the subscription.
    pub async fn subscribe(
        &self,
        query: String,
        variables: Option<Value>,
        operation_name: Option<String>,
    ) -> Result<mpsc::UnboundedReceiver<GraphQLResponse>> {
        let (sender, receiver) = mpsc::unbounded_channel();
        let sink: Sink = Arc::new(move |response| sender.send(response).is_ok());
        self.register(query, variables, operation_name, sink)
            .await?;
        Ok(receiver)
    }

    async fn register(
        &self,
        query: String,
        variables: Option<Value>,
        operation_name: Option<String>,
        sink: Sink,
    ) -> Result<SubscriptionHandle> {
        self.start().await?;

        let id = format!("subscription_{}", Uuid::new_v4());
        let payload = json!({
            "query": query,
            "variables": variables,
            "operationName": operation_name,
        });
        let (sent, on_wire) = oneshot::channel();
        let mut unfinished = Unfinished(Some((self, &id)));
        {
            let mut connection = lock(&self.0.connection);
            connection.subscriptions.insert(
                id.clone(),
                Subscription {
                    payload: payload.clone(),
                    sink,
                },
            );
            // Without a driver to take it, `sent` is dropped, which the wait below reports
            match &connection.commands {
                Some(commands) => {
                    let _ = commands.send(Command::Subscribe(id.clone(), payload, sent));
                }
                None => drop(sent),
            }
        }
        on_wire.await.map_err(|_| {
            KnishIOError::WebSocketError("The socket was lost while subscribing".into())
        })?;
        unfinished.0 = None;
        drop(unfinished);

        let manager = self.clone();
        let name = id.clone();
        Ok(SubscriptionHandle::new(
            name,
            Box::new(move || {
                manager.remove(&id);
            }),
        ))
    }

    /// End one subscription. `false` when there is none with this id.
    pub(crate) fn remove(&self, id: &str) -> bool {
        let mut connection = lock(&self.0.connection);
        let removed = connection.subscriptions.remove(id).is_some();
        if removed {
            if let Some(commands) = &connection.commands {
                let _ = commands.send(Command::Unsubscribe(id.to_string()));
            }
        }
        removed
    }

    /// End every subscription and keep the socket
    pub(crate) fn remove_all(&self) {
        for id in self.subscription_ids() {
            self.remove(&id);
        }
    }

    /// Unsubscribe from a specific subscription
    pub async fn unsubscribe(&self, subscription_id: &str) -> Result<()> {
        self.remove(subscription_id);
        Ok(())
    }

    /// End every subscription and close the socket. It is not reopened until the next `start` or
    /// `subscribe`.
    pub async fn disconnect(&self) {
        let mut connection = lock(&self.0.connection);
        connection.epoch += 1;
        connection.subscriptions.clear();
        if let Some(commands) = connection.commands.take() {
            let _ = commands.send(Command::Disconnect);
        }
        self.0.state.send_replace(ConnectionState::Disconnected);
    }

    /// Get current connection state
    pub async fn get_state(&self) -> ConnectionState {
        self.state()
    }

    pub(crate) fn state(&self) -> ConnectionState {
        *self.0.state.borrow()
    }

    /// Get number of active subscriptions
    pub async fn subscription_count(&self) -> usize {
        lock(&self.0.connection).subscriptions.len()
    }

    /// The ids of the active subscriptions
    pub fn subscription_ids(&self) -> Vec<String> {
        lock(&self.0.connection)
            .subscriptions
            .keys()
            .cloned()
            .collect()
    }

    /// Replace the open socket by a new one and resume the active subscriptions on it
    pub async fn reconnect(&self) -> Result<()> {
        match &lock(&self.0.connection).commands {
            Some(commands) => commands.send(Command::Reconnect).map_err(|_| {
                KnishIOError::WebSocketError("Failed to send reconnect command".into())
            }),
            None => Ok(()),
        }
    }
}

/// Removes a registration whose caller failed or was cancelled before it got its handle
struct Unfinished<'a>(Option<(&'a WebSocketManager, &'a String)>);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if let Some((manager, id)) = self.0 {
            manager.remove(id);
        }
    }
}

/// Clears the connection when its driver ends, for whatever reason
struct DriverEnd {
    shared: Weak<Shared>,
    epoch: u64,
}

impl Drop for DriverEnd {
    fn drop(&mut self) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let mut connection = lock(&shared.connection);
        if connection.epoch == self.epoch {
            connection.commands = None;
            connection.subscriptions.clear();
            shared.state.send_if_modified(|state| {
                let running = *state != ConnectionState::Failed;
                if running {
                    *state = ConnectionState::Disconnected;
                }
                running
            });
        }
    }
}

impl Shared {
    /// Open a socket: HTTP upgrade, `connection_init`, `connection_ack`
    async fn open(&self) -> Result<Socket> {
        timeout(self.reconnect.connection_timeout, self.handshake())
            .await
            .map_err(|_| KnishIOError::WebSocketError("Connection timeout".into()))?
    }

    async fn handshake(&self) -> Result<Socket> {
        let failed = |e: reqwest::Error| {
            KnishIOError::WebSocketError(format!("WebSocket connection failed: {e}"))
        };
        // The upgrade starts as an HTTP request, so `ws` and `wss` become `http` and `https`
        let url = match self.socket_uri.strip_prefix("ws") {
            Some(rest) => format!("http{rest}"),
            None => self.socket_uri.clone(),
        };
        let key = generate_key();
        let response = self
            .http
            .get(url)
            .headers(self.headers.clone())
            .header(CONNECTION, "Upgrade")
            .header(UPGRADE, "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", &key)
            .header("Sec-WebSocket-Protocol", PROTOCOL)
            .send()
            .await
            .map_err(failed)?;

        let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok());
        if response.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS
            || header("Sec-WebSocket-Accept") != Some(derive_accept_key(key.as_bytes()).as_str())
        {
            return Err(KnishIOError::WebSocketError(format!(
                "WebSocket connection failed: the server did not accept the upgrade (HTTP {})",
                response.status()
            )));
        }
        if header("Sec-WebSocket-Protocol") != Some(PROTOCOL) {
            return Err(KnishIOError::WebSocketError(format!(
                "WebSocket connection failed: the server does not speak {PROTOCOL}"
            )));
        }

        let upgraded = response.upgrade().await.map_err(failed)?;
        let mut socket = WebSocketStream::from_raw_socket(upgraded, Role::Client, None).await;

        let mut payload = json!({ "appKey": self.app_key });
        if let Some(token) = lock(&self.auth_token).as_ref() {
            payload["authToken"] = json!(token);
        }
        self.send(
            &mut socket,
            json!({ "type": "connection_init", "payload": payload }),
        )
        .await?;

        loop {
            let refusal = match socket.next().await {
                Some(Ok(Message::Text(text))) => {
                    let frame: Value = serde_json::from_str(&text)?;
                    match frame["type"].as_str() {
                        Some("connection_ack") => return Ok(socket),
                        Some("ping") => {
                            self.send(&mut socket, json!({ "type": "pong" })).await?;
                            continue;
                        }
                        other => format!("unexpected {other:?} message"),
                    }
                }
                Some(Ok(Message::Close(Some(frame)))) => {
                    format!("closed with {}: {}", frame.code, frame.reason)
                }
                Some(Ok(Message::Close(None))) | None => "closed".to_string(),
                Some(Ok(_)) => continue,
                Some(Err(e)) => e.to_string(),
            };
            return Err(KnishIOError::WebSocketError(format!(
                "The server did not acknowledge the connection: {refusal}"
            )));
        }
    }

    async fn send(&self, socket: &mut Socket, frame: Value) -> Result<()> {
        timeout(
            self.reconnect.connection_timeout,
            socket.send(Message::Text(frame.to_string().into())),
        )
        .await
        .map_err(|_| KnishIOError::WebSocketError("Sending a message timed out".into()))?
        .map_err(|e| KnishIOError::WebSocketError(format!("Failed to send message: {e}")))
    }

    fn log(&self, message: &str) {
        if self.debug {
            debug!("WebSocket {}: {}", self.socket_uri, message);
        }
    }

    /// Handle one text frame. Returns the reply it needs, if any.
    fn receive(&self, text: &str) -> Option<Value> {
        let mut frame: Value = match serde_json::from_str(text) {
            Ok(frame) => frame,
            Err(e) => {
                warn!("Ignoring a subscription message that is not JSON: {}", e);
                return None;
            }
        };
        let payload = frame["payload"].take();
        let id = frame["id"].as_str().unwrap_or_default();
        match frame["type"].as_str().unwrap_or_default() {
            "ping" => return Some(json!({ "type": "pong" })),
            "next" => {
                let sink = {
                    let connection = lock(&self.connection);
                    connection.subscriptions.get(id)?.sink.clone()
                };
                if let Some(errors) = payload.get("errors").filter(|errors| !errors.is_null()) {
                    warn!("A subscription event carries errors: {}", errors);
                }
                match serde_json::from_value::<GraphQLResponse>(payload) {
                    Ok(response) => {
                        // The receiver is gone: tell the validator
                        if !sink(response) {
                            lock(&self.connection).subscriptions.remove(id);
                            return Some(json!({ "id": id, "type": "complete" }));
                        }
                    }
                    Err(e) => warn!("Ignoring a malformed subscription event: {}", e),
                }
            }
            "error" => {
                let removed = lock(&self.connection).subscriptions.remove(id);
                if let Some(subscription) = removed {
                    let errors = serde_json::from_value(payload)
                        .unwrap_or_else(|_| vec![graphql_error("The subscription failed")]);
                    end_with(&subscription, errors);
                }
            }
            "complete" => {
                lock(&self.connection).subscriptions.remove(id);
            }
            _ => {}
        }
        None
    }
}

fn graphql_error(message: &str) -> GraphQLError {
    GraphQLError {
        message: message.to_string(),
        locations: None,
        path: None,
        extensions: None,
    }
}

/// Tell a subscription that it ended with `errors`
fn end_with(subscription: &Subscription, errors: Vec<GraphQLError>) {
    warn!(
        "A subscription ended: {}",
        errors
            .iter()
            .map(|e| e.message.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    (subscription.sink)(GraphQLResponse {
        data: None,
        errors: Some(errors),
        extensions: None,
    });
}

/// Serve one connection until it is closed on purpose or cannot be reopened. Holds the manager
/// only weakly, so dropping it closes the socket.
async fn drive(
    shared: Weak<Shared>,
    mut socket: Socket,
    mut commands: mpsc::UnboundedReceiver<Command>,
    epoch: u64,
) {
    let _end = DriverEnd {
        shared: shared.clone(),
        epoch,
    };
    let mut failures = 0;
    loop {
        let (ended, alive) = serve(&shared, &mut socket, &mut commands).await;
        if alive {
            failures = 0;
        }
        match ended {
            Ended::Deliberately => {
                let _ = timeout(Duration::from_secs(1), socket.close(None)).await;
                return;
            }
            Ended::ReconnectRequested => {}
            Ended::Lost(reason) => {
                let Some(shared) = shared.upgrade() else {
                    return;
                };
                shared.log(&format!("lost: {reason}"));
                // Nothing to resume: the next subscriber opens a new socket
                if lock(&shared.connection).subscriptions.is_empty() {
                    return;
                }
            }
        }
        match reopen(&shared, &mut commands, epoch, &mut failures).await {
            Some(reopened) => socket = reopened,
            None => return,
        }
    }
}

/// Exchange messages on an open socket. Also returns whether the validator sent anything.
async fn serve(
    shared: &Weak<Shared>,
    socket: &mut Socket,
    commands: &mut mpsc::UnboundedReceiver<Command>,
) -> (Ended, bool) {
    let mut alive = false;
    let Some(period) = shared.upgrade().map(|s| {
        s.reconnect
            .keep_alive_interval
            .max(Duration::from_millis(1))
    }) else {
        return (Ended::Deliberately, alive);
    };
    let mut last_seen = Instant::now();
    let mut keep_alive = interval_at(last_seen + period, period);

    loop {
        let (reply, sent) = tokio::select! {
            message = socket.next() => {
                let text = match message {
                    Some(Ok(Message::Close(_))) | None => {
                        return (Ended::Lost("closed by the server".into()), alive);
                    }
                    Some(Err(e)) => return (Ended::Lost(e.to_string()), alive),
                    Some(Ok(Message::Text(text))) => Some(text),
                    Some(Ok(_)) => None,
                };
                last_seen = Instant::now();
                alive = true;
                let Some(shared) = shared.upgrade() else {
                    return (Ended::Deliberately, alive);
                };
                (text.and_then(|text| shared.receive(&text)), None)
            }
            command = commands.recv() => match command {
                Some(Command::Subscribe(id, payload, sent)) => (
                    Some(json!({ "id": id, "type": "subscribe", "payload": payload })),
                    Some(sent),
                ),
                Some(Command::Unsubscribe(id)) => {
                    (Some(json!({ "id": id, "type": "complete" })), None)
                }
                Some(Command::Reconnect) => return (Ended::ReconnectRequested, alive),
                Some(Command::Disconnect) | None => return (Ended::Deliberately, alive),
            },
            _ = keep_alive.tick() => {
                if last_seen.elapsed() > period * 2 {
                    return (Ended::Lost("the server stopped answering".into()), alive);
                }
                (Some(json!({ "type": "ping" })), None)
            }
        };

        if let Some(reply) = reply {
            let Some(shared) = shared.upgrade() else {
                return (Ended::Deliberately, alive);
            };
            if let Err(e) = shared.send(socket, reply).await {
                return (Ended::Lost(e.to_string()), alive);
            }
        }
        if let Some(sent) = sent {
            let _ = sent.send(());
        }
    }
}

/// Reopen a lost socket and resume its subscriptions. `None` when it was closed on purpose or the
/// attempts are used up; in the second case every subscription is told.
async fn reopen(
    shared: &Weak<Shared>,
    commands: &mut mpsc::UnboundedReceiver<Command>,
    epoch: u64,
    failures: &mut u32,
) -> Option<Socket> {
    {
        let shared = shared.upgrade()?;
        let connection = lock(&shared.connection);
        if connection.epoch != epoch {
            return None;
        }
        shared.state.send_replace(ConnectionState::Reconnecting);
    }

    loop {
        let config = shared.upgrade()?.reconnect.clone();
        if *failures >= config.max_attempts {
            break;
        }
        *failures += 1;

        let wait = sleep(config.delay(*failures));
        tokio::pin!(wait);
        loop {
            tokio::select! {
                _ = &mut wait => break,
                command = commands.recv() => match command {
                    Some(Command::Disconnect) | None => return None,
                    Some(Command::Reconnect) => break,
                    // A new subscriber learns that the socket is down, a removed one needs nothing
                    Some(Command::Subscribe(..) | Command::Unsubscribe(_)) => {}
                },
            }
        }

        let shared = shared.upgrade()?;
        let mut socket = match shared.open().await {
            Ok(socket) => socket,
            Err(e) => {
                shared.log(&format!("reconnection {failures} failed: {e}"));
                continue;
            }
        };
        let mut waiting = Vec::new();
        let resumed: Vec<(String, Value)> = {
            let connection = lock(&shared.connection);
            if connection.epoch != epoch {
                return None;
            }
            // Registrations and their commands are queued under this lock, so everything queued up
            // to here is already part of the registry that is resumed
            while let Ok(command) = commands.try_recv() {
                if let Command::Subscribe(_, _, sent) = command {
                    waiting.push(sent);
                }
            }
            connection
                .subscriptions
                .iter()
                .map(|(id, subscription)| (id.clone(), subscription.payload.clone()))
                .collect()
        };
        let mut resume = Ok(());
        for (id, payload) in resumed {
            let frame = json!({ "id": id, "type": "subscribe", "payload": payload });
            resume = shared.send(&mut socket, frame).await;
            if resume.is_err() {
                break;
            }
        }
        if resume.is_ok() {
            let connection = lock(&shared.connection);
            if connection.epoch != epoch {
                return None;
            }
            shared.state.send_replace(ConnectionState::Connected);
            for sent in waiting {
                let _ = sent.send(());
            }
            return Some(socket);
        }
    }

    let shared = shared.upgrade()?;
    let ended: Vec<Subscription> = {
        let mut connection = lock(&shared.connection);
        if connection.epoch != epoch {
            return None;
        }
        shared.state.send_replace(ConnectionState::Failed);
        connection.subscriptions.drain().map(|(_, s)| s).collect()
    };
    for subscription in &ended {
        end_with(
            subscription,
            vec![graphql_error("The subscription socket was lost")],
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnection_waits_grow_up_to_the_limit() {
        let config = ReconnectConfig {
            initial_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(5),
            ..ReconnectConfig::default()
        };
        let waits: Vec<u64> = [1, 2, 3, 2000]
            .map(|attempt| config.delay(attempt).as_secs())
            .to_vec();
        assert_eq!(waits, [2, 4, 5, 5]);
    }

    #[tokio::test]
    async fn a_new_manager_is_not_connected() {
        let manager = WebSocketManager::new(
            "ws://localhost:8080/graphql".to_string(),
            Some("test-token".to_string()),
            "knishio".to_string(),
            ReconnectConfig::default(),
            true,
        );

        assert_eq!(manager.get_state().await, ConnectionState::Disconnected);
        assert_eq!(manager.subscription_count().await, 0);
        assert!(!format!("{manager:?}").contains("test-token"));
    }
}
