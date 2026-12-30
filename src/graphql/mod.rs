//! Production-Ready GraphQL Client for KnishIO
//!
//! This module provides a complete GraphQL communication layer for KnishIO nodes,
//! with full compatibility with the JavaScript URQL client wrapper.
//!
//! # Features
//!
//! - **HTTP/HTTPS Queries & Mutations**: Full GraphQL operation support
//! - **WebSocket Subscriptions**: Real-time data with auto-reconnection
//! - **Connection Pooling**: Efficient resource management
//! - **Retry Logic**: Exponential backoff with configurable policies
//! - **Authentication**: Seamless token-based auth with auto-refresh
//! - **Error Handling**: Comprehensive error propagation and recovery
//! - **Timeout Management**: Request-level and global timeout controls
//! - **Debug Logging**: Structured logging with tracing support
//!
//! # Architecture
//!
//! The client follows the same patterns as the JavaScript implementation:
//! - `GraphQLClient` (equivalent to UrqlClientWrapper)
//! - Connection management with auth token integration
//! - Response formatting to match JavaScript output
//! - WebSocket subscription handling

use crate::error::{KnishIOError, Result};
use crate::recovery::{lock, LedgerStatus, MoleculeOutcome, RecoveryHandle, SentMolecules};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// Sub-modules for advanced functionality
mod connection_pool;
mod retry_policy;
mod websocket;

// Re-export public types from sub-modules
pub use connection_pool::{
    global_pool, ConnectionPool, PoolConfig as ConnectionPoolConfig, PoolStats,
};
pub use retry_policy::{
    execute_with_retry, RetryCondition, RetryExecutor, RetryPolicy, RetryStrategy,
};
pub use websocket::{
    ConnectionState, ReconnectConfig as WebSocketReconnectConfig, SubscriptionHandle,
    WebSocketManager,
};

/// The post-quantum `CipherHash` wrapper query. The validator intercepts this
/// operation, ML-KEM-decrypts `$Hash`, executes the inner request, and returns the
/// encrypted response in `{ data: { CipherHash: { hash } } }`. Byte-identical to
/// the string the other seven SDKs send.
const CIPHER_HASH_QUERY: &str = "query ( $Hash: String! ) { CipherHash ( Hash: $Hash ) { hash } }";

/// Asks the validator to finish a molecule it already admitted, and for its status.
const RECOVER_QUERY: &str = "mutation($molecularHash:String!,$recoverySecret:String!){RecoverMolecule(molecularHash:$molecularHash,recoverySecret:$recoverySecret){molecularHash status reason}}";
/// The status of a molecule, for the session that may see it.
const STATUS_QUERY: &str =
    "query($hash:String!){moleculeStatus(hash:$hash){molecularHash status reason}}";
/// How the validator's reason starts when it already holds a copy of the molecule. That copy may
/// be accepted or still pending, so the reply decides nothing.
const DUPLICATE_REASON: &str = "Molecule with this hash already exists";

/// Refusal when the validator's ML-KEM key does not hash to the pinned fingerprint.
const KEY_MISMATCH: &str = "Validator ML-KEM key does not match the pinned fingerprint";
/// Refusal when a fingerprint is pinned but the validator advertised no ML-KEM key.
const KEY_ABSENT: &str = "Validator sent no ML-KEM key; a fingerprint is pinned";
/// Refusal of a configured fingerprint that is not 64 hex characters.
const BAD_FINGERPRINT: &str = "validatorKeyFingerprint must be 64 hex characters";
/// Refusal of a subscription (always plaintext WebSocket) while encryption is on.
const PLAINTEXT_SUBSCRIPTION: &str = "Subscriptions are not encrypted; refused while encryption is on (set allowPlaintextSubscriptions to allow)";

/// A validator key fingerprint as stored: 64 hex characters, either case, lowercased.
fn normalize_fingerprint(fingerprint: &str) -> Result<String> {
    if fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(fingerprint.to_ascii_lowercase())
    } else {
        Err(KnishIOError::custom(BAD_FINGERPRINT))
    }
}

/// Check the validator's advertised ML-KEM key (standard base64) against a pinned
/// fingerprint: the lowercase hex SHA-256 of the raw key bytes, the validator's
/// `kem_fingerprint` rule. An absent key or an invalid encoding is refused.
fn check_pinned_key(pinned: &str, key: Option<&str>) -> std::result::Result<(), &'static str> {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};

    let key = key.ok_or(KEY_ABSENT)?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(key)
        .map_err(|_| KEY_MISMATCH)?;
    if hex::encode(Sha256::digest(&raw)) == pinned {
        Ok(())
    } else {
        Err(KEY_MISMATCH)
    }
}

/// Light parse of a GraphQL body's operation type + root field name, for the
/// CipherHash bypass decision (no full GraphQL parse needed). Operation type is the
/// first `query`/`mutation`/`subscription` keyword (default `query` for an anonymous
/// `{ ... }`); root field is the first identifier inside the top-level selection set.
fn parse_operation(query: &str) -> (String, String) {
    let lowered = query.to_ascii_lowercase();
    let op_type = ["query", "mutation", "subscription"]
        .iter()
        .filter_map(|kw| {
            lowered.find(kw).and_then(|idx| {
                let before_ok = idx == 0 || !lowered.as_bytes()[idx - 1].is_ascii_alphanumeric();
                let after = idx + kw.len();
                let after_ok =
                    after >= lowered.len() || !lowered.as_bytes()[after].is_ascii_alphanumeric();
                (before_ok && after_ok).then_some((idx, (*kw).to_string()))
            })
        })
        .min_by_key(|(idx, _)| *idx)
        .map(|(_, kw)| kw)
        .unwrap_or_else(|| "query".to_string());

    let name = query
        .find('{')
        .map(|brace| &query[brace + 1..])
        .and_then(|rest| {
            let start = rest.find(|c: char| c.is_ascii_alphabetic() || c == '_')?;
            let tail = &rest[start..];
            let end = tail
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(tail.len());
            Some(tail[..end].to_string())
        })
        .unwrap_or_default();

    (op_type, name)
}

/// Whether a GraphQL document proposes a molecule.
pub(crate) fn is_proposal(document: &str) -> bool {
    parse_operation(document) == ("mutation".to_string(), "ProposeMolecule".to_string())
}

/// Whether a recovery secret may be sent to `uri` without the CipherHash envelope: TLS, or this
/// machine.
fn is_protected(uri: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(uri) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let address = host.trim_start_matches('[').trim_end_matches(']');
    url.scheme() == "https"
        || host == "localhost"
        || address
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Header names and values as reqwest needs them.
fn parse_headers(headers: &HashMap<String, String>) -> Result<HeaderMap> {
    headers
        .iter()
        .map(|(name, value)| {
            let name = name
                .parse::<HeaderName>()
                .map_err(|_| KnishIOError::custom(format!("Invalid header name: {name}")))?;
            let value = value
                .parse::<HeaderValue>()
                .map_err(|_| KnishIOError::custom(format!("Invalid value for header {name}")))?;
            Ok((name, value))
        })
        .collect()
}

/// How far a request got before it failed.
enum SendError {
    /// Nothing reached the server
    NotSent(KnishIOError),
    /// The server refused the request without executing it
    Refused(KnishIOError),
    /// The request may have been executed
    Uncertain(KnishIOError),
}

impl From<SendError> for KnishIOError {
    fn from(error: SendError) -> Self {
        match error {
            SendError::NotSent(e) | SendError::Refused(e) | SendError::Uncertain(e) => e,
        }
    }
}

/// Where and how one GraphQL payload is posted.
struct Route<'a> {
    uri: &'a str,
    token: Option<&'a str>,
    /// Wrap the payload in the CipherHash envelope
    encrypt: bool,
    timeout: Option<Duration>,
    headers: HeaderMap,
}

/// GraphQL request structure
#[derive(Debug, Clone, Serialize)]
pub struct GraphQLRequest {
    /// GraphQL query string
    pub query: Option<String>,
    /// GraphQL mutation string  
    pub mutation: Option<String>,
    /// Variables for the operation
    pub variables: Option<Value>,
    /// Optional operation name for debugging
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation_name: Option<String>,
    /// Request timeout override
    #[serde(skip)]
    pub timeout: Option<Duration>,
    /// Request-specific headers
    #[serde(skip)]
    pub headers: HashMap<String, String>,
}

/// GraphQL response structure
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GraphQLResponse {
    /// Response data
    pub data: Option<Value>,
    /// GraphQL errors if any
    pub errors: Option<Vec<GraphQLError>>,
    /// Response extensions (server metadata)
    pub extensions: Option<Value>,
}

/// GraphQL error structure
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GraphQLError {
    /// Error message. An entry without one must not make the rest of the reply unreadable.
    #[serde(default)]
    pub message: String,
    /// Error locations in the query
    pub locations: Option<Vec<ErrorLocation>>,
    /// Error path
    pub path: Option<Vec<Value>>,
    /// Error extensions (custom error data)
    pub extensions: Option<HashMap<String, Value>>,
}

/// GraphQL error location
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ErrorLocation {
    /// Line number in the query
    pub line: u32,
    /// Column number in the query  
    pub column: u32,
}

/// WebSocket configuration for subscriptions
#[derive(Debug, Clone)]
pub struct SocketConfig {
    /// WebSocket URI for subscriptions
    pub socket_uri: String,
    /// App key for authentication
    pub app_key: String,
    /// Connection timeout
    pub connect_timeout: Option<Duration>,
    /// Keep-alive interval
    pub keep_alive_interval: Option<Duration>,
    /// Max reconnect attempts
    pub max_reconnect_attempts: Option<u32>,
    /// Reconnect delay
    pub reconnect_delay: Option<Duration>,
}

/// Retry configuration
#[derive(Debug, Clone)]
pub struct RetryConfig {
    /// Maximum number of retry attempts
    pub max_attempts: u32,
    /// Initial delay between retries
    pub initial_delay: Duration,
    /// Maximum delay between retries
    pub max_delay: Duration,
    /// Backoff multiplier (exponential backoff)
    pub backoff_multiplier: f64,
    /// Whether to retry on network errors
    pub retry_on_network_error: bool,
    /// Whether to retry on server errors (5xx)
    pub retry_on_server_error: bool,
}

/// GraphQL Client configuration
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Maximum number of connections
    pub max_connections: usize,
    /// Connection timeout
    pub connect_timeout: Duration,
    /// Request timeout
    pub request_timeout: Duration,
    /// Keep-alive timeout
    pub keep_alive_timeout: Duration,
    /// TCP keep-alive settings
    pub tcp_keepalive: Option<Duration>,
    /// Accept invalid TLS certificates (for self-signed certs in dev)
    pub insecure_tls: bool,
    /// Pinned fingerprint of the validator's ML-KEM key: 64 hex characters, the lowercase hex
    /// SHA-256 of the raw key. When set, a key from sign-in that does not match is refused and
    /// encrypted requests fail. `with_config` cannot return an error, so a malformed value is
    /// kept as given and matches no key; `set_validator_key_fingerprint` reports it instead.
    pub validator_key_fingerprint: Option<String>,
    /// Allow subscriptions, which travel as plaintext WebSocket messages, while encryption is
    /// on. Default `false`: `subscribe` refuses them.
    pub allow_plaintext_subscriptions: bool,
}

/// The subscription sockets of a client, one per socket URI and signed-in identity
type Sockets = Arc<Mutex<HashMap<(String, String), WebSocketManager>>>;

/// Main GraphQL client wrapper (equivalent to UrqlClientWrapper)
///
/// Clones share the connection pool, the subscription sockets and the record of molecules whose
/// outcome is unknown. Credentials belong to one clone and one endpoint.
#[derive(Clone)]
pub struct GraphQLClient {
    /// Server URI for GraphQL operations
    server_uri: String,
    /// WebSocket configuration for subscriptions
    socket_config: Option<SocketConfig>,
    /// Current authentication token
    auth_token: Option<String>,
    /// The validator no longer accepts this session. Shared by the clones that use it.
    session_ended: Arc<AtomicBool>,
    /// The validator's advertised ML-KEM public key (the CipherHash encryption
    /// target), learned at auth.
    pubkey: Option<String>,
    /// Pinned fingerprint of the validator's ML-KEM key (lowercase hex SHA-256), if any.
    validator_key_fingerprint: Option<String>,
    /// Why the last advertised validator key was refused; encrypted requests return it.
    key_refusal: Option<String>,
    /// Whether `subscribe` may open a plaintext WebSocket while encryption is on.
    allow_plaintext_subscriptions: bool,
    /// The wallet that signed the login (AUTH, or the ContinuID pointer's USER wallet) — holds
    /// the ML-KEM private key that decrypts CipherHash responses addressed to us.
    wallet: Option<crate::wallet::Wallet>,
    /// Whether to encrypt communications
    encrypt: bool,
    /// HTTP client with connection pooling. It never follows a redirect, so tokens, recovery
    /// secrets and signing heads stay with the configured server.
    http_client: Client,
    /// Headers sent with every request
    default_headers: HeaderMap,
    /// Molecules that were sent and whose outcome is unknown
    sent: SentMolecules,
    /// Retry configuration
    #[allow(dead_code)]
    retry_config: RetryConfig,
    /// Subscription sockets
    sockets: Sockets,
    /// Request timeout
    #[allow(dead_code)]
    request_timeout: Duration,
    /// Debug logging enabled
    #[allow(dead_code)]
    debug: bool,
}

impl Default for SocketConfig {
    fn default() -> Self {
        SocketConfig {
            socket_uri: String::new(),
            app_key: "knishio".to_string(),
            connect_timeout: Some(Duration::from_secs(10)),
            keep_alive_interval: Some(Duration::from_secs(30)),
            max_reconnect_attempts: Some(5),
            reconnect_delay: Some(Duration::from_secs(2)),
        }
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        RetryConfig {
            max_attempts: 3,
            initial_delay: Duration::from_millis(1000),
            max_delay: Duration::from_secs(30),
            backoff_multiplier: 2.0,
            retry_on_network_error: true,
            retry_on_server_error: true,
        }
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            max_connections: 100,
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(60),
            keep_alive_timeout: Duration::from_secs(90),
            tcp_keepalive: Some(Duration::from_secs(60)),
            insecure_tls: false,
            validator_key_fingerprint: None,
            allow_plaintext_subscriptions: false,
        }
    }
}

impl GraphQLClient {
    /// Create a new GraphQL client with default configuration
    pub fn new(server_uri: impl Into<String>) -> Self {
        Self::with_config(server_uri, ClientConfig::default(), RetryConfig::default())
    }

    /// Create a new GraphQL client with custom configuration
    pub fn with_config(
        server_uri: impl Into<String>,
        client_config: ClientConfig,
        retry_config: RetryConfig,
    ) -> Self {
        let http_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(client_config.request_timeout)
            .connect_timeout(client_config.connect_timeout)
            .pool_idle_timeout(client_config.keep_alive_timeout)
            .pool_max_idle_per_host(client_config.max_connections)
            .tcp_keepalive(client_config.tcp_keepalive)
            .user_agent(format!("KnishIO-Rust-SDK/{}", env!("CARGO_PKG_VERSION")))
            .danger_accept_invalid_certs(client_config.insecure_tls)
            .build()
            .unwrap_or_else(|e| {
                eprintln!("CRITICAL: Failed to create HTTP client: {}", e);
                Client::new()
            });

        let validator_key_fingerprint = client_config
            .validator_key_fingerprint
            .map(|fp| normalize_fingerprint(&fp).unwrap_or(fp));

        GraphQLClient {
            server_uri: server_uri.into(),
            socket_config: None,
            auth_token: None,
            session_ended: Arc::default(),
            pubkey: None,
            validator_key_fingerprint,
            key_refusal: None,
            allow_plaintext_subscriptions: client_config.allow_plaintext_subscriptions,
            wallet: None,
            encrypt: false,
            http_client,
            default_headers: HeaderMap::new(),
            sent: SentMolecules::default(),
            retry_config,
            sockets: Sockets::default(),
            request_timeout: client_config.request_timeout,
            debug: false,
        }
    }

    /// Create client with socket configuration for subscriptions
    pub fn with_socket(
        server_uri: impl Into<String>,
        socket_config: SocketConfig,
        encrypt: bool,
    ) -> Self {
        let mut client = Self::new(server_uri);
        client.socket_config = Some(socket_config);
        client.encrypt = encrypt;
        client
    }

    /// Set authentication data (equivalent to setAuthData in JS).
    ///
    /// `pubkey` is the validator's ML-KEM public key and `wallet` the client's AUTH
    /// wallet; both are required before the CipherHash transport can encrypt.
    ///
    /// With a pinned fingerprint, a key that is absent or does not match is not stored;
    /// the refusal is recorded and every encrypted request fails with it.
    pub fn set_auth_data(
        &mut self,
        token: String,
        pubkey: Option<String>,
        wallet: Option<crate::wallet::Wallet>,
    ) {
        self.auth_token = Some(token);
        self.session_ended = Arc::default();
        self.wallet = wallet;
        // An open subscription socket reconnects with the new token
        if let Some(key) = self.socket_key() {
            if let Some(socket) = lock(&self.sockets).get(&key) {
                socket.set_auth_token(self.auth_token.clone());
            }
        }
        match self.check_validator_key(pubkey.as_deref()) {
            Ok(()) => {
                self.pubkey = pubkey;
                self.key_refusal = None;
            }
            Err(refusal) => {
                self.pubkey = None;
                self.key_refusal = Some(refusal.to_string());
            }
        }
    }

    /// Check a validator ML-KEM key (standard base64) against the pinned fingerprint.
    /// Always passes when no fingerprint is pinned.
    pub fn check_validator_key(&self, pubkey: Option<&str>) -> Result<()> {
        match self.validator_key_fingerprint.as_deref() {
            Some(pinned) => check_pinned_key(pinned, pubkey).map_err(KnishIOError::custom),
            None => Ok(()),
        }
    }

    /// Pin (or with `None`, unpin) the fingerprint of the validator's ML-KEM key: 64 hex
    /// characters, either case. A stored key that does not match the new pin is dropped.
    pub fn set_validator_key_fingerprint(&mut self, fingerprint: Option<String>) -> Result<()> {
        self.validator_key_fingerprint = fingerprint
            .as_deref()
            .map(normalize_fingerprint)
            .transpose()?;
        if self.pubkey.is_some() {
            if let Err(refusal) = self.check_validator_key(self.pubkey.as_deref()) {
                self.pubkey = None;
                self.key_refusal = Some(refusal.to_string());
            }
        }
        Ok(())
    }

    /// Allow subscriptions (plaintext WebSocket) while encryption is on. Default `false`.
    pub fn set_allow_plaintext_subscriptions(&mut self, allow: bool) {
        self.allow_plaintext_subscriptions = allow;
    }

    /// Forget the token, the validator's key and the wallet of the session
    pub fn clear_auth_data(&mut self) {
        self.auth_token = None;
        self.session_ended = Arc::default();
        self.pubkey = None;
        self.key_refusal = None;
        self.wallet = None;
    }

    /// Whether this session has to be replaced before its token expires
    pub(crate) fn session_ended(&self) -> bool {
        self.session_ended.load(Ordering::Acquire)
    }

    /// Have the next operation that signs in replace this session
    pub(crate) fn end_session(&self) {
        self.session_ended.store(true, Ordering::Release);
    }

    /// Set server URI
    ///
    /// Credentials and the socket configuration belong to one endpoint: moving to another one
    /// forgets them, so nothing issued by the old server is sent to the new one. Sign in again and
    /// call `set_socket_config` for subscriptions there.
    pub fn set_uri(&mut self, uri: impl Into<String>) {
        let uri = uri.into();
        if uri != self.server_uri {
            self.clear_auth_data();
            self.socket_config = None;
            self.server_uri = uri;
        }
    }

    /// Set the WebSocket configuration for subscriptions at the current endpoint
    pub fn set_socket_config(&mut self, config: SocketConfig) {
        self.socket_config = Some(config);
    }

    /// Set headers to send with every request. The SDK's own headers win over them.
    ///
    /// # Errors
    ///
    /// A name or value that is not valid in an HTTP header.
    pub fn set_default_headers(&mut self, headers: &HashMap<String, String>) -> Result<()> {
        self.default_headers = parse_headers(headers)?;
        Ok(())
    }

    /// Molecules that were sent and whose outcome is unknown
    pub(crate) fn sent(&self) -> &SentMolecules {
        &self.sent
    }

    /// Continue the record of sent molecules of `other`
    pub(crate) fn share_sent(&mut self, other: &GraphQLClient) {
        self.sent = other.sent.clone();
    }

    /// Get current server URI
    pub fn get_uri(&self) -> &str {
        &self.server_uri
    }

    /// Get socket URI if configured
    pub fn get_socket_uri(&self) -> Option<&str> {
        self.socket_config
            .as_ref()
            .map(|config| config.socket_uri.as_str())
    }

    /// Set encryption mode
    pub fn set_encryption(&mut self, encrypt: bool) {
        self.encrypt = encrypt;
    }

    /// Get socket configuration
    pub fn get_socket_config(&self) -> Option<&SocketConfig> {
        self.socket_config.as_ref()
    }

    /// Get authentication token
    pub fn get_auth_token(&self) -> Option<String> {
        self.auth_token.clone()
    }

    /// Whether an outgoing GraphQL body should be wrapped in the CipherHash
    /// envelope. Bypass (plaintext): introspection `__schema`, `ContinuId`, the
    /// `AccessToken` mutation, and the U-isotope `ProposeMolecule` auth bootstrap —
    /// the key exchange itself cannot be encrypted. Mirrors the JS/Kotlin/validator
    /// bypass set exactly.
    fn should_encrypt(&self, payload: &Value) -> bool {
        let query = payload.get("query").and_then(Value::as_str).unwrap_or("");
        let (op_type, name) = parse_operation(query);

        if op_type == "query" && (name == "__schema" || name == "ContinuId") {
            return false;
        }
        if op_type == "mutation" && name == "AccessToken" {
            return false;
        }
        if op_type == "mutation" && name == "ProposeMolecule" {
            let isotope = payload
                .get("variables")
                .and_then(|v| v.get("molecule"))
                .and_then(|m| m.get("atoms"))
                .and_then(|a| a.get(0))
                .and_then(|a| a.get("isotope"))
                .and_then(Value::as_str);
            if isotope == Some("U") {
                return false;
            }
        }
        true
    }

    /// The envelope of a payload: the body to post and the wallet that opens the reply.
    ///
    /// Fails closed: if encryption is requested but no ML-KEM transport key is
    /// available, the request is refused rather than silently sent in plaintext.
    async fn wrap(
        &self,
        payload: Value,
        encrypt: bool,
    ) -> Result<(Value, Option<&crate::wallet::Wallet>)> {
        Ok(if encrypt {
            if let Some(refusal) = &self.key_refusal {
                return Err(KnishIOError::custom(refusal.clone()));
            }
            let wallet = self.wallet.as_ref().ok_or_else(|| {
                KnishIOError::custom(
                    "CipherHash: encryption is enabled but no ML-KEM transport key is available \
                     — authenticate first, or the validator advertised no ML-KEM pubkey",
                )
            })?;
            let server_pubkey = self.pubkey.as_deref().ok_or_else(|| {
                KnishIOError::custom(
                    "CipherHash: encryption is enabled but no ML-KEM transport key is available \
                     — authenticate first, or the validator advertised no ML-KEM pubkey",
                )
            })?;

            let hash_var = wallet
                .encrypt_string_ml(&payload.to_string(), server_pubkey)
                .await?;
            (
                json!({ "query": CIPHER_HASH_QUERY, "variables": { "Hash": hash_var } }),
                Some(wallet),
            )
        } else {
            (payload, None)
        })
    }

    /// POST a GraphQL payload once and read the reply, without judging its GraphQL errors.
    async fn send(
        &self,
        payload: Value,
        route: Route<'_>,
    ) -> std::result::Result<GraphQLResponse, SendError> {
        let mut headers = route.headers;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(token) = route.token {
            let token = token.parse::<HeaderValue>().map_err(|_| {
                SendError::NotSent(KnishIOError::custom("Invalid auth token header"))
            })?;
            headers.insert("X-Auth-Token", token);
        } else {
            headers.remove("X-Auth-Token");
        }

        let (body, wallet) = self
            .wrap(payload, route.encrypt)
            .await
            .map_err(SendError::NotSent)?;

        let mut request = self
            .http_client
            .post(route.uri)
            .headers(headers)
            .json(&body);
        if let Some(timeout) = route.timeout {
            request = request.timeout(timeout);
        }
        let response = request.send().await.map_err(|e| {
            let sent = !e.is_connect() && !e.is_builder();
            let error = KnishIOError::from_network_error(e);
            if sent {
                SendError::Uncertain(error)
            } else {
                SendError::NotSent(error)
            }
        })?;

        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED && route.token.is_some() {
            self.end_session();
        }
        if !status.is_success() {
            let error = KnishIOError::custom(format!("HTTP error: {status}"));
            return Err(match status.as_u16() {
                400 | 401 | 403 | 404 | 413 | 429 => SendError::Refused(error),
                _ => SendError::Uncertain(error),
            });
        }

        let text = response
            .text()
            .await
            .map_err(|e| SendError::Uncertain(KnishIOError::from_network_error(e)))?;
        Self::read_reply(&text, wallet)
            .await
            .map_err(SendError::Uncertain)
    }

    /// Parse a reply body, opening its CipherHash envelope with `wallet` when the request had one.
    async fn read_reply(
        text: &str,
        wallet: Option<&crate::wallet::Wallet>,
    ) -> Result<GraphQLResponse> {
        Ok(match wallet {
            Some(wallet) => {
                let parsed: Value = serde_json::from_str(text)
                    .map_err(|e| KnishIOError::custom(format!("Invalid response JSON: {e}")))?;
                match parsed
                    .get("data")
                    .and_then(|d| d.get("CipherHash"))
                    .and_then(|c| c.get("hash"))
                    .and_then(Value::as_str)
                {
                    // Encrypted reply → decrypt back to the inner GraphQL response.
                    Some(hash) => {
                        let map: HashMap<String, crate::wallet::EncryptedMessage> =
                            serde_json::from_str(hash).map_err(|e| {
                                KnishIOError::custom(format!(
                                    "CipherHash: malformed response map: {e}"
                                ))
                            })?;
                        let inner = wallet
                            .decrypt_my_message_ml(&map)
                            .await
                            .ok_or(KnishIOError::DecryptionKey)?;
                        serde_json::from_str(&inner).map_err(|e| {
                            KnishIOError::custom(format!(
                                "CipherHash: malformed inner response: {e}"
                            ))
                        })?
                    }
                    // No envelope. Only an errors-only reply (`data` absent, null or `{}`)
                    // passes through, so the validator's error stays visible. Plaintext
                    // `data` in reply to an encrypted request is refused: the validator
                    // re-encrypts every success, so it can only come from something else.
                    None => {
                        let data_is_empty = match parsed.get("data") {
                            None | Some(Value::Null) => true,
                            Some(Value::Object(fields)) => fields.is_empty(),
                            Some(_) => false,
                        };
                        if !data_is_empty {
                            return Err(KnishIOError::custom(
                                "CipherHash: plaintext reply to an encrypted request",
                            ));
                        }
                        serde_json::from_value(parsed).map_err(|e| {
                            KnishIOError::custom(format!("Invalid response JSON: {e}"))
                        })?
                    }
                }
            }
            None => serde_json::from_str(text)
                .map_err(|e| KnishIOError::custom(format!("Invalid response JSON: {e}")))?,
        })
    }

    /// Execute a GraphQL query
    ///
    /// A document that proposes a signed molecule follows the rules of [`GraphQLClient::mutate`].
    pub async fn query(&self, request: GraphQLRequest) -> Result<GraphQLResponse> {
        let document = request.query.clone();
        self.execute(document, request).await
    }

    /// Execute a GraphQL mutation. It is sent once and never retried.
    ///
    /// # Errors
    ///
    /// For a signed molecule, `KnishIOError::UnknownOutcome` when it may have been recorded but no
    /// usable decision came back. Every other error means that the ledger did not process it.
    ///
    /// The raw reply about a rejected molecule carries no receipt; `Mutation::execute` and the
    /// operations of `KnishIOClient` add it (`Response::recovery_handle`).
    pub async fn mutate(&self, request: GraphQLRequest) -> Result<GraphQLResponse> {
        let document = request.mutation.clone();
        self.execute(document, request).await
    }

    /// Post one document of either kind.
    async fn execute(
        &self,
        document: Option<String>,
        request: GraphQLRequest,
    ) -> Result<GraphQLResponse> {
        let (operation, field) = parse_operation(document.as_deref().unwrap_or_default());
        let payload = json!({
            "query": document,
            "variables": request.variables,
            "operationName": request.operation_name
        });
        let mut route = self.route(&payload);
        route.headers.extend(parse_headers(&request.headers)?);
        route.timeout = request.timeout;

        if operation == "mutation" && field == "ProposeMolecule" {
            let molecule = &payload["variables"]["molecule"];
            if let Some(handle) = RecoveryHandle::issue(&self.server_uri, molecule) {
                return self.propose(payload, route, handle).await;
            }
        }
        self.format_response(self.send(payload, route).await?)
    }

    /// The current session's route for `payload`
    fn route(&self, payload: &Value) -> Route<'_> {
        Route {
            uri: &self.server_uri,
            token: self.auth_token.as_deref(),
            encrypt: self.encrypt && self.should_encrypt(payload),
            timeout: None,
            headers: self.default_headers.clone(),
        }
    }

    /// Send a signed molecule once and judge the reply. Its signing position stays reserved.
    async fn propose(
        &self,
        mut payload: Value,
        route: Route<'_>,
        handle: RecoveryHandle,
    ) -> Result<GraphQLResponse> {
        let dispatch = self.sent.reserve(handle)?;
        payload["extensions"] = json!({ "knishioRecovery": dispatch.handle().digest() });

        let response = match self.send(payload, route).await {
            Ok(response) => response,
            Err(SendError::NotSent(e)) => return Err(dispatch.not_sent(e)),
            Err(SendError::Refused(e)) => return Err(dispatch.refused(e.to_string())),
            Err(SendError::Uncertain(e)) => return Err(dispatch.unknown(e.to_string())),
        };

        let molecular_hash = dispatch.handle().molecular_hash.as_str();
        let result = response
            .data
            .as_ref()
            .map_or(&Value::Null, |data| &data["ProposeMolecule"]);
        let doubt = if !result.is_object() {
            match self.format_response(response) {
                Err(e) => e.to_string(),
                Ok(_) => "the reply has no ProposeMolecule result".to_string(),
            }
        } else {
            match MoleculeOutcome::from_reply(result, molecular_hash) {
                Some(outcome) if outcome.status == LedgerStatus::Pending => {
                    "the molecule is pending".to_string()
                }
                Some(MoleculeOutcome {
                    status: LedgerStatus::Rejected,
                    reason: Some(reason),
                }) if reason.starts_with(DUPLICATE_REASON) => reason,
                Some(outcome) => {
                    dispatch.decided(&outcome);
                    return Ok(response);
                }
                None => "the reply does not state the outcome of this molecule".to_string(),
            }
        };
        Err(dispatch.unknown(doubt))
    }

    /// Send the identical signed molecule of `handle` once more, with the same recovery digest. A
    /// login is sent without this client's token.
    ///
    /// # Errors
    ///
    /// As [`GraphQLClient::mutate`], and a configuration error when this client is connected to
    /// another endpoint than the one the molecule was sent to.
    pub async fn resubmit(&self, handle: &RecoveryHandle) -> Result<GraphQLResponse> {
        self.sent.resend(handle)?;
        if handle.uri != self.server_uri {
            return Err(KnishIOError::ConfigurationError(format!(
                "The molecule was sent to {}: connect to it before resubmitting",
                handle.uri
            )));
        }
        let payload = json!({
            "query": crate::mutation::propose_molecule::PROPOSE_MOLECULE,
            "variables": { "molecule": handle.molecule },
            "operationName": null
        });
        let mut route = self.route(&payload);
        if handle.is_login() {
            route.token = None;
        }
        self.propose(payload, route, handle.clone()).await
    }

    /// Ask the validator what became of the molecule of `handle`.
    ///
    /// The recovery secret answers first, with or without a session; it is sent only inside the
    /// CipherHash envelope, over https or to this machine. Otherwise an existing session asks for
    /// the status. Nothing is signed, submitted or signed in to. The signing position is
    /// reserved afterwards, also for a handle from storage.
    pub async fn resolve_outcome(&self, handle: &RecoveryHandle) -> MoleculeOutcome {
        let outcome = self.ask_outcome(handle).await;
        if outcome.is_decided() {
            self.sent.decide(handle, &outcome);
        } else {
            self.sent.restore(handle, "the validator has not decided");
        }
        outcome
    }

    async fn ask_outcome(&self, handle: &RecoveryHandle) -> MoleculeOutcome {
        let hash = handle.molecular_hash.as_str();
        let connected = handle.uri == self.server_uri;
        let recover = || {
            json!({
                "query": RECOVER_QUERY,
                "variables": { "molecularHash": hash, "recoverySecret": handle.recovery_secret },
            })
        };

        let mut asked = false;
        if connected && self.encrypt && self.wallet.is_some() && self.pubkey.is_some() {
            let payload = recover();
            let route = self.route(&payload);
            if let Ok(reply) = self.send(payload, route).await {
                if let Some(outcome) = Self::outcome_in(&reply, "RecoverMolecule", hash) {
                    return outcome;
                }
                asked = reply.errors.is_none_or(|errors| errors.is_empty());
            }
        }
        // Without a token, so a session that ended does not get in the way
        let protected = is_protected(&handle.uri);
        if !asked && protected {
            let route = Route {
                uri: &handle.uri,
                token: None,
                encrypt: false,
                timeout: None,
                headers: if connected {
                    self.default_headers.clone()
                } else {
                    HeaderMap::new()
                },
            };
            if let Ok(reply) = self.send(recover(), route).await {
                if let Some(outcome) = Self::outcome_in(&reply, "RecoverMolecule", hash) {
                    return outcome;
                }
            }
        }

        if connected && self.auth_token.is_some() {
            let payload = json!({ "query": STATUS_QUERY, "variables": { "hash": hash } });
            let route = self.route(&payload);
            if let Ok(reply) = self.send(payload, route).await {
                if let Some(outcome) = Self::outcome_in(&reply, "moleculeStatus", hash) {
                    return outcome;
                }
            }
        }
        MoleculeOutcome::unknown(if asked || protected {
            "The validator gave no answer about this molecule"
        } else {
            "The recovery secret is not sent over an unprotected connection"
        })
    }

    fn outcome_in(reply: &GraphQLResponse, field: &str, hash: &str) -> Option<MoleculeOutcome> {
        MoleculeOutcome::from_reply(reply.data.as_ref()?.get(field)?, hash)
    }

    /// The registry key of this session's socket, when a socket is configured
    fn socket_key(&self) -> Option<(String, String)> {
        let config = self
            .socket_config
            .as_ref()
            .filter(|config| !config.socket_uri.is_empty())?;
        let identity = self.wallet.as_ref().and_then(|w| w.bundle.clone());
        Some((config.socket_uri.clone(), identity.unwrap_or_default()))
    }

    /// This session's socket, not necessarily open. Refused while encryption is on, unless
    /// plaintext subscriptions are allowed.
    fn socket(&self) -> Result<WebSocketManager> {
        if self.encrypt && !self.allow_plaintext_subscriptions {
            return Err(KnishIOError::custom(PLAINTEXT_SUBSCRIPTION));
        }
        let (Some(key), Some(config)) = (self.socket_key(), self.socket_config.as_ref()) else {
            return Err(KnishIOError::custom(
                "Socket not configured for subscriptions",
            ));
        };

        let defaults = WebSocketReconnectConfig::default();
        let reconnect = WebSocketReconnectConfig {
            max_attempts: config
                .max_reconnect_attempts
                .unwrap_or(defaults.max_attempts),
            initial_delay: config.reconnect_delay.unwrap_or(defaults.initial_delay),
            connection_timeout: config
                .connect_timeout
                .unwrap_or(defaults.connection_timeout),
            keep_alive_interval: config
                .keep_alive_interval
                .unwrap_or(defaults.keep_alive_interval),
            ..defaults
        };
        let mut sockets = lock(&self.sockets);
        let socket = sockets.entry(key).or_insert_with(|| {
            WebSocketManager::with_http(
                self.http_client.clone(),
                self.default_headers.clone(),
                config.socket_uri.clone(),
                None,
                config.app_key.clone(),
                reconnect,
                true,
            )
        });
        socket.set_auth_token(self.auth_token.clone());
        Ok(socket.clone())
    }

    fn all_sockets(&self) -> Vec<WebSocketManager> {
        lock(&self.sockets).values().cloned().collect()
    }

    /// Open the subscription socket and wait for the validator's acknowledgement
    pub async fn connect_socket(&self) -> Result<()> {
        self.socket()?.start().await
    }

    /// End every subscription and close the sockets. They stay closed until the next subscription.
    pub async fn disconnect_socket(&self) {
        for socket in self.all_sockets() {
            socket.disconnect().await;
        }
    }

    /// Whether a subscription socket is open and acknowledged
    pub fn is_socket_connected(&self) -> bool {
        self.all_sockets()
            .iter()
            .any(|socket| socket.state() == ConnectionState::Connected)
    }

    /// The ids of the active subscriptions
    pub fn subscription_ids(&self) -> Vec<String> {
        self.all_sockets()
            .iter()
            .flat_map(WebSocketManager::subscription_ids)
            .collect()
    }

    /// End the subscription with this id
    pub fn unsubscribe(&self, id: &str) {
        self.all_sockets().iter().any(|socket| socket.remove(id));
    }

    /// End every subscription; the socket stays open
    pub fn unsubscribe_all(&self) {
        for socket in self.all_sockets() {
            socket.remove_all();
        }
    }

    /// Subscribe to GraphQL subscription (WebSocket-based)
    ///
    /// All subscriptions of a client and its clones share one socket, which opens on first use.
    /// Returns once the validator acknowledged the connection and the request left. The
    /// subscription runs until the handle's `unsubscribe`, `unsubscribe_all`, or until the client
    /// and the handle are dropped; one that fails ends with a response that carries `errors`.
    ///
    /// Subscriptions travel as plaintext WebSocket messages, so they are refused while
    /// encryption is on unless `allow_plaintext_subscriptions` is set.
    pub async fn subscribe<F>(
        &self,
        request: GraphQLRequest,
        callback: F,
    ) -> Result<SubscriptionHandle>
    where
        F: FnMut(GraphQLResponse) + Send + 'static,
    {
        let socket = self.socket()?;
        let document = request
            .query
            .or(request.mutation)
            .ok_or_else(|| KnishIOError::custom("The subscription request has no document"))?;
        let callback = Mutex::new(callback);
        socket
            .subscribe_with(
                document,
                request.variables,
                request.operation_name,
                move |response| (*lock(&callback))(response),
            )
            .await
    }

    /// Format response (equivalent to formatResponse in JS)
    fn format_response(&self, response: GraphQLResponse) -> Result<GraphQLResponse> {
        // Check for errors
        if let Some(ref errors) = response.errors {
            if !errors.is_empty() {
                let error_msg = errors
                    .iter()
                    .map(|e| e.message.clone())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(KnishIOError::custom(format!(
                    "GraphQL errors: {}",
                    error_msg
                )));
            }
        }

        Ok(response)
    }
}

/// Helper function to create GraphQL query request
pub fn create_query_request(query: impl Into<String>, variables: Option<Value>) -> GraphQLRequest {
    GraphQLRequest {
        query: Some(query.into()),
        mutation: None,
        variables,
        operation_name: None,
        timeout: None,
        headers: HashMap::new(),
    }
}

/// Helper function to create GraphQL mutation request
pub fn create_mutation_request(
    mutation: impl Into<String>,
    variables: Option<Value>,
) -> GraphQLRequest {
    GraphQLRequest {
        query: None,
        mutation: Some(mutation.into()),
        variables,
        operation_name: None,
        timeout: None,
        headers: HashMap::new(),
    }
}

/// Helper function to create GraphQL subscription request
pub fn create_subscription_request(
    subscription: impl Into<String>,
    variables: Option<Value>,
    operation_name: Option<String>,
) -> GraphQLRequest {
    GraphQLRequest {
        query: Some(subscription.into()),
        mutation: None,
        variables,
        operation_name,
        timeout: None,
        headers: HashMap::new(),
    }
}

/// GraphQL Client connection statistics
#[derive(Debug, Clone, Serialize)]
pub struct GraphQLConnectionStats {
    pub active_subscriptions: usize,
    pub server_uri: String,
    pub is_authenticated: bool,
    pub encryption_enabled: bool,
}

/// Implementation of missing methods for compatibility
impl GraphQLClient {
    /// Get connection statistics
    pub async fn get_stats(&self) -> GraphQLConnectionStats {
        GraphQLConnectionStats {
            active_subscriptions: self.subscription_ids().len(),
            server_uri: self.server_uri.clone(),
            is_authenticated: self.auth_token.is_some(),
            encryption_enabled: self.encrypt,
        }
    }

    /// Health check method to verify server connectivity
    pub async fn health_check(&self) -> Result<bool> {
        let health_request = GraphQLRequest {
            query: Some("{ __typename }".to_string()),
            mutation: None,
            variables: None,
            operation_name: Some("HealthCheck".to_string()),
            timeout: Some(Duration::from_secs(5)),
            headers: HashMap::new(),
        };

        match self.query(health_request).await {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}

#[cfg(test)]
mod cipher_hash_transport_tests {
    use super::*;

    fn body(query: &str, variables: Value) -> Value {
        json!({ "query": query, "variables": variables, "operationName": Value::Null })
    }

    fn client() -> GraphQLClient {
        GraphQLClient::new("http://127.0.0.1:1/graphql")
    }

    /// The auth bootstrap and introspection must stay plaintext — the key exchange
    /// cannot be encrypted with a key it has not established yet.
    #[test]
    fn bypass_set_is_not_encrypted() {
        let c = client();

        assert!(!c.should_encrypt(&body("query { __schema { types { name } } }", Value::Null)));
        assert!(!c.should_encrypt(&body(
            "query ( $bundle: String ) { ContinuId ( bundle: $bundle ) { address } }",
            Value::Null
        )));
        assert!(!c.should_encrypt(&body("mutation { AccessToken { token } }", Value::Null)));
        assert!(!c.should_encrypt(&body(
            "mutation ( $molecule: MoleculeInput! ) { ProposeMolecule ( molecule: $molecule ) { status } }",
            json!({ "molecule": { "atoms": [ { "isotope": "U" } ] } }),
        )));
    }

    /// Everything else — including a ProposeMolecule that is NOT the U-isotope auth
    /// bootstrap — goes through the encrypted envelope.
    #[test]
    fn ordinary_operations_are_encrypted() {
        let c = client();

        assert!(c.should_encrypt(&body("query { Balance { address } }", Value::Null)));
        assert!(c.should_encrypt(&body(
            "mutation ( $molecule: MoleculeInput! ) { ProposeMolecule ( molecule: $molecule ) { status } }",
            json!({ "molecule": { "atoms": [ { "isotope": "M" } ] } }),
        )));
    }

    #[test]
    fn parse_operation_reads_type_and_root_field() {
        assert_eq!(
            parse_operation("query { Balance { address } }"),
            ("query".into(), "Balance".into())
        );
        assert_eq!(
            parse_operation(
                "mutation ( $m: MoleculeInput! ) { ProposeMolecule ( molecule: $m ) { status } }"
            ),
            ("mutation".into(), "ProposeMolecule".into())
        );
        // Anonymous selection sets default to `query`.
        assert_eq!(
            parse_operation("{ ContinuId { address } }"),
            ("query".into(), "ContinuId".into())
        );
    }

    /// Encryption enabled with no transport key must FAIL CLOSED rather than
    /// silently falling back to plaintext.
    #[tokio::test]
    async fn encryption_without_a_transport_key_fails_closed() {
        let mut c = client();
        c.set_encryption(true);

        let err = c
            .query(create_query_request("query { Balance { address } }", None))
            .await
            .expect_err("an encrypted request with no key must not be sent");
        assert!(
            err.to_string()
                .contains("CipherHash: encryption is enabled but no ML-KEM transport key"),
            "expected the fail-closed error, got: {err}"
        );
    }

    // ── Validator ML-KEM key pin ─────────────────────────────────────────────────────────

    /// Fingerprint of `ones_key()`: SHA-256 of 1,568 bytes of 0x01.
    const PIN_ONES: &str = "2580b8f4d43523776340a2895a99bcb943f42f6aa46ff7d35692ac7b2113aa8a";
    /// Fingerprint of 1,568 bytes of 0x02, which `ones_key()` does not match.
    const PIN_TWOS: &str = "804da2290fddcb44d163679b0f6f64eeff2b1fc47d44778075fbd3b4c85f178e";

    /// The validator key fixture: standard base64 of 1,568 bytes of 0x01.
    fn ones_key() -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode([1u8; 1568])
    }

    fn pinned_client(pin: &str) -> Result<GraphQLClient> {
        let mut c = client();
        c.set_validator_key_fingerprint(Some(pin.to_string()))?;
        Ok(c)
    }

    fn balance() -> GraphQLRequest {
        create_query_request("query { Balance { address } }", None)
    }

    /// The error `result` carries, or a test failure naming `what` if it was accepted.
    fn refused<T: std::fmt::Debug>(
        result: Result<T>,
        what: &str,
    ) -> std::result::Result<KnishIOError, Box<dyn std::error::Error>> {
        match result {
            Ok(accepted) => Err(format!("{what}, but it was accepted: {accepted:?}").into()),
            Err(err) => Ok(err),
        }
    }

    /// (a) A key that matches the pin is stored. The pin is accepted in either case.
    #[test]
    fn pinned_key_that_matches_is_stored() -> TestResult {
        let mut c = pinned_client(&PIN_ONES.to_uppercase())?;
        c.check_validator_key(Some(&ones_key()))?;
        c.set_auth_data("T".into(), Some(ones_key()), None);
        assert_eq!(c.pubkey, Some(ones_key()), "a matching key is stored");
        assert_eq!(c.key_refusal, None);
        Ok(())
    }

    /// (b) A key that does not match is refused with the message and never stored; encrypted
    /// requests then fail with the refusal.
    #[tokio::test]
    async fn pinned_key_that_does_not_match_is_refused() -> TestResult {
        let mut c = pinned_client(PIN_TWOS)?;
        for key in [ones_key(), "not base64!".to_string()] {
            let err = refused(
                c.check_validator_key(Some(&key)),
                "a key that does not match the pin must be refused",
            )?;
            assert!(err.to_string().contains(KEY_MISMATCH), "got: {err}");
        }

        c.set_encryption(true);
        c.set_auth_data("T".into(), Some(ones_key()), None);
        assert_eq!(c.pubkey, None, "a refused key is never stored");
        let err = refused(
            c.query(balance()).await,
            "an encrypted request after a refused key must not be sent",
        )?;
        assert!(err.to_string().contains(KEY_MISMATCH), "got: {err}");
        Ok(())
    }

    /// A pin set after sign-in drops a stored key that does not match it.
    #[test]
    fn pin_set_after_sign_in_drops_a_key_that_does_not_match() -> TestResult {
        let mut c = client();
        c.set_auth_data("T".into(), Some(ones_key()), None);
        c.set_validator_key_fingerprint(Some(PIN_TWOS.to_string()))?;
        assert_eq!(c.pubkey, None);
        assert_eq!(c.key_refusal.as_deref(), Some(KEY_MISMATCH));
        Ok(())
    }

    /// (c) With no pin, any key is stored, as before.
    #[test]
    fn without_a_pin_any_key_is_stored() -> TestResult {
        let mut c = client();
        c.check_validator_key(Some(&ones_key()))?;
        c.check_validator_key(None)?;
        c.set_auth_data("T".into(), Some(ones_key()), None);
        assert_eq!(c.pubkey, Some(ones_key()));
        assert_eq!(c.key_refusal, None);
        Ok(())
    }

    /// (d) A pin with no advertised key is refused.
    #[tokio::test]
    async fn pinned_key_that_is_absent_is_refused() -> TestResult {
        let mut c = pinned_client(PIN_ONES)?;
        let err = refused(
            c.check_validator_key(None),
            "a pin with no key must be refused",
        )?;
        assert!(err.to_string().contains(KEY_ABSENT), "got: {err}");

        c.set_encryption(true);
        c.set_auth_data("T".into(), None, None);
        assert_eq!(c.key_refusal.as_deref(), Some(KEY_ABSENT));
        let err = refused(
            c.query(balance()).await,
            "an encrypted request with a refused key must not be sent",
        )?;
        assert!(err.to_string().contains(KEY_ABSENT), "got: {err}");
        Ok(())
    }

    /// (e) A fingerprint that is not 64 hex characters is refused at configuration.
    #[test]
    fn malformed_fingerprint_is_refused_at_configuration() -> TestResult {
        let mut c = client();
        let non_hex = "g".repeat(64);
        for bad in [&PIN_ONES[..63], non_hex.as_str()] {
            let err = refused(
                c.set_validator_key_fingerprint(Some(bad.to_string())),
                "a malformed fingerprint must be refused",
            )?;
            assert!(err.to_string().contains(BAD_FINGERPRINT), "got: {err}");
        }
        assert_eq!(c.validator_key_fingerprint, None, "nothing is pinned");
        Ok(())
    }

    // ── Subscriptions while encrypting ───────────────────────────────────────────────────

    /// Subscriptions are plaintext WebSocket traffic: refused while encryption is on, unless
    /// the opt-in is set; the opted-in call then fails at the (absent) socket instead.
    #[tokio::test]
    async fn subscriptions_are_refused_while_encrypting() -> TestResult {
        let request =
            || create_subscription_request("subscription { ActiveWallet { address } }", None, None);

        let mut c = client();
        c.set_encryption(true);
        let err = refused(
            c.subscribe(request(), |_| {}).await,
            "a plaintext subscription must be refused while encrypting",
        )?;
        assert!(
            err.to_string().contains(PLAINTEXT_SUBSCRIPTION),
            "got: {err}"
        );

        c.set_allow_plaintext_subscriptions(true);
        let err = refused(
            c.subscribe(request(), |_| {}).await,
            "no socket is configured",
        )?;
        assert!(
            err.to_string()
                .contains("Socket not configured for subscriptions"),
            "the opt-in must pass the guard, got: {err}"
        );

        let plain = client();
        let err = refused(
            plain.subscribe(request(), |_| {}).await,
            "no socket is configured",
        )?;
        assert!(
            err.to_string()
                .contains("Socket not configured for subscriptions"),
            "encryption off must pass the guard, got: {err}"
        );
        Ok(())
    }

    /// A bypassed operation is NOT blocked by the missing-key check — it is allowed
    /// to reach the network (and fails there, against an unroutable URI).
    #[tokio::test]
    async fn bypassed_operation_is_not_blocked_by_the_key_check() {
        let mut c = client();
        c.set_encryption(true);

        let err = c
            .query(create_query_request(
                "query { __schema { types { name } } }",
                None,
            ))
            .await
            .expect_err("an unroutable URI must fail at the network layer");
        assert!(
            !err.to_string().contains("CipherHash:"),
            "introspection must bypass the CipherHash key check, got: {err}"
        );
    }

    // ── Replies to an encrypted request ──────────────────────────────────────────────────
    //
    // A loopback stub answers exactly one request with a fixed body, standing in for
    // whatever sits between the client and the validator.

    async fn read_request_body(socket: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if buffer.len() >= end + 4 + length {
                    return Ok(buffer[end + 4..end + 4 + length].to_vec());
                }
            }
            let n = socket.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "client closed the connection mid-request",
                ));
            }
            buffer.extend_from_slice(&chunk[..n]);
        }
    }

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    /// Serve one request on a loopback port, answering `200 OK` with `body`. Returns the URL.
    async fn stub_replying(body: &'static str) -> std::io::Result<String> {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/graphql", listener.local_addr()?);
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            if read_request_body(&mut socket).await.is_err() {
                return;
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            if socket.write_all(response.as_bytes()).await.is_ok() {
                let _ = socket.shutdown().await;
            }
        });
        Ok(url)
    }

    /// A client with encryption on and a transport key, so ordinary operations are wrapped.
    fn keyed_client(url: &str) -> Result<GraphQLClient> {
        let secret = crate::crypto::generate_secret("cipher-hash-reply-rule");
        let wallet = crate::wallet::Wallet::new(
            Some(&secret),
            None,
            Some("AUTH"),
            None,
            None,
            None,
            None,
            None,
        )?;
        let mut c = GraphQLClient::new(url);
        c.set_encryption(true);
        c.set_auth_data("T".into(), wallet.pubkey.clone(), Some(wallet));
        Ok(c)
    }

    /// Send an (encrypted) Balance query to a stub answering `reply`. The outer error is a test
    /// setup failure; the inner result is what the client made of the reply.
    async fn balance_query_against(
        reply: &'static str,
    ) -> std::result::Result<Result<GraphQLResponse>, Box<dyn std::error::Error>> {
        let url = stub_replying(reply).await?;
        let client = keyed_client(&url)?;
        Ok(client
            .query(create_query_request("query { Balance { address } }", None))
            .await)
    }

    #[tokio::test]
    async fn plaintext_data_reply_to_an_encrypted_request_is_rejected() -> TestResult {
        let err = match balance_query_against(r#"{"data":{"Balance":{"address":"x"}}}"#).await? {
            Ok(accepted) => {
                return Err(format!(
                "plaintext data was accepted as the reply to an encrypted request: {accepted:?}"
            )
                .into())
            }
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("CipherHash: plaintext reply"),
            "expected the plaintext-reply error, got: {err}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn errors_only_reply_keeps_the_validator_message() -> TestResult {
        let reply = r#"{"data":null,"errors":[{"message":"CipherHash: no envelope addressed to the validator"}]}"#;
        let err = match balance_query_against(reply).await? {
            Ok(accepted) => {
                return Err(
                    format!("an errors-only reply was returned as a success: {accepted:?}").into(),
                )
            }
            Err(err) => err,
        };
        assert!(
            err.to_string()
                .contains("CipherHash: no envelope addressed to the validator"),
            "the validator's message must stay visible, got: {err}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn undecryptable_envelope_is_rejected() -> TestResult {
        let outcome = balance_query_against(r#"{"data":{"CipherHash":{"hash":"{}"}}}"#).await?;
        assert!(
            outcome.is_err(),
            "an envelope with no entry for this wallet must not be accepted, got: {outcome:?}"
        );
        Ok(())
    }
}
