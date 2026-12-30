//! KnishIO client implementation
//!
//! This module provides the main client interface for interacting with
//! KnishIO distributed ledger nodes.

pub mod builder;

use crate::auth::AuthToken;
use crate::error::{KnishIOError, Result};
use crate::graphql::{GraphQLClient, SocketConfig};
use crate::molecule::Molecule;
use crate::recovery::{lock, MoleculeOutcome, RecoveryHandle};
use crate::response::Response;
use crate::subscribe::{
    ActiveSessionSubscribe, ActiveWalletSubscribe, CreateMoleculeSubscribe, Subscribe,
    SubscriptionEvent, SubscriptionHandle, SubscriptionManager, WalletStatusSubscribe,
};
use crate::types::{assign_meta, meta_value, MetaItem, OrderedValue, PolicyMap};
use crate::wallet::Wallet;
use rand;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// What all clones of a client share about one signing identity (bundle).
#[derive(Default)]
struct Identity {
    /// Held by the one write in progress, from its token refresh to the ledger's answer
    turn: Arc<tokio::sync::Mutex<()>>,
    state: Mutex<IdentityState>,
}

#[derive(Default)]
struct IdentityState {
    /// The USER wallet at the ContinuID head and the validator that accepted it. Set only by an
    /// accepted molecule; dispatching the next one clears it, so a lost or cancelled write leaves
    /// the head to be read from the ledger.
    head: Option<(String, Wallet)>,
    /// The latest login, for the clones whose own token expired
    session: Option<(SessionScope, AuthToken)>,
}

/// Where a login is valid
#[derive(PartialEq)]
struct SessionScope {
    uri: Option<String>,
    cell_slug: Option<String>,
    encrypt: bool,
}

/// The turn to write for one identity, released on drop
struct Turn {
    identity: Arc<Identity>,
    _permit: tokio::sync::OwnedMutexGuard<()>,
}

impl Turn {
    /// The head is unknown from here on
    fn forget_head(&self) {
        lock(&self.identity.state).head = None;
    }
}

/// Holds the auth-in-process flag up, and restores its value on drop, also when the login is
/// cancelled.
struct AuthInProcess {
    flag: Arc<AtomicBool>,
    previous: bool,
}

impl Drop for AuthInProcess {
    fn drop(&mut self) {
        self.flag.store(self.previous, Ordering::Release);
    }
}

/// Recipient type for request_tokens() method
///
/// Handles different ways to specify a token recipient:
/// - BundleHash: 64-char hex string representing a wallet bundle
/// - Secret: User secret to create a new wallet
/// - Wallet: Pre-existing wallet instance
/// - None: Request tokens for self (uses client's bundle)
#[derive(Debug, Clone)]
pub enum RecipientType {
    /// Bundle hash (64 hex chars)
    BundleHash(String),
    /// Secret to create wallet from
    Secret(String),
    /// Existing wallet
    Wallet(Wallet),
}

/// One destination in a multi-recipient transfer (WP line 544).
///
/// Provide `units` for a stackable per-unit transfer (its amount is `units.len()`), or `amount`
/// for a fungible transfer (not both). `batch_id` is optional — a distinct one is generated per
/// recipient when omitted, so each shadow wallet is independently claimable.
#[derive(Debug, Clone)]
pub struct TransferRecipient {
    /// Recipient bundle hash (64 hex chars)
    pub bundle_hash: String,
    /// Fungible amount (mutually exclusive with `units`)
    pub amount: Option<f64>,
    /// Stackable unit ids destined for this recipient (empty = fungible)
    pub units: Vec<String>,
    /// Optional explicit batch id for the recipient's shadow wallet
    pub batch_id: Option<String>,
}

/// Main KnishIO client (equivalent to KnishIOClient.js)
///
/// Provides the primary interface for interacting with KnishIO distributed ledger nodes.
/// Supports molecule creation, wallet management, GraphQL queries, and real-time subscriptions.
///
/// # Writing from several clones
///
/// Clones of one client write one at a time per identity: a write takes its turn, refreshes an
/// expired token, reads the ContinuID head, signs, sends once and waits for the ledger's answer.
/// Different identities do not wait for each other. Clients that were created separately do not
/// share turns: when two of them reach the same head, one signs and the other gets an error. Other
/// processes share nothing: let one process write for an identity.
///
/// Dropping a write's future before the molecule is sent cancels it. Dropping it later leaves a
/// molecule whose outcome is unknown, listed by `unresolved_molecules`.
///
/// # Examples
///
/// ```no_run
/// use knishio_client::ClientBuilder;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let client = ClientBuilder::new()
///     .uri("https://api.knish.io")
///     .build()?;
/// // client.set_secret("your-secret-here");
/// # let _ = client;
/// # Ok(())
/// # }
/// ```
pub struct KnishIOClient {
    /// List of KnishIO node URIs for GraphQL communication
    uris: Vec<String>,
    /// Current URI index for round-robin load balancing
    current_uri_index: usize,
    /// Optional cell slug for targeting specific sub-ledgers
    cell_slug: Option<String>,
    /// User secret for cryptographic operations and wallet generation
    secret: Option<String>,
    /// Bundle hash (64-character user identifier derived from secret)
    bundle: Option<String>,
    /// Optional pluggable hardware envelope encryption secret storage provider
    secret_storage: Option<std::sync::Arc<dyn crate::storage::SecretStorageProvider>>,

    /// Current authentication token for server requests
    auth_token: Option<AuthToken>,
    /// Map of authentication tokens by context
    auth_token_objects: HashMap<String, AuthToken>,
    /// Flag indicating if authentication is in progress
    auth_in_process: Arc<AtomicBool>,

    /// Server SDK version for compatibility checks
    server_sdk_version: u32,
    /// Whether to encrypt communications (ML-KEM quantum encryption)
    encrypt: bool,
    /// Whether to enable debug logging
    logging: bool,

    /// GraphQL client for node communication
    client: Option<GraphQLClient>,

    /// Last remainder wallet from molecule operations
    remainder_wallet: Option<Wallet>,
    /// Write turns, ContinuID heads and logins by bundle, shared by all clones
    identities: Arc<Mutex<HashMap<String, Arc<Identity>>>>,

    /// Abort controllers for cancelling in-flight requests
    abort_controllers: Arc<Mutex<HashMap<String, bool>>>,
    /// ML-KEM parameter set for quantum encryption
    pub mlkem_parameter_set: crate::wallet::MlKemParameterSet,
    /// OTS version of new keys this client derives from its secret (default: V2)
    pub ots_version: crate::wallet::OtsVersion,
}

impl KnishIOClient {
    /// Create a new KnishIO client (equivalent to constructor)
    pub fn new(
        uri: impl Into<UriParam>,
        cell_slug: Option<String>,
        socket: Option<SocketConfig>,
        client: Option<GraphQLClient>,
        server_sdk_version: Option<u32>,
        logging: Option<bool>,
    ) -> Self {
        let mut client_instance = KnishIOClient {
            uris: Vec::new(),
            current_uri_index: 0,
            cell_slug: None,
            secret: None,
            bundle: None,
            secret_storage: None,
            auth_token: None,
            auth_token_objects: HashMap::new(),
            auth_in_process: Arc::default(),
            server_sdk_version: server_sdk_version.unwrap_or(3),
            encrypt: false,
            logging: logging.unwrap_or(false),
            client: None,
            remainder_wallet: None,
            identities: Arc::default(),
            abort_controllers: Arc::new(Mutex::new(HashMap::new())),
            mlkem_parameter_set: crate::wallet::MlKemParameterSet::default(),
            ots_version: crate::wallet::OtsVersion::V2,
        };

        client_instance.initialize(uri, cell_slug, socket, client, server_sdk_version, logging);
        client_instance
    }

    /// Initialize the client with given parameters
    pub fn initialize(
        &mut self,
        uri: impl Into<UriParam>,
        cell_slug: Option<String>,
        socket: Option<SocketConfig>,
        client: Option<GraphQLClient>,
        server_sdk_version: Option<u32>,
        logging: Option<bool>,
    ) {
        self.reset();

        self.logging = logging.unwrap_or(false);
        self.auth_token_objects.clear();
        self.auth_in_process = Arc::default();
        let previous = self.client.take();
        self.abort_controllers = Arc::new(Mutex::new(HashMap::new()));

        if let Err(e) = self.set_uri(uri) {
            self.log("error", &format!("Failed to set URI: {}", e));
        }

        if let Some(cell) = cell_slug {
            self.set_cell_slug(cell);
        }

        for uri in &self.uris {
            // Create an empty AuthToken for now
            let auth_token = AuthToken::new(String::new(), None, None, None);
            self.auth_token_objects.insert(uri.clone(), auth_token);
        }

        self.log("info", &format!("KnishIOClient::initialize() - Initializing new Knish.IO client session for SDK version {}...", self.server_sdk_version));

        let mut transport = client
            .unwrap_or_else(|| GraphQLClient::new(self.get_current_uri().unwrap_or_default()));
        // The transport's endpoint is the current one, also when the caller configured it
        if let Some(index) = self.uris.iter().position(|uri| uri == transport.get_uri()) {
            self.current_uri_index = index;
        }
        if let Some(previous) = previous {
            transport.share_sent(&previous);
        }
        if let Some(socket) = socket {
            transport.set_socket_config(socket);
        }
        self.client = Some(transport);

        self.server_sdk_version = server_sdk_version.unwrap_or(3);
    }
    /// Get the ML-KEM parameter set
    pub fn mlkem_parameter_set(&self) -> crate::wallet::MlKemParameterSet {
        self.mlkem_parameter_set
    }

    /// Set the ML-KEM parameter set
    pub fn set_mlkem_parameter_set(&mut self, param_set: crate::wallet::MlKemParameterSet) {
        self.mlkem_parameter_set = param_set;
    }

    /// Get the OTS version of new keys this client derives from its secret
    pub fn ots_version(&self) -> crate::wallet::OtsVersion {
        self.ots_version
    }

    /// Set the OTS version of new keys this client derives from its secret
    pub fn set_ots_version(&mut self, ots_version: crate::wallet::OtsVersion) {
        self.ots_version = ots_version;
    }

    /// Pin (or with `None`, unpin) the fingerprint of the validator's ML-KEM key: 64 hex
    /// characters, either case, the lowercase hex SHA-256 of the raw key. With a pin, a
    /// sign-in whose advertised key is absent or does not match fails, and the key is never
    /// stored.
    pub fn set_validator_key_fingerprint(&mut self, fingerprint: Option<String>) -> Result<()> {
        self.client
            .as_mut()
            .ok_or(KnishIOError::NoClient)?
            .set_validator_key_fingerprint(fingerprint)
    }

    /// Allow subscriptions, which travel as plaintext WebSocket messages, while encryption is
    /// on. Default `false`: they are refused.
    pub fn set_allow_plaintext_subscriptions(&mut self, allow: bool) {
        if let Some(client) = self.client.as_mut() {
            client.set_allow_plaintext_subscriptions(allow);
        }
    }

    /// A new molecule whose signer wallets (remainder, ContinuID, buffer) are never below this
    /// client's OTS version
    fn new_molecule(&self) -> Molecule {
        let mut molecule = Molecule::new();
        molecule.min_ots_version = self.ots_version;
        molecule
    }

    /// The secret for one operation: the in-memory secret, else the one the secret storage
    /// provider holds for the bundle (JS `retrieveSecret`). A secret read from storage is never
    /// cached on the client.
    async fn operation_secret(&self) -> Result<String> {
        self.retrieve_secret(Default::default())
            .await?
            .ok_or(KnishIOError::MissingSecret)
    }

    /// Bind a ledger-returned wallet of this client's identity to the OTS version that derives
    /// its address from `secret`, preferring the client version.
    ///
    /// A wallet with no position or address takes the client version.
    ///
    /// # Errors
    ///
    /// `WalletCredential` when neither version derives the wallet's address.
    fn bind_own_wallet_ots_version(
        &self,
        secret: &str,
        wallet: &mut Wallet,
    ) -> Result<crate::wallet::OtsVersion> {
        let (Some(position), Some(address)) = (wallet.position.clone(), wallet.address.clone())
        else {
            wallet.set_ots_version(self.ots_version)?;
            return Ok(self.ots_version);
        };
        match crate::wallet::OtsVersion::detect(
            secret,
            &wallet.token,
            &position,
            &address,
            self.ots_version,
        ) {
            Some(version) => {
                wallet.set_ots_version(version)?;
                Ok(version)
            }
            None => {
                self.log("warn", &format!(
                    "KnishIO: wallet {address} is not derived from this secret at position {position} under OTS version 1 or 2."
                ));
                Err(KnishIOError::WalletCredential)
            }
        }
    }

    /// The transport, for a subscription class
    fn subscription_client(&self) -> Result<Arc<GraphQLClient>> {
        self.client
            .clone()
            .map(Arc::new)
            .ok_or(KnishIOError::NoClient)
    }

    /// Get the subscription manager for real-time subscriptions
    pub fn get_subscription_manager(&self) -> Result<Arc<SubscriptionManager>> {
        Ok(Arc::new(SubscriptionManager::new(
            self.subscription_client()?,
        )))
    }

    /// Set the WebSocket configuration for subscriptions at the current endpoint
    pub fn set_socket_config(&mut self, config: SocketConfig) {
        if let Some(client) = self.client.as_mut() {
            client.set_socket_config(config);
        }
    }

    /// Subscribe to CreateMolecule events (equivalent to subscribeCreateMolecule in JS)
    pub async fn subscribe_create_molecule<F>(
        &self,
        bundle: Option<String>,
        callback: F,
    ) -> Result<SubscriptionHandle>
    where
        F: Fn(SubscriptionEvent) + Send + Sync + 'static,
    {
        let subscription = CreateMoleculeSubscribe::new(self.subscription_client()?);

        let bundle = bundle.unwrap_or_else(|| self.get_bundle().unwrap_or_default().to_string());
        let variables = json!({
            "bundle": bundle
        });

        // Convert callback to Box<dyn Fn(Value)> for JavaScript compatibility
        let boxed_callback = Box::new(move |data: Value| {
            let event = SubscriptionEvent::new("CreateMolecule".to_string(), data);
            callback(event);
        });

        subscription.execute(variables, boxed_callback).await
    }

    /// Subscribe to WalletStatus events (equivalent to subscribeWalletStatus in JS)
    pub async fn subscribe_wallet_status<F>(
        &self,
        bundle: Option<String>,
        token: String,
        callback: F,
    ) -> Result<SubscriptionHandle>
    where
        F: Fn(SubscriptionEvent) + Send + Sync + 'static,
    {
        if token.is_empty() {
            return Err(KnishIOError::custom(
                "Token parameter is required for wallet status subscription",
            ));
        }

        let subscription = WalletStatusSubscribe::new(self.subscription_client()?);

        let bundle = bundle.unwrap_or_else(|| self.get_bundle().unwrap_or_default().to_string());
        let variables = json!({
            "bundle": bundle,
            "token": token
        });

        // Convert callback to Box<dyn Fn(Value)> for JavaScript compatibility
        let boxed_callback = Box::new(move |data: Value| {
            let event = SubscriptionEvent::new("WalletStatus".to_string(), data);
            callback(event);
        });

        subscription.execute(variables, boxed_callback).await
    }

    /// Subscribe to ActiveWallet events (equivalent to subscribeActiveWallet in JS)
    pub async fn subscribe_active_wallet<F>(
        &self,
        bundle: Option<String>,
        callback: F,
    ) -> Result<SubscriptionHandle>
    where
        F: Fn(SubscriptionEvent) + Send + Sync + 'static,
    {
        let subscription = ActiveWalletSubscribe::new(self.subscription_client()?);

        let bundle = bundle.unwrap_or_else(|| self.get_bundle().unwrap_or_default().to_string());
        let variables = json!({
            "bundle": bundle
        });

        // Convert callback to Box<dyn Fn(Value)> for JavaScript compatibility
        let boxed_callback = Box::new(move |data: Value| {
            let event = SubscriptionEvent::new("ActiveWallet".to_string(), data);
            callback(event);
        });

        subscription.execute(variables, boxed_callback).await
    }

    /// Subscribe to ActiveSession events (equivalent to subscribeActiveSession in JS)
    pub async fn subscribe_active_session<F>(
        &self,
        meta_type: String,
        meta_id: String,
        callback: F,
    ) -> Result<SubscriptionHandle>
    where
        F: Fn(SubscriptionEvent) + Send + Sync + 'static,
    {
        let subscription = ActiveSessionSubscribe::new(self.subscription_client()?);

        let variables = json!({
            "metaType": meta_type,
            "metaId": meta_id
        });

        // Convert callback to Box<dyn Fn(Value)> for JavaScript compatibility
        let boxed_callback = Box::new(move |data: Value| {
            let event = SubscriptionEvent::new("ActiveSession".to_string(), data);
            callback(event);
        });

        subscription.execute(variables, boxed_callback).await
    }

    /// Create a Query instance of the specified type (equivalent to createQuery in TS)
    ///
    /// Matches TS createQuery<T extends Query>(QueryClass) at lines 651-653
    ///
    /// # Type Parameters
    /// - `T`: Query type that implements Default
    ///
    /// # Returns
    /// New instance of the specified query type
    pub fn create_query<T>(&self) -> T
    where
        T: Default + crate::query::Query,
    {
        T::default()
    }

    /// Create a Subscribe instance of the specified type (equivalent to createSubscribe in JS)
    pub fn create_subscribe<T>(&self, graphql_client: GraphQLClient) -> Result<T>
    where
        T: From<GraphQLClient>,
    {
        Ok(T::from(graphql_client))
    }

    /// Open the subscription WebSocket and wait for the validator's acknowledgement
    pub async fn connect_subscription_websocket(&self) -> Result<()> {
        self.get_subscription_manager()?.connect().await
    }

    /// End every subscription and close the subscription WebSocket
    pub async fn disconnect_subscription_websocket(&self) -> Result<()> {
        self.get_subscription_manager()?.disconnect().await
    }

    /// Whether the subscription WebSocket is open and acknowledged
    pub async fn is_subscription_websocket_connected(&self) -> bool {
        self.client
            .as_ref()
            .is_some_and(GraphQLClient::is_socket_connected)
    }

    /// Stop all active subscriptions
    pub async fn stop_all_subscriptions(&self) -> Result<()> {
        self.unsubscribe_all().await;
        Ok(())
    }

    /// Get active subscription count
    pub async fn active_subscription_count(&self) -> usize {
        self.list_active_subscriptions().await.len()
    }

    /// List all active subscription IDs
    pub async fn list_active_subscriptions(&self) -> Vec<String> {
        self.client
            .as_ref()
            .map(GraphQLClient::subscription_ids)
            .unwrap_or_default()
    }

    /// Get a specific subscription by ID
    pub async fn get_subscription_by_id(&self, id: &str) -> Option<String> {
        self.get_subscription_manager()
            .ok()?
            .get_subscription(id)
            .await
    }

    /// Unsubscribe from a specific subscription (equivalent to unsubscribe in JS)
    ///
    /// # Arguments
    ///
    /// * `operation_name` - The subscription's id: its handle's `operation_name`
    pub async fn unsubscribe(&self, operation_name: &str) {
        if let Some(client) = &self.client {
            client.unsubscribe(operation_name);
        }
    }

    /// Unsubscribe from all active subscriptions (equivalent to unsubscribeAll in JS)
    ///
    /// This is an alias for `stop_all_subscriptions()` for JS SDK compatibility.
    pub async fn unsubscribe_all(&self) {
        if let Some(client) = &self.client {
            client.unsubscribe_all();
        }
    }

    /// Reset the client state
    pub fn reset(&mut self) {
        // Clones read the head from the ledger and sign in again too
        *lock(&self.identity(self.bundle.as_deref()).state) = IdentityState::default();
        self.secret = None;
        self.bundle = None;
        self.secret_storage = None;
        self.auth_token = None;
        self.remainder_wallet = None;
    }

    /// What the clones share about the identity `bundle`
    fn identity(&self, bundle: Option<&str>) -> Arc<Identity> {
        lock(&self.identities)
            .entry(bundle.unwrap_or_default().to_string())
            .or_default()
            .clone()
    }

    /// Wait for the turn to write for the identity `bundle`
    async fn take_turn(&self, bundle: Option<&str>) -> Turn {
        let identity = self.identity(bundle);
        let permit = identity.turn.clone().lock_owned().await;
        Turn {
            identity,
            _permit: permit,
        }
    }

    /// Take the turn to write and renew an expired session, before the head is read: the login
    /// itself moves the head. `require_session` also signs in without a token.
    async fn begin_write(&mut self, require_session: bool) -> Result<Turn> {
        let turn = self.take_turn(self.bundle.as_deref()).await;
        let renew = self.needs_new_session() || (require_session && self.auth_token.is_none());
        if renew && !self.is_auth_in_progress() && !self.adopt_session(&turn) {
            self.check_no_login_is_open()?;
            self.renew_session(&turn).await?;
        }
        Ok(turn)
    }

    /// Whether there was a session that is over: its token expired, the validator refused it, or it
    /// served one resubmission only
    fn needs_new_session(&self) -> bool {
        self.auth_token.as_ref().is_some_and(AuthToken::is_expired)
            || self
                .client
                .as_ref()
                .is_some_and(GraphQLClient::session_ended)
    }

    /// Use the login another clone made meanwhile, if there is a valid one
    fn adopt_session(&mut self, turn: &Turn) -> bool {
        let scope = self.session_scope(self.encrypt);
        let own = self.auth_token.as_ref().map(AuthToken::get_token);
        let shared = lock(&turn.identity.state)
            .session
            .as_ref()
            .filter(|(at, token)| {
                *at == scope && !token.is_expired() && Some(token.get_token()) != own
            })
            .map(|(_, token)| token.clone());
        let found = shared.is_some();
        if let Some(token) = shared {
            self.set_auth_token(token);
        }
        found
    }

    /// Refuse a sign-in the caller did not ask for while an earlier login of this identity has no
    /// known outcome: the two would compete.
    fn check_no_login_is_open(&self) -> Result<()> {
        let open = self
            .client
            .as_ref()
            .zip(self.bundle.as_deref())
            .and_then(|(client, bundle)| client.sent().login_of(bundle));
        match open {
            Some(attempt) => Err(attempt),
            None => Ok(()),
        }
    }

    /// Sign in with the client's secret, or as a guest without one
    async fn renew_session(&mut self, turn: &Turn) -> Result<()> {
        self.log("info", "Signing in: no valid access token");
        let secret = match self.secret.clone() {
            Some(secret) => Some(secret),
            None => self.stored_secret().await,
        };
        let cell_slug = self.cell_slug.clone();
        self.sign_in(turn, secret, cell_slug.as_deref(), Some(self.encrypt))
            .await?;
        Ok(())
    }

    fn session_scope(&self, encrypt: bool) -> SessionScope {
        SessionScope {
            uri: self.get_uri(),
            cell_slug: self.cell_slug.clone(),
            encrypt,
        }
    }

    /// Hold the auth-in-process flag up until the guard is dropped
    fn enter_auth(&self) -> AuthInProcess {
        AuthInProcess {
            previous: self.auth_in_process.swap(true, Ordering::AcqRel),
            flag: self.auth_in_process.clone(),
        }
    }

    /// De-initialize the client session (equivalent to deinitialize in JS)
    ///
    /// Clears the Knish.IO client session so that a new session can replace it.
    /// This is an alias for `reset()` with semantic clarity for session cleanup.
    pub fn deinitialize(&mut self) {
        self.log(
            "info",
            "KnishIOClient::deinitialize() - Clearing the Knish.IO client session...",
        );
        self.reset();
    }

    /// Set the URI(s) for the client. Requests go to the new endpoint from here on.
    ///
    /// A token is used only at the endpoint that issued it: a new endpoint needs its own sign-in
    /// and, for subscriptions, its own `set_socket_config`.
    pub fn set_uri(&mut self, uri: impl Into<UriParam>) -> Result<()> {
        let param: UriParam = uri.into();
        match param {
            UriParam::Single(uri) => self.uris = vec![uri],
            UriParam::Multiple(uris) => self.uris = uris,
        }
        if self.uris.is_empty() {
            return Ok(());
        }
        self.current_uri_index = rand::random_range(0..self.uris.len());
        let uri = self.uris[self.current_uri_index].clone();

        if let Some(client) = self.client.as_mut() {
            if client.get_uri() != uri {
                client.set_uri(uri.as_str());
                // A token is only valid where it was issued
                self.auth_token = self
                    .auth_token_objects
                    .get(&uri)
                    .filter(|token| {
                        !token.get_token().is_empty()
                            && token.get_wallet().and_then(|w| w.bundle.as_deref())
                                == self.bundle.as_deref()
                    })
                    .cloned();
                self.propagate_auth_to_transport();
                self.log("info", &format!("URI updated to: {}", uri));
            }
        }
        Ok(())
    }

    /// Set the cell slug
    pub fn set_cell_slug(&mut self, cell_slug: impl Into<String>) {
        self.cell_slug = Some(cell_slug.into());
    }

    /// Get a random URI from the list
    pub fn get_random_uri(&self) -> String {
        if self.uris.is_empty() {
            return String::new();
        }
        let index = rand::random_range(0..self.uris.len());
        self.uris[index].clone()
    }

    /// Check if the client has a secret
    pub fn has_secret(&self) -> bool {
        self.secret.is_some() || (self.secret_storage.is_some() && self.bundle.is_some())
    }

    /// Check if the client has a bundle
    pub fn has_bundle(&self) -> bool {
        self.bundle.is_some()
    }

    /// Get the bundle hash
    pub fn get_bundle(&self) -> Option<&str> {
        self.bundle.as_deref()
    }

    /// Get the stored secret (equivalent to getSecret in JS)
    ///
    /// Returns the user's secret for cryptographic operations.
    ///
    /// # Returns
    ///
    /// Result containing reference to the secret
    ///
    /// # Errors
    ///
    /// Returns `Unauthenticated` error if no secret is set
    pub fn get_secret(&self) -> Result<&str> {
        self.secret.as_deref().ok_or(KnishIOError::Unauthenticated)
    }

    /// Set the secret storage provider and optionally associate an active bundle hash
    pub fn set_secret_storage(
        &mut self,
        storage: std::sync::Arc<dyn crate::storage::SecretStorageProvider>,
        bundle_hash: Option<String>,
    ) {
        self.secret_storage = Some(storage);
        if let Some(bundle) = bundle_hash {
            self.bundle = Some(bundle);
        }
    }

    /// Get the configured secret storage provider
    pub fn get_secret_storage(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::storage::SecretStorageProvider>> {
        self.secret_storage.clone()
    }

    /// Asynchronously retrieve the secret from storage or return in-memory secret
    pub async fn retrieve_secret(
        &self,
        options: crate::storage::StorageOptions,
    ) -> Result<Option<String>> {
        if let Some(sec) = &self.secret {
            return Ok(Some(sec.clone()));
        }
        if let (Some(storage), Some(bundle)) = (&self.secret_storage, &self.bundle) {
            return storage.retrieve_secret(bundle, options).await;
        }
        Ok(None)
    }

    /// Get the cell slug (equivalent to getCellSlug in JS)
    ///
    /// Returns the currently defined cell identifier for this session.
    ///
    /// # Returns
    ///
    /// Option containing reference to the cell slug if set
    pub fn get_cell_slug(&self) -> Option<&str> {
        self.cell_slug.as_deref()
    }

    /// Convenience alias for get_cell_slug() (equivalent to cellSlug in JS)
    ///
    /// # Returns
    ///
    /// Option containing reference to the cell slug if set
    pub fn cell_slug(&self) -> Option<&str> {
        self.get_cell_slug()
    }

    /// Get the current active URI (equivalent to getUri in JS)
    ///
    /// Returns the URI currently being used by the GraphQL client.
    /// Falls back to cached current URI if client not initialized.
    ///
    /// # Returns
    ///
    /// Option containing the current URI string
    pub fn get_uri(&self) -> Option<String> {
        // Try to get from GraphQL client first (if available)
        if let Some(client) = &self.client {
            Some(client.get_uri().to_string())
        } else {
            // Fall back to cached current URI
            self.get_current_uri()
        }
    }

    /// Convenience alias for get_uri() (equivalent to uri in JS)
    ///
    /// # Returns
    ///
    /// Option containing the current URI string
    pub fn uri(&self) -> Option<String> {
        self.get_uri()
    }

    /// Hash a secret to produce a bundle hash (equivalent to hashSecret in JS)
    ///
    /// Computes the wallet bundle hash from a given secret using SHAKE256.
    /// This is primarily used internally by setSecret() but exposed for
    /// testing and external bundle generation.
    ///
    /// # Arguments
    ///
    /// * `secret` - The secret to hash
    ///
    /// # Returns
    ///
    /// 64-character hexadecimal bundle hash
    pub fn hash_secret(&self, secret: &str) -> String {
        use crate::crypto::generate_bundle_hash;
        self.log(
            "info",
            "KnishIOClient::hash_secret() - Computing wallet bundle from secret...",
        );
        generate_bundle_hash(secret)
    }

    // =================== Wallet Lifecycle Management ===================

    /// Get the current remainder wallet (equivalent to getRemainderWallet in JS)
    ///
    /// Returns the remainder wallet from the last molecule operation.
    /// This is critical for ContinuID relay race progression.
    ///
    /// # Returns
    ///
    /// Option containing reference to the remainder wallet if it exists
    pub fn get_remainder_wallet(&self) -> Option<&Wallet> {
        self.remainder_wallet.as_ref()
    }

    /// Get the source wallet for molecule operations (equivalent to getSourceWallet in JS)
    ///
    /// Queries ContinuID for the latest wallet position. If no ContinuID exists,
    /// creates a new wallet from the secret. This is the starting point for
    /// the ContinuID relay race.
    ///
    /// # Returns
    ///
    /// Result containing the source wallet ready for molecule operations
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - No secret is set
    /// - ContinuID query fails
    /// - Wallet creation fails
    pub async fn get_source_wallet(&mut self) -> Result<Wallet> {
        let _turn = self.begin_write(false).await?;
        let secret = self.operation_secret().await?;
        self.source_wallet_with(&secret).await
    }

    /// `get_source_wallet` with the operation's secret already resolved.
    async fn source_wallet_with(&self, secret: &str) -> Result<Wallet> {
        // Query ContinuID for latest wallet
        let mut source_wallet = if let Some(mut wallet) = self.signing_head().await? {
            // ContinuID exists, use it as source at the version that derives its address
            self.bind_own_wallet_ots_version(secret, &mut wallet)?;
            wallet
        } else {
            // No ContinuID, create new wallet from secret
            Wallet::new_with_ots_version(
                Some(secret),
                None, // bundle will be auto-generated from secret
                None, // token defaults to "USER"
                None, // address
                None, // position will be auto-generated
                None, // batch_id
                None, // characters
                Some(self.mlkem_parameter_set),
                self.ots_version,
            )?
        };

        // Generate wallet key if we have position
        if let Some(position) = &source_wallet.position {
            source_wallet.key = Some(source_wallet.ots_version.derive_key(
                secret,
                &source_wallet.token,
                position,
            ));
        }

        Ok(source_wallet)
    }

    /// The wallet at the identity's USER ContinuID head, to sign from. `None` only when the ledger
    /// states that there is none.
    ///
    /// # Errors
    ///
    /// Any failed read, and `InvalidResponse` for a reply that is not a usable USER head of this
    /// identity. Nothing may be signed then: the position could be one that was used before.
    async fn signing_head(&self) -> Result<Option<Wallet>> {
        use crate::crypto::verify_address_format as is_hash;

        let bundle = self.bundle.as_deref().ok_or(KnishIOError::MissingBundle)?;
        let head = match self.continu_id(bundle, Some("USER")).await {
            Ok(Some(head)) => head,
            Ok(None) => return Ok(None),
            // While the validator is away, name the molecule that has to be sent first
            Err(error) => {
                let unsent = self.client.as_ref().map(GraphQLClient::sent);
                return Err(unsent
                    .and_then(|sent| sent.unsent_of(bundle))
                    .unwrap_or(error));
            }
        };
        let usable = head["bundleHash"] == bundle
            && head["tokenSlug"] == "USER"
            && head["position"].as_str().is_some_and(is_hash)
            && head["address"].as_str().is_some_and(is_hash);
        if !usable {
            return Err(KnishIOError::InvalidResponse);
        }
        Wallet::from_response_data(head).map(Some)
    }

    /// Create a new Molecule for transaction operations (equivalent to createMolecule in JS)
    ///
    /// This method instantiates a new Molecule with proper source and remainder wallets,
    /// implementing the ContinuID relay race pattern. If no source wallet is provided,
    /// it will attempt to use the last remainder wallet (for continuity) or create a new one.
    ///
    /// # Arguments
    ///
    /// * `secret` - Optional secret (defaults to client secret)
    /// * `bundle` - Optional bundle hash (defaults to client bundle)
    /// * `source_wallet` - Optional source wallet (will be determined if not provided)
    /// * `remainder_wallet` - Optional remainder wallet (will be created if not provided)
    ///
    /// # Returns
    ///
    /// Result containing the newly created Molecule ready for transaction operations
    ///
    /// # Errors
    ///
    /// Returns error if:
    /// - No secret is available
    /// - Source wallet determination fails
    /// - Remainder wallet creation fails
    /// - `UnknownOutcome` or `PositionUsed`: the source position already signed another molecule
    ///
    /// The caller signs and sends the molecule itself, outside the write turn that the client's
    /// own operations hold: do not let another clone write for this identity in between. The client
    /// learns of the signature only when the molecule is submitted through it: once signed, submit
    /// it and sign nothing else from the same source.
    pub async fn create_molecule(
        &mut self,
        secret: Option<String>,
        bundle: Option<String>,
        source_wallet: Option<Wallet>,
        remainder_wallet: Option<Wallet>,
    ) -> Result<Molecule> {
        // A login would move the head away from a given source wallet
        let _turn = match source_wallet {
            None => self.begin_write(false).await?,
            Some(_) => self.take_turn(self.bundle.as_deref()).await,
        };
        self.build_molecule(secret, bundle, source_wallet, remainder_wallet)
            .await
    }

    /// `create_molecule` within a write turn.
    async fn build_molecule(
        &mut self,
        secret: Option<String>,
        bundle: Option<String>,
        source_wallet: Option<Wallet>,
        remainder_wallet: Option<Wallet>,
    ) -> Result<Molecule> {
        self.log(
            "info",
            "KnishIOClient::create_molecule() - Creating a new molecule...",
        );

        // Use the provided secret or the one the client holds (in memory or in its secret storage)
        let secret = match secret {
            Some(secret) => secret,
            None => self.operation_secret().await?,
        };
        let bundle = bundle.or_else(|| self.bundle.clone());

        // The last molecule was accepted and left a USER remainder: it is the ContinuID head, unless
        // another client of this process signed there since
        let own = crate::crypto::generate_bundle_hash(&secret);
        let relay = lock(&self.identity(self.bundle.as_deref()).state)
            .head
            .as_ref()
            .filter(|(uri, _)| self.get_uri().as_ref() == Some(uri))
            .filter(|(_, head)| Self::check_position_is_free(&own, head).is_ok())
            .map(|(_, head)| head.clone());

        // For a non-USER source wallet (V/B isotopes), the current USER ContinuID position, read
        // before the client's remainder wallet is replaced below; the I atom names it as
        // previousPosition. A bundle without a ContinuID gets a fresh position.
        let continuid_position = match &source_wallet {
            Some(source) if source.token != "USER" => {
                let head = match &relay {
                    Some(head) => Some(head.clone()),
                    None => self.signing_head().await?,
                };
                match head {
                    Some(head) => head.position,
                    None => Some(Wallet::generate_position(64)),
                }
            }
            _ => None,
        };

        // The source wallet: the given one, else the relayed remainder, else the ContinuID head
        let source_wallet = match source_wallet.or(relay) {
            Some(wallet) => wallet,
            None => self.source_wallet_with(&secret).await?,
        };
        Self::check_position_is_free(&own, &source_wallet)?;

        // Create remainder wallet for next transaction
        let remainder = if let Some(wallet) = remainder_wallet {
            wallet
        } else {
            // Create new remainder wallet: never below the client's OTS version, so a client set
            // to v2 moves the identity's ContinuID head to v2
            Wallet::new_with_ots_version(
                Some(&secret),
                bundle.as_deref(),
                Some("USER"), // Always USER token for remainder
                None,         // address will be generated
                None,         // position will be generated
                source_wallet.batch_id.as_deref(),
                source_wallet.characters.as_deref(),
                Some(self.mlkem_parameter_set),
                source_wallet.ots_version.at_least(self.ots_version),
            )?
        };

        // Store remainder wallet for next molecule
        self.remainder_wallet = Some(remainder.clone());

        // Create and configure molecule
        let mut molecule = self.new_molecule();
        molecule.secret = Some(secret);
        molecule.source_wallet = Some(source_wallet);
        molecule.remainder_wallet = Some(remainder);
        molecule.cell_slug = self.cell_slug.clone();
        molecule.version = (self.server_sdk_version.to_string()
            == crate::versions::VERSIONED_ATOM_HASHING)
            .then(|| crate::versions::VERSIONED_ATOM_HASHING.to_string());
        molecule.continuid_position = continuid_position;
        molecule.bundle = bundle;

        Ok(molecule)
    }

    /// Reserve the position of a molecule this client just signed, before anything can go wrong with
    /// it. `checked` is the result of signing and checking it.
    fn signed(&self, molecule: &Molecule, checked: Result<()>) -> Result<()> {
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;
        let is_signed = molecule
            .atoms
            .first()
            .is_some_and(|atom| atom.ots_fragment.is_some());
        let handle = if is_signed {
            let json = molecule.to_json(crate::types::MoleculeJsonOptions::default())?;
            RecoveryHandle::issue(client.get_uri(), &json)
        } else {
            None
        };
        let Some(handle) = handle else {
            return checked;
        };
        match checked {
            Err(KnishIOError::UnknownOutcome(_) | KnishIOError::PositionUsed { .. }) => checked,
            Ok(()) => {
                client
                    .sent()
                    .signed(&handle, "the operation was not finished");
                Ok(())
            }
            Err(error) => {
                client.sent().signed(&handle, &error.to_string());
                Err(crate::recovery::UnsentMolecule::new(handle, error).into())
            }
        }
    }

    /// Refuse to build on a position that already signed a molecule, whatever became of that one: a
    /// second signature with a one-time key would expose it. The signature itself is guarded again.
    fn check_position_is_free(bundle: &str, signer: &Wallet) -> Result<()> {
        let refusal = signer
            .position
            .as_deref()
            .and_then(|position| crate::recovery::used_position(bundle, position));
        match refusal {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    /// Send a signed molecule once and record whether the ledger accepted it, so the next write of
    /// any clone can relay from this molecule's USER remainder. The caller holds the write turn.
    async fn execute_molecule_mutation<Q: crate::query::Query>(
        &mut self,
        mutation: &Q,
    ) -> Result<Box<dyn Response>> {
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;
        let identity = self.identity(self.bundle.as_deref());
        lock(&identity.state).head = None;

        let response = mutation.execute(client, None, None).await?;
        if response.success() {
            lock(&identity.state).head = self
                .remainder_wallet
                .clone()
                .filter(|wallet| wallet.token == "USER")
                .map(|wallet| (client.get_uri().to_string(), wallet));
        }
        Ok(response)
    }

    /// Ask the validator what became of a molecule whose outcome is unknown.
    ///
    /// Works with the handle of a `KnishIOError::UnknownOutcome`, of `unresolved_molecules`, or one
    /// that was stored earlier, and needs no session: the recovery secret is enough. It is sent
    /// only over https, to this machine or encrypted; otherwise, and for validators without this
    /// operation, an existing session asks for the status. Nothing is signed or submitted.
    ///
    /// `Accepted` and `Rejected` are final: the next operation reads the ContinuID head again.
    /// `Pending`: ask again later. `Unknown` decides nothing and is not a rejection.
    pub async fn resolve_outcome(&self, handle: &RecoveryHandle) -> Result<MoleculeOutcome> {
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;
        Ok(client.resolve_outcome(handle).await)
    }

    /// Send the identical signed molecule of `handle` once more, in the identity's write turn.
    /// The bytes are the same, so its one-time key signs nothing new.
    ///
    /// Without a valid session this first signs in for this one request, with a fresh AUTH wallet
    /// and never from the ContinuID head, whose key already signed the lost molecule. That session
    /// is not kept: the next operation signs in as usual. A lost login is sent without a session.
    ///
    /// # Errors
    ///
    /// `UnknownOutcome` when this attempt got no decision either, also when the validator reports
    /// that it already holds the molecule, and when an earlier login is unresolved: its error names
    /// that login, which has to be resolved first. `ConfigurationError` when the client is
    /// connected to another endpoint than the one the molecule was sent to. When the sign-in
    /// fails, nothing is submitted: `MissingSecret` without a secret, `WalletCredential` for a
    /// molecule of another identity.
    ///
    /// The validator may have ended a session that looks valid here: this call then returns
    /// `MoleculeRefused` (HTTP 401) and the next one signs in as above.
    ///
    /// Nothing else is signed at the molecule's position, whatever the answer. A rejection leaves the
    /// receipt in `Response::recovery_handle`.
    pub async fn resubmit(&mut self, handle: &RecoveryHandle) -> Result<Box<dyn Response>> {
        let bundle = handle.molecule["bundle"].as_str();
        let turn = self.take_turn(bundle.or(self.bundle.as_deref())).await;
        turn.forget_head();

        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;
        client.sent().resend(handle)?;
        let connected = handle.uri == client.get_uri();
        let one_time = if connected
            && !handle.is_login()
            && !self.is_authenticated()
            && !self.adopt_session(&turn)
        {
            Some(self.one_time_session(&turn, bundle).await?)
        } else {
            None
        };

        let client = one_time
            .as_ref()
            .or(self.client.as_ref())
            .ok_or(KnishIOError::NoClient)?;
        if one_time.is_some() {
            // The next operation signs in as usual, also in a client that had no session
            self.client
                .as_ref()
                .ok_or(KnishIOError::NoClient)?
                .end_session();
        }
        let reply = client.resubmit(handle).await?;
        // The reply of `propose_molecule`, whatever built the molecule
        let mutation = crate::mutation::MutationProposeMolecule::from_molecule(Molecule::new());
        Ok(crate::response::respond(reply.data, |json| {
            crate::query::Query::create_response(&mutation, json)
        }))
    }

    /// A transport signed in with a fresh AUTH wallet, for one request about a molecule of
    /// `bundle`. The session reaches neither this client nor its clones.
    async fn one_time_session(&self, turn: &Turn, bundle: Option<&str>) -> Result<GraphQLClient> {
        let secret = self.operation_secret().await?;
        let own = crate::crypto::generate_bundle_hash(&secret);
        if bundle.is_some_and(|bundle| bundle != own) {
            return Err(KnishIOError::WalletCredential);
        }
        let mut visitor = self.clone();
        visitor.bundle = Some(own);
        visitor.check_no_login_is_open()?;
        let wallet = visitor.auth_wallet(&secret)?;
        visitor
            .propose_profile_authorization(turn, &secret, wallet, Some(self.encrypt))
            .await?
            .map_err(|reason| {
                KnishIOError::custom(format!(
                    "Signing in to resubmit the molecule was rejected by the ledger. Reason: {reason}"
                ))
            })?;
        visitor.client.ok_or(KnishIOError::NoClient)
    }

    /// A fresh AUTH wallet at a random position
    fn auth_wallet(&self, secret: &str) -> Result<Wallet> {
        Wallet::new_with_ots_version(
            Some(secret),
            None,
            Some("AUTH"),
            None,
            None,
            None,
            None,
            Some(self.mlkem_parameter_set),
            self.ots_version,
        )
    }

    /// Molecules this client or a clone sent that the ledger has not decided: those whose outcome
    /// is unknown, including writes that were cancelled after they were signed, those refused with
    /// an HTTP error and those that could not be sent. `resolve_outcome` or `resubmit` gets a decision.
    /// Molecules that another client of this process sent for the same identities are included.
    pub fn unresolved_molecules(&self) -> Vec<RecoveryHandle> {
        self.client
            .as_ref()
            .map(|client| client.sent().undecided())
            .unwrap_or_default()
    }

    /// Submit a pre-built, pre-signed molecule directly to the ledger.
    ///
    /// Unlike higher-level methods (create_token, transfer_token, etc.) which build
    /// and sign molecules internally, this method accepts a molecule that has already
    /// been constructed and signed by the caller. This is useful for:
    /// - Validation testing (submitting intentionally corrupted molecules)
    /// - Advanced molecule composition patterns
    /// - Custom isotope operations
    ///
    /// # Arguments
    ///
    /// * `molecule` - A pre-built and pre-signed Molecule
    ///
    /// # Returns
    ///
    /// Result containing the server response
    ///
    /// # Errors
    ///
    /// Returns error if the client is not initialized, `UnknownOutcome` when the molecule was sent
    /// but no decision came back, `MoleculeRefused` when the validator refused it with an HTTP
    /// error, and `MoleculeNotSent` when it could not be sent. Its signing position is reserved for
    /// it from here on.
    pub async fn propose_molecule(&mut self, molecule: Molecule) -> Result<Box<dyn Response>> {
        use crate::mutation::propose_molecule::MutationProposeMolecule;
        use crate::mutation::Mutation;

        // An expired token is not renewed here: the login would move the head this molecule was
        // signed from
        let signer = molecule.bundle.as_deref().or(self.bundle.as_deref());
        let turn = self.take_turn(signer).await;
        turn.forget_head();

        let mutation = MutationProposeMolecule::from_molecule(molecule);

        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;

        mutation.execute(client, None, None).await
    }

    /// Log a message if logging is enabled
    pub fn log(&self, level: &str, message: &str) {
        if self.logging {
            match level {
                "info" => println!("[INFO] {}", message),
                "warn" => println!("[WARN] {}", message),
                "error" => eprintln!("[ERROR] {}", message),
                _ => println!("[LOG] {}", message),
            }
        }
    }

    // =================== Authentication Token Lifecycle Management ===================

    /// Request authorization from the server: proposes a U molecule signed by a fresh AUTH
    /// wallet. JS has no `requestAuthorization`; this is the `authorize` step of JS
    /// `requestProfileAuthToken` (`createMolecule({ secret, sourceWallet })`, then
    /// `MutationRequestAuthorization.fillMolecule({ meta })` and `execute`).
    ///
    /// # Arguments
    ///
    /// * `meta` - Metadata for the authorization request, signed in this order
    ///
    /// # Returns
    ///
    /// Result indicating success of authorization request
    pub async fn request_authorization(&mut self, meta: Vec<MetaItem>) -> Result<bool> {
        use crate::mutation::request_authorization::{
            MutationRequestAuthorization, RequestAuthorizationParams,
        };
        use crate::mutation::Mutation;

        // The secret: the client's, or the storage provider's (JS retrieveSecret), never cached
        // on the client (before setting flag — no cleanup needed on this error)
        let secret = self.operation_secret().await?;
        let turn = self.take_turn(self.bundle.as_deref()).await;
        let _auth = self.enter_auth();

        // Create AUTH wallet from secret
        let auth_wallet = self.auth_wallet(&secret)?;

        // The molecule from the AUTH wallet (JS createMolecule({ secret, sourceWallet })): its
        // USER remainder, the bundle's ContinuID position as the I atom's previousPosition,
        // the cell slug and the server's atom version
        let molecule = self
            .build_molecule(Some(secret), None, Some(auth_wallet), None)
            .await?;
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;

        // initAuthorization + sign + check (JS fillMolecule({ meta }))
        let mut mutation = MutationRequestAuthorization::from_molecule(molecule);
        let checked = mutation.fill_molecule(RequestAuthorizationParams { meta });
        self.signed(mutation.molecule(), checked)?;

        // Never relayed from (JS resets lastMoleculeQuery after an authorization)
        turn.forget_head();
        let response = mutation.execute(client, None, None).await?;
        let success = response.success();

        if success {
            self.log("info", "Authorization request completed successfully");
        } else {
            self.log(
                "error",
                &format!("Authorization request failed: {:?}", response.reason()),
            );
        }

        Ok(success)
    }

    /// Authenticate with the server using credentials (equivalent to authenticate in JS)
    ///
    /// # Arguments
    ///
    /// * `meta` - Authentication metadata (e.g., username, password, etc.)
    ///
    /// # Returns
    ///
    /// Result containing the authenticated auth token
    /// High-level authentication method
    ///
    /// Convenience wrapper that authenticates using the client's configured secret.
    /// This is a Rust-specific helper method - JS SDK uses requestAuthToken directly.
    ///
    /// # Parameters
    /// - `meta`: Optional metadata for authorization (unused in current implementation)
    ///
    /// # Returns
    /// Authentication token
    pub async fn authenticate(
        &mut self,
        _meta: HashMap<String, serde_json::Value>,
    ) -> Result<AuthToken> {
        // Clone values to avoid borrow checker issues
        let secret = self.secret.clone();
        let cell_slug = self.cell_slug.clone();
        let encrypt = Some(self.encrypt);

        // Call the dual-path auth token method
        let auth_token = self
            .request_auth_token(secret.as_deref(), None, cell_slug.as_deref(), encrypt)
            .await?;

        self.log("info", "Authentication successful");

        Ok(auth_token)
    }

    /// Refresh the current authentication token (equivalent to refreshToken in JS)
    ///
    /// # Returns
    ///
    /// Result containing the refreshed auth token
    pub async fn refresh_token(&mut self) -> Result<AuthToken> {
        let turn = self.take_turn(self.bundle.as_deref()).await;
        if !self.is_authenticated() && !self.adopt_session(&turn) {
            self.renew_session(&turn).await?;
        }
        self.auth_token.clone().ok_or(KnishIOError::Unauthenticated)
    }

    /// Check if the client is currently authenticated (equivalent to isAuthenticated in JS)
    ///
    /// # Returns
    ///
    /// True if authenticated with a valid token
    pub fn is_authenticated(&self) -> bool {
        self.auth_token.is_some() && !self.needs_new_session()
    }

    /// Get the current authentication token (equivalent to getAuthToken in JS)
    ///
    /// # Returns
    ///
    /// Optional reference to the current auth token
    pub fn get_auth_token(&self) -> Option<&AuthToken> {
        self.auth_token.as_ref()
    }

    /// Push the current auth token's transport material (JWT, the validator's
    /// ML-KEM pubkey, and the wallet that signed the login) down to the GraphQL client.
    ///
    /// The transport reads its OWN copies: the JWT for `X-Auth-Token`, and the
    /// pubkey/wallet pair for the `CipherHash` encrypted channel. Without this the
    /// transport stays unauthenticated and cannot encrypt.
    fn propagate_auth_to_transport(&mut self) {
        let Some(auth_data) = self.auth_token.as_ref().map(AuthToken::get_auth_data) else {
            return;
        };
        if let Some(client) = self.client.as_mut() {
            client.set_auth_data(auth_data.token, auth_data.pubkey, auth_data.wallet);
        }
    }

    /// Set an authentication token (equivalent to setAuthToken in JS)
    ///
    /// # Arguments
    ///
    /// * `token` - AuthToken to set as current
    pub fn set_auth_token(&mut self, token: AuthToken) {
        self.auth_token = Some(token.clone());

        // Store for current URI
        if let Some(current_uri) = self.get_uri() {
            self.auth_token_objects.insert(current_uri, token);
        }

        self.propagate_auth_to_transport();
    }

    /// Clear the current authentication token (equivalent to clearAuthToken in JS)
    pub fn clear_auth_token(&mut self) {
        self.auth_token = None;
        self.auth_token_objects.clear();
        self.log("info", "Authentication token cleared");
    }

    /// Auto-authenticate if needed for requests (equivalent to ensureAuth in JS)
    ///
    /// # Arguments
    ///
    /// * `_meta` - Metadata for authentication (unused, as in `authenticate`)
    ///
    /// # Returns
    ///
    /// Result ensuring the client is authenticated
    pub async fn ensure_authentication(
        &mut self,
        _meta: Option<HashMap<String, serde_json::Value>>,
    ) -> Result<()> {
        // A valid token needs no turn, so this does not wait for a write in progress
        if !self.is_authenticated() {
            self.begin_write(true).await?;
        }
        Ok(())
    }

    /// Save authentication token to persistent storage (equivalent to saveAuth in JS)
    ///
    /// # Arguments
    ///
    /// * `storage_key` - Key for storing the token snapshot
    ///
    /// # Returns
    ///
    /// Result with the serialized token snapshot
    pub fn save_auth_token(&self, storage_key: &str) -> Result<String> {
        if let Some(ref token) = self.auth_token {
            let snapshot = token.get_snapshot();
            let serialized = serde_json::to_string(&snapshot)?;

            // In a real implementation, you would save to persistent storage
            // For now, we just return the serialized data
            self.log(
                "info",
                &format!("Auth token saved with key: {}", storage_key),
            );

            Ok(serialized)
        } else {
            Err(KnishIOError::custom("No authentication token to save"))
        }
    }

    /// Load authentication token from persistent storage (equivalent to loadAuth in JS)
    ///
    /// # Arguments
    ///
    /// * `storage_key` - Key for retrieving the token snapshot
    /// * `serialized_data` - Serialized token data
    ///
    /// # Returns
    ///
    /// Result with the restored auth token
    pub fn load_auth_token(
        &mut self,
        storage_key: &str,
        serialized_data: &str,
    ) -> Result<AuthToken> {
        // Deserialize the token snapshot
        let snapshot: crate::auth::AuthTokenSnapshot = serde_json::from_str(serialized_data)?;

        // Get secret for restoration
        let secret = self
            .secret
            .as_deref()
            .ok_or_else(|| KnishIOError::custom("Secret must be set before loading auth token"))?;

        // Restore the auth token
        let restored_token = AuthToken::restore(snapshot, secret)?;

        // Set as current token
        self.set_auth_token(restored_token.clone());

        self.log(
            "info",
            &format!("Auth token loaded with key: {}", storage_key),
        );

        Ok(restored_token)
    }

    /// Get authentication token for a specific URI (equivalent to getAuthTokenForUri in JS)
    ///
    /// # Arguments
    ///
    /// * `uri` - URI to get token for
    ///
    /// # Returns
    ///
    /// Optional reference to the auth token for the URI
    pub fn get_auth_token_for_uri(&self, uri: &str) -> Option<&AuthToken> {
        self.auth_token_objects.get(uri)
    }

    /// Check if authentication is in progress (equivalent to isAuthInProgress in JS)
    ///
    /// # Returns
    ///
    /// True if authentication is currently in progress
    pub fn is_auth_in_progress(&self) -> bool {
        self.auth_in_process.load(Ordering::Acquire)
    }

    /// Get the current URI being used
    ///
    /// # Returns
    ///
    /// Optional current URI string
    pub fn get_current_uri(&self) -> Option<String> {
        self.uris.get(self.current_uri_index).cloned()
    }

    /// Set the user secret for cryptographic operations
    ///
    /// # Arguments
    ///
    /// * `secret` - User secret key
    pub fn set_secret<S: Into<String>>(&mut self, secret: S) {
        let secret_string = secret.into();
        let bundle_hash = crate::crypto::generate_bundle_hash(&secret_string);

        if let Some(storage) = &self.secret_storage {
            let storage_clone = std::sync::Arc::clone(storage);
            let b_clone = bundle_hash.clone();
            let s_clone = secret_string.clone();
            tokio::spawn(async move {
                let _ = storage_clone
                    .store_secret(&b_clone, &s_clone, Default::default())
                    .await;
            });
        } else {
            let mem_storage =
                std::sync::Arc::new(crate::storage::MemorySecretStorageProvider::new());
            let _ = mem_storage.store_secret_sync(&bundle_hash, &secret_string, Default::default());
            self.secret_storage =
                Some(mem_storage as std::sync::Arc<dyn crate::storage::SecretStorageProvider>);
        }

        self.secret = Some(secret_string);
        self.bundle = Some(bundle_hash);
        self.log("info", "User secret and bundle configured");
    }

    /// Set the encryption flag
    ///
    /// # Arguments
    ///
    /// * `encrypt` - Whether to enable ML-KEM quantum encryption
    pub fn set_encrypt(&mut self, encrypt: bool) {
        self.encrypt = encrypt;
        // The transport carries its own flag and `GraphQLClient::send` reads THAT one, so a
        // client-only assignment leaves the session signed `encrypt: "true"` while every request
        // still goes out in the clear — the downgrade an enforcing validator refuses. Mirrors
        // `switch_encryption`, which always propagated.
        if let Some(client) = self.client.as_mut() {
            client.set_encryption(encrypt);
        }
        self.log(
            "info",
            &format!(
                "Encryption {}",
                if encrypt { "enabled" } else { "disabled" }
            ),
        );
    }

    // set_cell_slug already exists above

    /// Get the server SDK version
    ///
    /// # Returns
    ///
    /// The configured server SDK version
    pub fn get_server_sdk_version(&self) -> u32 {
        self.server_sdk_version
    }

    // =================== Query Methods ===================

    /// Execute a query or mutation with automatic auth token refresh
    ///
    /// Matches TS executeQuery(query, variables) at lines 474-487
    ///
    /// A document that proposes a signed molecule is sent as it is, in the identity's write turn:
    /// refreshing the token first would move the head the molecule was signed from.
    ///
    /// # Parameters
    /// - `query`: The query or mutation to execute
    /// - `variables`: Optional variables for the query
    ///
    /// # Returns
    /// Response from the query execution
    pub async fn execute_query<Q: crate::query::Query + ?Sized>(
        &mut self,
        query: &Q,
        variables: Option<serde_json::Value>,
    ) -> Result<Box<dyn Response>> {
        let mut turn = None;
        if crate::graphql::is_proposal(query.get_query()) {
            let taken = self.take_turn(self.bundle.as_deref()).await;
            taken.forget_head();
            turn = Some(taken);
        } else if self.needs_new_session() {
            // The query itself needs no turn, only the login does
            self.begin_write(false).await?;
        }
        let _turn = turn;

        // Execute the query (matches TS line 486)
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;

        query.execute(client, variables, None).await
    }

    /// Cancel a specific query
    ///
    /// Matches TS cancelQuery(query, variables) at lines 681-689
    ///
    /// # Parameters
    /// - `query_name`: Name of the query to cancel
    /// - `variables`: Variables used for the query (for key generation)
    pub fn cancel_query(&self, query_name: &str, variables: Option<serde_json::Value>) {
        // Generate query key (matches TS line 682)
        let query_key = format!(
            "{}_{}",
            query_name,
            serde_json::to_string(&variables.unwrap_or(serde_json::json!({}))).unwrap_or_default()
        );

        // Abort and remove controller (matches TS lines 683-688)
        if let Ok(mut controllers) = self.abort_controllers.lock() {
            if controllers.contains_key(&query_key) {
                controllers.remove(&query_key);
            }
        }
    }

    /// Cancel all pending queries
    ///
    /// Matches TS cancelAllQueries() at lines 694-699
    pub fn cancel_all_queries(&self) {
        // Abort all controllers and clear (matches TS lines 695-698)
        if let Ok(mut controllers) = self.abort_controllers.lock() {
            controllers.clear();
        }
    }

    /// Query balance for a wallet or token
    ///
    /// # Parameters
    /// - `token`: Token slug to query
    /// - `bundle_hash`: Optional bundle hash to query specific wallet
    ///
    /// # Returns
    /// Balance information for the specified wallet/token
    pub async fn query_balance(&self, token: &str, bundle_hash: Option<&str>) -> Result<Wallet> {
        self.query_balance_wallet(token, bundle_hash, None)
            .await?
            .ok_or(KnishIOError::InvalidResponse)
    }

    /// `Balance(token, bundle, type)`: the wallet row, or `None` when the ledger has none.
    /// `wallet_type` `Some("buffer")` selects buffer wallets (validator 0.6.1); `None` sends no
    /// type (regular wallets).
    async fn query_balance_wallet(
        &self,
        token: &str,
        bundle_hash: Option<&str>,
        wallet_type: Option<&str>,
    ) -> Result<Option<Wallet>> {
        use crate::query::balance::QueryBalance;
        use crate::query::Query;

        let mut query = QueryBalance::new().with_token(token);

        if let Some(bundle) = bundle_hash {
            query = query.with_bundle_hash(bundle);
        } else if let Some(bundle) = &self.bundle {
            query = query.with_bundle_hash(bundle);
        }
        if let Some(wallet_type) = wallet_type {
            query = query.with_type(wallet_type);
        }

        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;
        let response = query.execute(client, None, None).await?;

        // get_data() already navigates the data_key ("data.Balance") to the Balance wallet
        // object, so response.data() IS that object (not a wrapper). Tolerate the legacy
        // wrapper shape too (a nested "Balance" key) for safety.
        let response_data = response.data();
        let balance_data = response_data.get("Balance").unwrap_or(response_data);
        if balance_data.is_object() {
            Ok(Some(Wallet::from_response_data(balance_data.clone())?))
        } else if balance_data.is_null() {
            Ok(None)
        } else {
            Err(KnishIOError::InvalidResponse)
        }
    }

    /// Re-derive OUR wallet at a queried wallet's on-ledger position, so it can sign and carries
    /// its pubkey. The queried wallet has no secret/key (from_response_data sets secret=None);
    /// the same secret + token + position reproduces the registered key/address (JS
    /// getSourceWallet: sourceWallet.key = generateKey(secret, token, position)). Balance,
    /// token units and batch id carry over.
    fn own_wallet_at(&self, secret: &str, queried: &Wallet) -> Result<Wallet> {
        let mut bound = queried.clone();
        let ots_version = self.bind_own_wallet_ots_version(secret, &mut bound)?;
        let mut wallet = Wallet::new_with_ots_version(
            Some(secret),
            queried.bundle.as_deref(),
            Some(&queried.token),
            None, // derive address from the key (must reproduce the registered address)
            queried.position.as_deref(),
            None,
            queried.characters.as_deref(),
            Some(self.mlkem_parameter_set),
            ots_version,
        )?;
        wallet.balance = queried.balance.clone();
        // Without the queried stackable token units the molecule emits no tokenUnits meta and a
        // stackable operation silently degrades to fungible.
        wallet.token_units = queried.token_units.clone();
        wallet.batch_id = queried.batch_id.clone();
        Ok(wallet)
    }

    /// Query wallets by bundle or token
    ///
    /// # Parameters
    /// - `bundle_hash`: Optional bundle hash to filter wallets
    /// - `token`: Optional token to filter wallets
    ///
    /// # Returns
    /// List of wallets matching the criteria
    pub async fn query_wallets(
        &self,
        bundle_hash: Option<&str>,
        token: Option<&str>,
    ) -> Result<Vec<Wallet>> {
        use crate::query::wallet_list::QueryWalletList;
        use crate::query::Query;

        let mut query = QueryWalletList::new();

        if let Some(bundle) = bundle_hash {
            query = query.with_bundle_hash(bundle);
        } else if let Some(ref bundle) = self.bundle {
            query = query.with_bundle_hash(bundle);
        }

        if let Some(t) = token {
            query = query.with_token_slug(t);
        }

        // Execute query through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Extract wallet list from response. get_data() navigates data.Wallet -> the Vec<Wallet>
            // array; tolerate a wrapper (a nested field) too.
            if let Some(wallets_data) = response_data
                .as_array()
                .or_else(|| response_data.get("Wallet").and_then(|v| v.as_array()))
                .or_else(|| response_data.get("WalletList").and_then(|v| v.as_array()))
            {
                let wallets: Result<Vec<Wallet>> = wallets_data
                    .iter()
                    .map(|wallet_data| Wallet::from_response_data(wallet_data.clone()))
                    .collect();
                return wallets;
            }

            Ok(vec![])
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query bundle information
    ///
    /// # Parameters
    /// - `bundle_hash`: Bundle hash to query
    ///
    /// # Returns
    /// Bundle information including all associated wallets
    pub async fn query_bundle(&self, bundle_hash: Option<&str>) -> Result<serde_json::Value> {
        use crate::query::wallet_bundle::QueryWalletBundle;
        use crate::query::Query;

        // Get bundle hash - from parameter or client bundle
        let bundle = bundle_hash
            .or(self.bundle.as_deref())
            .ok_or(KnishIOError::MissingBundle)?;

        // Convert string to Vec (matching JS logic: bundle = [bundle])
        let bundle_hashes = vec![bundle.to_string()];

        let query = QueryWalletBundle::with_bundle_hashes(bundle_hashes);

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Return WalletBundle data (get_data() navigates data.WalletBundle -> the object).
            if let Some(bundle_data) = response_data.get("WalletBundle").or(Some(response_data)) {
                return Ok(bundle_data.clone());
            }

            Ok(serde_json::json!(null))
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query atoms based on comprehensive criteria (matches JS queryAtom)
    ///
    /// # Parameters
    /// All parameters are optional - pass only those you want to filter by
    ///
    /// # Returns
    /// List of atoms matching the criteria
    pub async fn query_atom(
        &self,
        molecular_hash: Option<&str>,
        bundle_hash: Option<&str>,
        position: Option<&str>,
        wallet_address: Option<&str>,
        isotope: Option<&str>,
        token_slug: Option<&str>,
        batch_id: Option<&str>,
        meta_type: Option<&str>,
        meta_id: Option<&str>,
    ) -> Result<Vec<serde_json::Value>> {
        use crate::query::atom::QueryAtom;
        use crate::query::Query;

        let mut query = QueryAtom::new();

        // Add filters based on provided parameters (matching JS logic)
        if let Some(hash) = molecular_hash {
            query = query.add_molecular_hash(hash);
        }
        if let Some(bundle) = bundle_hash {
            query = query.add_bundle_hash(bundle);
        }
        if let Some(pos) = position {
            query = query.add_position(pos);
        }
        if let Some(addr) = wallet_address {
            query = query.add_wallet_address(addr);
        }
        if let Some(iso) = isotope {
            query = query.add_isotope(iso);
        }
        if let Some(token) = token_slug {
            query = query.add_token_slug(token);
        }
        if let Some(batch) = batch_id {
            query = query.add_batch_id(batch);
        }
        if let Some(m_type) = meta_type {
            query = query.add_meta_type(m_type);
        }
        if let Some(m_id) = meta_id {
            query = query.add_meta_id(m_id);
        }

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // The validator's Atom query returns AtomResponse { instances: [...], paginatorInfo },
            // so get_data() (data.Atom) is that object — the atoms are under `instances`. Prefer it;
            // fall back to a bare array / nested "Atom" for older shapes.
            if let Some(atoms_data) = response_data
                .get("instances")
                .and_then(|v| v.as_array())
                .or_else(|| response_data.as_array())
                .or_else(|| response_data.get("Atom").and_then(|v| v.as_array()))
            {
                return Ok(atoms_data.clone());
            }

            Ok(vec![])
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query batch information
    ///
    /// # Parameters
    /// - `batch_id`: Batch ID to query
    ///
    /// # Returns
    /// Batch information including all transactions
    pub async fn query_batch(&self, batch_id: &str) -> Result<serde_json::Value> {
        use crate::query::batch::QueryBatch;
        use crate::query::Query;

        let query = QueryBatch::with_batch_id(batch_id);

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Return batch data (get_data() navigates data.Batch -> the object)
            if let Some(batch_data) = response_data.get("Batch").or(Some(response_data)) {
                return Ok(batch_data.clone());
            }

            Ok(serde_json::json!(null))
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query batch history (matches JS queryBatchHistory)
    ///
    /// # Parameters
    /// - `batch_id`: Batch ID to filter history
    ///
    /// # Returns
    /// List of batch history entries
    pub async fn query_batch_history(&self, batch_id: &str) -> Result<Vec<serde_json::Value>> {
        use crate::query::batch_history::QueryBatchHistory;
        use crate::query::Query;

        let query = QueryBatchHistory::with_batch_id(batch_id);

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Return batch history array. NOTE: this query's response class shares ResponseMetaBatch
            // (data_key data.Batch) while the validator field is `BatchHistory`, so get_data() may
            // not navigate cleanly — handle the inner array, the BatchHistory field, and the
            // full-envelope fallback. (Not live-exercised this cycle; see report flags.)
            if let Some(history_data) = response_data
                .as_array()
                .or_else(|| response_data.get("BatchHistory").and_then(|v| v.as_array()))
                .or_else(|| {
                    response_data
                        .get("data")
                        .and_then(|d| d.get("BatchHistory"))
                        .and_then(|v| v.as_array())
                })
            {
                return Ok(history_data.clone());
            }

            Ok(vec![])
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query source wallet with sufficient balance for token operations
    ///
    /// This is a critical method used by transfer, burn, and other token operations
    /// to ensure the source wallet has sufficient balance.
    ///
    /// # Parameters
    /// - `token`: Token slug to query
    /// - `amount`: Required amount
    /// - `wallet_type`: Optional `Balance` type, e.g. `Some("buffer")`; `None` = regular wallets
    ///
    /// # Returns
    /// Wallet with sufficient balance, re-derived from our secret so it can sign
    ///
    /// # Errors
    /// `TransferBalance` if there is no such wallet or its balance is insufficient;
    /// `WalletCredential` for a shadow wallet
    pub async fn query_source_wallet(
        &self,
        token: &str,
        amount: f64,
        wallet_type: Option<&str>,
    ) -> Result<Wallet> {
        let queried = self
            .query_balance_wallet(token, None, wallet_type)
            .await?
            .ok_or(KnishIOError::TransferBalance)?;

        // Check if we have enough tokens (i128 for precision-safe comparison)
        if queried.balance_as_i128() < (amount as i128) {
            return Err(KnishIOError::TransferBalance);
        }

        // Check for shadow wallet (no position or address)
        if queried.position.is_none() || queried.address.is_none() {
            return Err(KnishIOError::WalletCredential);
        }

        // Without our key the molecule signs with no key -> "Signature malformed".
        let secret = self.operation_secret().await?;
        self.own_wallet_at(&secret, &queried)
    }

    /// Query ContinuID information
    ///
    /// # Parameters
    /// - `bundle_hash`: Bundle hash to query ContinuID for
    /// - `token`: Token whose ContinuID chain to resolve; `None` keeps the query's default (USER)
    ///
    /// # Returns
    /// ContinuID information including position chain
    pub async fn query_continu_id(
        &self,
        bundle_hash: Option<&str>,
        token: Option<&str>,
    ) -> Result<Option<Wallet>> {
        let bundle = bundle_hash
            .or(self.bundle.as_deref())
            .ok_or(KnishIOError::MissingBundle)?;
        self.continu_id(bundle, token)
            .await?
            .map(Wallet::from_response_data)
            .transpose()
    }

    /// `ContinuId(bundle, token)` as the ledger returned it: the head's object, or `None` for an
    /// explicit null. A reply without the field is an error, never a missing head.
    async fn continu_id(&self, bundle: &str, token: Option<&str>) -> Result<Option<Value>> {
        use crate::query::continu_id::QueryContinuId;
        use crate::query::Query;

        let mut query = QueryContinuId::new(bundle);
        if let Some(token) = token {
            query = query.with_token(token);
        }

        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;
        let mut reply = query.execute(client, None, None).await?.to_json();
        match reply["data"].get_mut("ContinuId") {
            Some(Value::Null) => Ok(None),
            Some(head) if head.is_object() => Ok(Some(head.take())),
            _ => Err(KnishIOError::InvalidResponse),
        }
    }

    /// Query policy information
    ///
    /// # Parameters
    /// - `meta_type`: Meta type for the policy
    /// - `meta_id`: Meta ID for the policy
    ///
    /// # Returns
    /// Policy details and rules
    pub async fn query_policy(&self, meta_type: &str, meta_id: &str) -> Result<serde_json::Value> {
        use crate::query::policy::QueryPolicy;
        use crate::query::Query;

        let query = QueryPolicy::new()
            .with_meta_type(meta_type)
            .with_meta_id(meta_id);

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Return policy data (ResponsePolicy data_key corrected to data.Policy; get_data() ->
            // the Policy object). Not live-exercised this cycle; see report flags.
            if let Some(policy_data) = response_data.get("Policy").or(Some(response_data)) {
                return Ok(policy_data.clone());
            }

            Ok(serde_json::json!(null))
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query active session information (matches JS queryActiveSession)
    ///
    /// # Parameters
    /// - `bundle_hash`: Bundle hash for session lookup
    /// - `meta_type`: Meta type for the session
    /// - `meta_id`: Meta ID for the session
    ///
    /// # Returns
    /// Active session information
    pub async fn query_active_session(
        &self,
        bundle_hash: Option<&str>,
        meta_type: Option<&str>,
        meta_id: Option<&str>,
    ) -> Result<serde_json::Value> {
        use crate::query::active_session::QueryActiveSession;
        use crate::query::Query;

        let mut query = QueryActiveSession::new();

        // Configure optional parameters (matching JS logic)
        if let Some(bundle) = bundle_hash {
            query = query.with_bundle_hash(bundle);
        }
        if let Some(m_type) = meta_type {
            query = query.with_meta_type(m_type);
        }
        if let Some(m_id) = meta_id {
            query = query.with_meta_id(m_id);
        }

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Return active session data. FLAG: the validator exposes `ActiveUser`, not
            // `ActiveSession`, so this query targets a non-existent field — brought to the same
            // convention for consistency only; alignment is a follow-up. See report flags.
            if let Some(session_data) = response_data.get("ActiveSession").or(Some(response_data)) {
                return Ok(session_data.clone());
            }

            Ok(serde_json::json!(null))
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query token information (used for fungibility checks - matches JS internal usage)
    ///
    /// # Parameters
    /// - `slug`: Token slug to query
    ///
    /// # Returns
    /// Token information including fungibility
    pub async fn query_token(&self, slug: &str) -> Result<serde_json::Value> {
        use crate::query::token::QueryToken;
        use crate::query::Query;

        let query = QueryToken::new().with_slug(slug);

        // Execute through GraphQL client
        if let Some(ref client) = self.client {
            let response = query.execute(client, None, None).await?;
            let response_data = response.data();

            // Return token data (get_data() navigates data.Token -> the object)
            if let Some(token_data) = response_data.get("Token").or(Some(response_data)) {
                return Ok(token_data.clone());
            }

            Ok(serde_json::json!(null))
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Query metadata with dual-path logic (matches JS queryMeta)
    ///
    /// # Parameters
    /// - `meta_type`: Meta type to query
    /// - `meta_id`: Optional meta ID
    /// - `key`: Optional meta key filter
    /// - `value`: Optional meta value filter
    /// - `through_atom`: If true, use QueryMetaTypeViaAtom; if false, use QueryMetaType (default: true)
    ///
    /// # Returns
    /// Metadata matching the criteria
    pub async fn query_meta(
        &self,
        meta_type: &str,
        meta_id: Option<&str>,
        key: Option<&str>,
        value: Option<&str>,
        through_atom: Option<bool>,
    ) -> Result<serde_json::Value> {
        use crate::query::Query;

        let use_atom = through_atom.unwrap_or(true);

        // Dual-path logic: QueryMetaTypeViaAtom or QueryMetaType
        if use_atom {
            use crate::query::meta_type_via_atom::QueryMetaTypeViaAtom;

            let mut query = QueryMetaTypeViaAtom::new().add_meta_type(meta_type);

            if let Some(id) = meta_id {
                query = query.add_meta_id(id);
            }
            if let Some(k) = key {
                query = query.add_key(k);
            }
            if let Some(v) = value {
                query = query.add_value(v);
            }
            if let Some(ref cell) = self.cell_slug {
                query = query.add_cell_slug(cell);
            }

            // Execute through GraphQL client
            if let Some(ref client) = self.client {
                let response = query.execute(client, None, None).await?;
                let response_data = response.data();

                // Via-atom path: ResponseMetaTypeViaAtom's data_key + the validator's MetaTypeViaAtom
                // field don't cleanly align (3-way mismatch) — use response.data() defensively. The
                // direct path (through_atom=false -> data.MetaType) is the clean, live-verified one.
                if let Some(meta_data) = response_data.get("MetaType").or(Some(response_data)) {
                    return Ok(meta_data.clone());
                }

                Ok(serde_json::json!(null))
            } else {
                Err(KnishIOError::NoClient)
            }
        } else {
            use crate::query::meta_type::QueryMetaType;

            let mut query = QueryMetaType::new().with_meta_type(meta_type);

            if let Some(id) = meta_id {
                query = query.with_meta_id(id);
            }
            if let Some(k) = key {
                query = query.with_key(k);
            }
            if let Some(v) = value {
                query = query.with_value(v);
            }
            if let Some(ref cell) = self.cell_slug {
                query = query.with_cell_slug(cell);
            }

            // Execute through GraphQL client
            if let Some(ref client) = self.client {
                let response = query.execute(client, None, None).await?;
                let response_data = response.data();

                // Direct path: get_data() navigates data.MetaType -> the meta result.
                if let Some(meta_data) = response_data.get("MetaType").or(Some(response_data)) {
                    return Ok(meta_data.clone());
                }

                Ok(serde_json::json!(null))
            } else {
                Err(KnishIOError::NoClient)
            }
        }
    }

    // =================== Creation Methods ===================

    /// Create a new wallet
    ///
    /// Matches JS createWallet({ token }) at lines 1010-1028
    ///
    /// # Parameters
    /// - `token`: Token slug for the wallet
    ///
    /// # Returns
    /// Response from wallet creation mutation
    pub async fn create_wallet(&mut self, token: &str) -> Result<Box<dyn Response>> {
        use crate::mutation::create_wallet::MutationCreateWallet;

        let _turn = self.begin_write(false).await?;

        // Create new wallet (matches JS line 1013-1016)
        let secret = self.operation_secret().await?;
        let new_wallet = Wallet::new_with_ots_version(
            Some(&secret),
            None,
            Some(token),
            None,
            None,
            None,
            None,
            Some(self.mlkem_parameter_set),
            self.ots_version,
        )?;

        // Create the molecule from the identity's ContinuID head (matches JS createMoleculeMutation's
        // default createMolecule({}))
        let molecule = self.build_molecule(Some(secret), None, None, None).await?;
        let mut mutation = MutationCreateWallet::from_molecule(molecule);

        // Fill molecule with wallet (matches JS line 1025)
        let checked = mutation.fill_molecule(&new_wallet);
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1027)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Create a new token
    ///
    /// # Parameters
    /// - `token`: Token slug
    /// - `amount`: Initial amount to create
    /// - `meta`: Token metadata
    ///
    /// # Returns
    /// Token creation response
    /// Create a new token with the given parameters
    ///
    /// Matches JS createToken({ token, amount, meta, batchId, units }) at lines 1152-1208
    ///
    /// # Parameters
    /// - `token`: Token identifier
    /// - `amount`: Amount of tokens to create (optional)
    /// - `meta`: Metadata for the token, signed in this order; `batchId`, `splittable`,
    ///   `decimals` and `tokenUnits` are set as JS sets them on its meta object
    /// - `batch_id`: Batch ID for stackable tokens (optional)
    /// - `units`: Unit IDs for nonfungible/stackable tokens
    ///
    /// # Returns
    /// Token creation response
    pub async fn create_token(
        &mut self,
        token: &str,
        mut amount: Option<f64>,
        mut meta: Vec<MetaItem>,
        batch_id: Option<&str>,
        units: Vec<String>,
    ) -> Result<Box<dyn Response>> {
        use crate::crypto::generate_batch_id;
        use crate::mutation::create_token::{CreateTokenParams, MutationCreateToken};
        use crate::token_unit::TokenUnit;

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        // Get fungibility mode from meta (matches JS line 1436)
        let fungibility = meta_value(&meta, "fungibility").unwrap_or("").to_string();

        // For stackable tokens - the batchId meta: the given batch ID, else a fresh one (matches
        // JS lines 1439-1441). Other tokens get no batchId meta.
        if fungibility == "stackable" {
            assign_meta(
                &mut meta,
                "batchId",
                batch_id.map_or_else(generate_batch_id, str::to_string),
            );
        }

        // Special logic for token unit initialization (nonfungible || stackable) (matches JS lines 1444-1464)
        if (fungibility == "nonfungible" || fungibility == "stackable") && !units.is_empty() {
            // Stackable tokens with Unit IDs must not use decimals (matches JS lines 1446-1448)
            let decimals = meta_value(&meta, "decimals")
                .and_then(|v| v.trim().parse::<f64>().ok())
                .unwrap_or(0.0);

            if decimals > 0.0 {
                return Err(KnishIOError::StackableUnitDecimals);
            }

            // Can't create stackable units AND provide amount (matches JS lines 1451-1453)
            if amount.unwrap_or(0.0) > 0.0 {
                return Err(KnishIOError::StackableUnitAmount);
            }

            // Calculating amount based on Unit IDs (matches JS lines 1456-1463)
            amount = Some(units.len() as f64);

            // Update meta. tokenUnits carries each id as the [id, id, {}] triple every other unit
            // operation sends (a bare id reaches the validator with no name or metas).
            let token_units: Vec<TokenUnit> = units
                .iter()
                .map(|id| TokenUnit::new(id.clone(), id.clone(), None))
                .collect();
            assign_meta(&mut meta, "splittable", "1");
            assign_meta(&mut meta, "decimals", "0");
            assign_meta(
                &mut meta,
                "tokenUnits",
                crate::molecule::token_units_json(&token_units)?,
            );
        }

        // Creating the wallet that will receive the new tokens with the caller's batch ID, not
        // the generated one (matches JS lines 1467-1474).
        // Wallet::new args: (secret, bundle, token, address, position, batch_id, characters).
        let secret = self.operation_secret().await?;
        let recipient_wallet = Wallet::new_with_ots_version(
            Some(&secret),
            Some(self.bundle.as_ref().ok_or(KnishIOError::MissingBundle)?),
            Some(token),
            None,     // address (derived from the key)
            None,     // position (auto-generated)
            batch_id, // batch_id
            None,     // characters
            Some(self.mlkem_parameter_set),
            self.ots_version,
        )?;

        // The molecule from the identity's ContinuID head (JS createMoleculeMutation's default
        // createMolecule({})): init_token_creation builds the C-atom and the ContinuID I-atom
        // from its source wallet.
        let molecule = self.build_molecule(Some(secret), None, None, None).await?;

        // Create mutation (matches JS lines 1197-1199)
        let mut mutation = MutationCreateToken::from_molecule(molecule);

        // Fill molecule (matches JS lines 1201-1205)
        let checked = mutation.fill_molecule(CreateTokenParams {
            recipient_wallet,
            amount: amount.unwrap_or(0.0),
            meta,
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1207)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Transfer tokens between wallets
    ///
    /// # Parameters
    /// - `recipient`: Recipient wallet address or bundle hash
    /// - `token`: Token slug to transfer
    /// - `amount`: Amount to transfer
    ///
    /// # Returns
    /// Transfer response
    /// Transfer tokens between wallets
    ///
    /// Matches JS transferToken({ bundleHash, token, amount, units, batchId, sourceWallet }) at lines 1640-1717
    ///
    /// # Parameters
    /// - `bundle_hash`: Recipient bundle hash
    /// - `token`: Token slug to transfer
    /// - `amount`: Amount to transfer (optional if units provided)
    /// - `units`: Token units to transfer (optional)
    /// - `batch_id`: Batch ID for recipient (optional)
    /// - `source_wallet`: Source wallet (optional, will be queried if not provided)
    ///
    /// # Returns
    /// Transfer response
    pub async fn transfer_token(
        &mut self,
        bundle_hash: &str,
        token: &str,
        mut amount: Option<f64>,
        units: Vec<String>,
        batch_id: Option<&str>,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::transfer_tokens::{MutationTransferTokens, TransferTokensParams};

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        // Calculate amount & set meta key (matches JS lines 1649-1656)
        if !units.is_empty() {
            // Can't move stackable units AND provide amount
            if amount.unwrap_or(0.0) > 0.0 {
                return Err(KnishIOError::StackableUnitAmount);
            }

            amount = Some(units.len() as f64);
        }

        // Get a source wallet (matches JS lines 1659-1664)
        let mut source_wallet = if let Some(wallet) = source_wallet {
            wallet
        } else {
            self.query_source_wallet(token, amount.unwrap_or(0.0), None)
                .await?
        };

        // Do you have enough tokens? (i128 for precision-safe comparison)
        if source_wallet.balance_as_i128() < (amount.unwrap_or(0.0) as i128) {
            return Err(KnishIOError::TransferBalance);
        }

        // Attempt to get the recipient's wallet (matches JS lines 1672-1675)
        let mut recipient_wallet = Wallet::create(
            None,
            Some(bundle_hash),
            token,
            None,
            None,
            Some(self.mlkem_parameter_set),
        )?;

        // Compute the batch ID for the recipient (matches JS lines 1678-1685)
        if let Some(bid) = batch_id {
            recipient_wallet.batch_id = Some(bid.to_string());
        } else {
            recipient_wallet.init_batch_id(Some(&source_wallet), false);
        }

        // Create a remainder from the source wallet (matches JS line 1688)
        let secret = self.operation_secret().await?;
        let mut remainder_wallet =
            source_wallet.create_remainder_with_min_ots_version(&secret, self.ots_version)?;

        // Token units splitting (matches JS lines 1691-1695)
        if !units.is_empty() {
            source_wallet.split_units(&units, &mut remainder_wallet, Some(&mut recipient_wallet));
        }

        // Build the molecule itself (matches JS lines 1699-1702)
        let molecule = self
            .build_molecule(
                Some(secret),
                None,
                Some(source_wallet),
                Some(remainder_wallet),
            )
            .await?;

        // Create mutation (matches JS lines 1706-1709)
        let mut mutation = MutationTransferTokens::from_molecule(molecule);

        // Fill molecule (matches JS lines 1711-1714)
        let checked = mutation.fill_molecule(TransferTokensParams {
            recipient_wallet,
            amount: amount.unwrap_or(0.0),
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1716)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Transfer tokens to MULTIPLE recipients in a single molecule (WP line 544).
    ///
    /// Each recipient receives its own amount and, for stackable tokens, its own subset of token
    /// units; the source is fully drained and the unsent change returns via the remainder atom
    /// (UTXO), so the V-atoms conserve. Single-recipient transfers should keep using
    /// transfer_token(); this is its N-recipient generalization (the cycle-91 JS transferTokens).
    ///
    /// # Parameters
    /// - `token`: Token slug to transfer
    /// - `recipients`: One TransferRecipient per destination (bundle_hash + amount/units + batch)
    /// - `source_wallet`: Source wallet (optional, queried if not provided)
    pub async fn transfer_tokens(
        &mut self,
        token: &str,
        recipients: Vec<TransferRecipient>,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::transfer_tokens::{MultiTransferTokensParams, MutationTransferTokens};

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        // Per-recipient amount: units.len() for stackable, else the explicit amount
        let mut amounts: Vec<f64> = Vec::with_capacity(recipients.len());
        for recipient in &recipients {
            if !recipient.units.is_empty() {
                // Can't move stackable units AND provide an amount
                if recipient.amount.unwrap_or(0.0) > 0.0 {
                    return Err(KnishIOError::StackableUnitAmount);
                }
                amounts.push(recipient.units.len() as f64);
            } else {
                amounts.push(recipient.amount.unwrap_or(0.0));
            }
        }
        let total: f64 = amounts.iter().sum();

        // Get a source wallet (loads its token units)
        let mut source_wallet = if let Some(wallet) = source_wallet {
            wallet
        } else {
            self.query_source_wallet(token, total, None).await?
        };

        // Do you have enough tokens?
        if source_wallet.balance_as_i128() < (total as i128) {
            return Err(KnishIOError::TransferBalance);
        }

        // Build a shadow recipient wallet per recipient, each with its own batch ID
        let mut recipient_wallets: Vec<Wallet> = Vec::with_capacity(recipients.len());
        for recipient in &recipients {
            let mut recipient_wallet = Wallet::create(
                None,
                Some(&recipient.bundle_hash),
                token,
                None,
                None,
                Some(self.mlkem_parameter_set),
            )?;
            if let Some(ref bid) = recipient.batch_id {
                recipient_wallet.batch_id = Some(bid.clone());
            } else {
                recipient_wallet.init_batch_id(Some(&source_wallet), false);
            }
            recipient_wallets.push(recipient_wallet);
        }

        // Create a remainder from the source wallet
        let secret = self.operation_secret().await?;
        let mut remainder_wallet =
            source_wallet.create_remainder_with_min_ots_version(&secret, self.ots_version)?;

        // Token units splitting (N-way): source keeps the union, each recipient its subset,
        // remainder the kept units
        let unit_lists: Vec<Vec<String>> = recipients.iter().map(|r| r.units.clone()).collect();
        source_wallet.split_units_multi(&unit_lists, &mut recipient_wallets, &mut remainder_wallet);

        // Build the molecule itself
        let molecule = self
            .build_molecule(
                Some(secret),
                None,
                Some(source_wallet),
                Some(remainder_wallet),
            )
            .await?;

        // Create mutation + fill (multi) + execute
        let mut mutation = MutationTransferTokens::from_molecule(molecule);
        let checked = mutation.fill_molecule_multi(MultiTransferTokensParams {
            recipient_wallets,
            amounts,
        });
        self.signed(mutation.molecule(), checked)?;

        self.execute_molecule_mutation(&mutation).await
    }

    /// Request tokens (minting)
    ///
    /// Matches JS requestTokens({ token, to, amount, units, meta, batchId }) at lines 1471-1558
    ///
    /// # Parameters
    /// - `token`: Token slug to request
    /// - `to`: Recipient (BundleHash, Secret, Wallet, or None for self)
    /// - `amount`: Amount to request (optional if units provided)
    /// - `units`: Token units (optional)
    /// - `meta`: Metadata, signed in this order; `tokenUnits`, `position` and `bundle` are set
    ///   as JS sets them on its meta object
    /// - `batch_id`: Batch ID for stackable tokens (optional)
    ///
    /// # Returns
    /// Token request response
    pub async fn request_tokens(
        &mut self,
        token: &str,
        to: Option<RecipientType>,
        mut amount: Option<f64>,
        units: Vec<String>,
        mut meta: Vec<MetaItem>,
        batch_id: Option<&str>,
    ) -> Result<Box<dyn Response>> {
        use crate::crypto::generate_batch_id;
        use crate::mutation::request_tokens::{MutationRequestTokens, RequestTokensParams};

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        // Get token & check fungibility (matches JS lines 1485-1489)
        let token_response = self.query_token(token).await?;
        let is_stackable = token_response
            .get("data")
            .and_then(|d| d.as_array())
            .and_then(|arr| arr.first())
            .and_then(|obj| obj.get("fungibility"))
            .and_then(|f| f.as_str())
            .map(|f| f == "stackable")
            .unwrap_or(false);

        // Batch ID validation (matches JS lines 1491-1498)
        let final_batch_id = if !is_stackable && batch_id.is_some() {
            // NON-stackable tokens & batch ID is NOT NULL - error
            return Err(KnishIOError::BatchId);
        } else if is_stackable && batch_id.is_none() {
            // Stackable tokens & batch ID is NULL - generate new one
            Some(generate_batch_id())
        } else {
            batch_id.map(|s| s.to_string())
        };

        // Calculate amount & set meta key (matches JS lines 1501-1510)
        if !units.is_empty() {
            // Can't move stackable units AND provide amount
            if amount.unwrap_or(0.0) > 0.0 {
                return Err(KnishIOError::StackableUnitAmount);
            }

            // Calculating amount based on Unit IDs
            amount = Some(units.len() as f64);
            assign_meta(&mut meta, "tokenUnits", serde_json::to_string(&units)?);
        }

        // Recipient routing logic (matches JS lines 1512-1539)
        let (meta_type, meta_id) = if let Some(recipient) = to {
            match recipient {
                // String + isBundleHash → walletBundle
                RecipientType::BundleHash(bundle) => ("walletBundle".to_string(), bundle),

                // String + NOT bundle → create wallet from secret
                RecipientType::Secret(secret) => {
                    let wallet = Wallet::create_with_ots_version(
                        Some(&secret),
                        None,
                        token,
                        None,
                        None,
                        Some(self.mlkem_parameter_set),
                        self.ots_version,
                    )?;

                    assign_meta(
                        &mut meta,
                        "position",
                        wallet.position.clone().unwrap_or_default(),
                    );
                    assign_meta(
                        &mut meta,
                        "bundle",
                        wallet.bundle.clone().unwrap_or_default(),
                    );

                    ("wallet".to_string(), wallet.address.unwrap_or_default())
                }

                // Wallet instance → wallet with position/bundle
                RecipientType::Wallet(wallet) => {
                    assign_meta(
                        &mut meta,
                        "position",
                        wallet.position.clone().unwrap_or_default(),
                    );
                    assign_meta(
                        &mut meta,
                        "bundle",
                        wallet.bundle.clone().unwrap_or_default(),
                    );

                    ("wallet".to_string(), wallet.address.unwrap_or_default())
                }
            }
        } else {
            // No recipient, so request tokens for ourselves
            (
                "walletBundle".to_string(),
                self.bundle.clone().ok_or(KnishIOError::MissingBundle)?,
            )
        };

        // Create the molecule from the identity's ContinuID head (matches JS createMoleculeMutation's
        // default createMolecule({}))
        let molecule = self.build_molecule(None, None, None, None).await?;
        let mut mutation = MutationRequestTokens::from_molecule(molecule);

        // Fill molecule (matches JS lines 1548-1555)
        let checked = mutation.fill_molecule(RequestTokensParams {
            token: token.to_string(),
            amount: amount.unwrap_or(0.0),
            meta_type,
            meta_id,
            meta,
            batch_id: final_batch_id,
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1557)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Burn tokens
    ///
    /// # Parameters
    /// - `token`: Token slug to burn
    /// - `amount`: Amount to burn
    ///
    /// # Returns
    /// Burn response
    /// Burn tokens
    ///
    /// Matches JS burnTokens({ token, amount, units, sourceWallet }) at lines 1824-1876
    ///
    /// # Parameters
    /// - `token`: Token slug to burn
    /// - `amount`: Amount to burn (optional if units provided)
    /// - `units`: Token units to burn (optional)
    /// - `source_wallet`: Source wallet (optional, will be queried if not provided)
    ///
    /// # Returns
    /// Burn response
    pub async fn burn_tokens(
        &mut self,
        token: &str,
        mut amount: Option<f64>,
        units: Vec<String>,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::propose_molecule::MutationProposeMolecule;

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        // Get a source wallet (matches JS lines 1831-1836)
        let mut source_wallet = if let Some(wallet) = source_wallet {
            wallet
        } else {
            self.query_source_wallet(token, amount.unwrap_or(0.0), None)
                .await?
        };

        // Remainder wallet (matches JS line 1839)
        let secret = self.operation_secret().await?;
        let mut remainder_wallet =
            source_wallet.create_remainder_with_min_ots_version(&secret, self.ots_version)?;

        // Calculate amount & set meta key (matches JS lines 1842-1857)
        if !units.is_empty() {
            // Can't burn stackable units AND provide amount (matches JS lines 1844-1846)
            if amount.unwrap_or(0.0) > 0.0 {
                return Err(KnishIOError::StackableUnitAmount);
            }

            // Calculating amount based on Unit IDs (matches JS line 1849)
            amount = Some(units.len() as f64);

            // Token units splitting (matches JS lines 1852-1855)
            source_wallet.split_units(&units, &mut remainder_wallet, None);
        }

        // Create a molecule (matches JS lines 1860-1863)
        let mut molecule = self
            .build_molecule(
                Some(secret),
                None,
                Some(source_wallet.clone()),
                Some(remainder_wallet),
            )
            .await?;

        // Burn token (matches JS line 1864)
        molecule.burn_token(amount.unwrap_or(0.0), None)?;

        // Sign molecule (matches JS lines 1865-1867: sign({ bundle }) signs compressed)
        let bundle = self.bundle.clone();
        let checked = molecule.sign_checked(bundle, true);
        self.signed(&molecule, checked)?;

        // Create & execute a mutation (matches JS lines 1871-1875)
        let mutation = MutationProposeMolecule::from_molecule(molecule);
        self.execute_molecule_mutation(&mutation).await
    }

    /// Replenish the supply of an existing token (contract 9.1)
    ///
    /// Matches JS replenishToken({ token, amount, units, sourceWallet }). Builds a C atom
    /// (`action` = `add`) signed by the identity's USER wallet at its ContinuID pointer, exactly
    /// like `create_token`, plus the ContinuID I atom. The validator accepts it only from the
    /// token's creator bundle, for supply `infinite` or `replenishable`.
    ///
    /// # Parameters
    /// - `token`: Token slug to replenish
    /// - `amount`: Amount to replenish (fungible; omit or equal the unit count with `units`)
    /// - `units`: New unit ids of a stackable / non-fungible token (each becomes `[id, id, {}]`)
    /// - `source_wallet`: The token wallet to credit; when `None`, the identity's wallet from
    ///   `Balance(token)`, or a new wallet when it has none
    ///
    /// # Errors
    /// `NegativeAmount` for a non-positive amount; `StackableUnitAmount` for a stackable /
    /// non-fungible token without units, or an amount that differs from the unit count
    pub async fn replenish_token(
        &mut self,
        token: &str,
        amount: Option<f64>,
        units: Vec<String>,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::propose_molecule::MutationProposeMolecule;
        use crate::token_unit::TokenUnit;

        let _turn = self.begin_write(true).await?;

        if units.is_empty() {
            if amount.unwrap_or(0.0) <= 0.0 {
                return Err(KnishIOError::NegativeAmount);
            }
            let token_data = self.query_token(token).await?;
            let token_data = token_data
                .as_array()
                .and_then(|list| list.first())
                .unwrap_or(&token_data);
            let fungibility = token_data["fungibility"]
                .as_str()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                fungibility.as_str(),
                "stackable" | "nonfungible" | "non-fungible"
            ) {
                return Err(KnishIOError::StackableUnitAmount);
            }
        }

        let secret = self.operation_secret().await?;

        // The credited wallet: the identity's existing token wallet (re-derived so its pubkey is
        // known), or a new one.
        let credited_wallet = match source_wallet {
            Some(wallet) => wallet,
            None => match self.query_balance_wallet(token, None, None).await? {
                Some(queried) if queried.address.is_some() && queried.position.is_some() => {
                    self.own_wallet_at(&secret, &queried)?
                }
                _ => Wallet::create_with_ots_version(
                    Some(&secret),
                    None,
                    token,
                    None,
                    None,
                    Some(self.mlkem_parameter_set),
                    self.ots_version,
                )?,
            },
        };

        // Signed by the identity's USER wallet at the ContinuID head, like create_token (JS
        // createMolecule({}))
        let mut molecule = self.build_molecule(Some(secret), None, None, None).await?;

        let new_units: Vec<TokenUnit> = units
            .into_iter()
            .map(|id| TokenUnit::new(id.clone(), id, None))
            .collect();
        molecule.replenish_token(&credited_wallet, amount.unwrap_or(0.0), new_units)?;

        let bundle = self.bundle.clone();
        let checked = molecule.sign_checked(bundle, false);
        self.signed(&molecule, checked)?;

        let mutation = MutationProposeMolecule::from_molecule(molecule);
        self.execute_molecule_mutation(&mutation).await
    }

    /// Fuse units of a stackable token into one new unit (contract 9.2)
    ///
    /// Matches JS fuseToken({ bundleHash, tokenSlug, newTokenUnit, fusedTokenUnitIds, sourceWallet }).
    /// Builds `[V S(-B), V burn(+(M-1)), F recipient(+1, [N]), V remainder(+(B-M))]`, signed by
    /// the source wallet S at its own position (no ContinuID atom), see `Molecule::fuse_token`.
    ///
    /// # Parameters
    /// - `bundle_hash`: Recipient bundle hash (the own bundle credits a new wallet of ours)
    /// - `token_slug`: Stackable token slug
    /// - `new_token_unit`: The new unit N (its `fusedTokenUnits` meta is set here)
    /// - `fused_token_unit_ids`: The M >= 2 unit ids of S to fuse, in caller order
    /// - `source_wallet`: Source wallet S (queried via `Balance(token)` if not provided)
    ///
    /// # Errors
    /// `TransferBalanceReason` for fewer than two units or an N id S already holds;
    /// `TransferBalance` for a fused id S does not hold or a missing source wallet
    pub async fn fuse_token(
        &mut self,
        bundle_hash: &str,
        token_slug: &str,
        new_token_unit: crate::token_unit::TokenUnit,
        fused_token_unit_ids: Vec<String>,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::propose_molecule::MutationProposeMolecule;

        let _turn = self.begin_write(true).await?;

        let source_wallet = match source_wallet {
            Some(wallet) => wallet,
            None => {
                self.query_source_wallet(token_slug, fused_token_unit_ids.len() as f64, None)
                    .await?
            }
        };
        let secret = self.operation_secret().await?;

        // The recipient wallet for R: a new wallet of ours for the own bundle, otherwise the
        // bundle-only recipient wallet transfer_token builds; a fresh batch id when S has one.
        let mut recipient_wallet = if self.bundle.as_deref() == Some(bundle_hash) {
            Wallet::create_with_ots_version(
                Some(&secret),
                None,
                token_slug,
                None,
                None,
                Some(self.mlkem_parameter_set),
                self.ots_version,
            )?
        } else {
            Wallet::create(
                None,
                Some(bundle_hash),
                token_slug,
                None,
                None,
                Some(self.mlkem_parameter_set),
            )?
        };
        recipient_wallet.init_batch_id(Some(&source_wallet), false);
        recipient_wallet.token_units = vec![new_token_unit];

        let remainder_wallet =
            source_wallet.create_remainder_with_min_ots_version(&secret, self.ots_version)?;

        let mut molecule = self
            .build_molecule(
                Some(secret),
                None,
                Some(source_wallet.clone()),
                Some(remainder_wallet),
            )
            .await?;
        molecule.fuse_token(fused_token_unit_ids, &recipient_wallet)?;

        let bundle = self.bundle.clone();
        let checked = molecule.sign_checked(bundle, true);
        self.signed(&molecule, checked)?;

        let mutation = MutationProposeMolecule::from_molecule(molecule);
        self.execute_molecule_mutation(&mutation).await
    }

    /// Deposit tokens to buffer
    ///
    /// Matches TS depositBufferToken({ tokenSlug, amount, tradeRates, sourceWallet }) at lines 1830-1872
    ///
    /// # Parameters
    /// - `token`: Token slug
    /// - `amount`: Amount to deposit
    /// - `trade_rates`: Trade rates for the buffer deposit
    /// - `source_wallet`: Optional source wallet (will be queried if not provided)
    ///
    /// # Returns
    /// Deposit response
    pub async fn deposit_buffer_token(
        &mut self,
        token: &str,
        amount: f64,
        trade_rates: std::collections::HashMap<String, f64>,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::deposit_buffer_token::{
            DepositBufferTokenParams, MutationDepositBufferToken,
        };

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        self.log(
            "info",
            &format!(
                "KnishIOClient::deposit_buffer_token() - Depositing {} of {} to buffer...",
                amount, token
            ),
        );

        // Get source wallet if not provided (matches TS lines 1844-1849)
        let source_wallet = if let Some(wallet) = source_wallet {
            wallet
        } else {
            self.query_source_wallet(token, amount, None).await?
        };

        // The molecule needs our secret (buffer wallet + signing) and the source's remainder.
        let secret = self.operation_secret().await?;
        let remainder_wallet =
            source_wallet.create_remainder_with_min_ots_version(&secret, self.ots_version)?;
        let molecule = self
            .build_molecule(
                Some(secret),
                None,
                Some(source_wallet),
                Some(remainder_wallet),
            )
            .await?;

        // Create mutation (matches TS line 1851)
        let mut mutation = MutationDepositBufferToken::from_molecule(molecule);

        // Fill molecule (matches TS lines 1854-1859)
        let checked = mutation.fill_molecule(DepositBufferTokenParams {
            amount,
            trade_rates,
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches TS line 1865)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Withdraw tokens from the identity's buffer wallet (contract 9.6)
    ///
    /// Matches TS withdrawBufferToken({ tokenSlug, amount, sourceWallet }). Builds
    /// `[B S(-S.balance), V own bundle(+amount), B remainder(+(S.balance - amount))]`, signed by
    /// the buffer wallet S; the remainder is a fresh position (`S.create_remainder`).
    ///
    /// # Parameters
    /// - `token`: Token slug
    /// - `amount`: Amount to withdraw to the own bundle
    /// - `source_wallet`: The buffer wallet S (queried via `Balance(token, type: "buffer")` if not provided)
    ///
    /// # Errors
    /// `TransferBalance` when there is no buffer wallet or its balance is below `amount`
    ///
    /// # Returns
    /// Withdrawal response
    pub async fn withdraw_buffer_token(
        &mut self,
        token: &str,
        amount: f64,
        source_wallet: Option<Wallet>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::withdraw_buffer_token::{
            MutationWithdrawBufferToken, WithdrawBufferTokenParams,
        };

        // Ensure we have authentication
        let _turn = self.begin_write(true).await?;

        self.log(
            "info",
            &format!(
                "KnishIOClient::withdraw_buffer_token() - Withdrawing {} of {} from buffer...",
                amount, token
            ),
        );

        let source_wallet = match source_wallet {
            Some(wallet) => wallet,
            None => {
                self.query_source_wallet(token, amount, Some("buffer"))
                    .await?
            }
        };
        if source_wallet.balance_as_i128() < amount as i128 {
            return Err(KnishIOError::TransferBalance);
        }

        // The remainder takes a fresh position: the source position is consumed by signing
        let secret = self.operation_secret().await?;
        let remainder_wallet =
            source_wallet.create_remainder_with_min_ots_version(&secret, self.ots_version)?;
        let molecule = self
            .build_molecule(
                Some(secret),
                None,
                Some(source_wallet),
                Some(remainder_wallet),
            )
            .await?;

        // Create mutation (matches TS line 1895)
        let mut mutation = MutationWithdrawBufferToken::from_molecule(molecule);

        // Fill molecule (matches TS lines 1898-1903 and JS lines 1806-1811)
        // Create recipients map: bundle -> amount (matches JS lines 1806-1807)
        let mut recipients = std::collections::HashMap::new();
        let bundle = self.get_bundle().ok_or(KnishIOError::MissingBundle)?;
        recipients.insert(bundle.to_string(), amount);

        let checked = mutation.fill_molecule(WithdrawBufferTokenParams { recipients });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches TS line 1909)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Claim shadow wallet (equivalent to claimShadowWallet in JS)
    ///
    /// Matches JS claimShadowWallet({ token, batchId, molecule }) at lines 1569-1588
    ///
    /// # Parameters
    /// - `token`: Token slug of shadow wallet
    /// - `batch_id`: Batch ID of the shadow wallet; when `None`, the batch id of the first shadow
    ///   wallet `query_wallets(token)` lists (`WalletShadow` when there is none)
    /// - `molecule`: Optional molecule to use (if not provided, will create one)
    ///
    /// # Returns
    /// Response from claiming the shadow wallet
    pub async fn claim_shadow_wallet(
        &mut self,
        token: &str,
        batch_id: Option<&str>,
        molecule: Option<Molecule>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::claim_shadow_wallet::{
            ClaimShadowWalletParams, MutationClaimShadowWallet,
        };

        self.log(
            "info",
            &format!(
                "KnishIOClient::claim_shadow_wallet() - Claiming shadow wallet for token: {}...",
                token
            ),
        );

        // A login would move the head away from a given molecule's source wallet
        let _turn = match &molecule {
            None => self.begin_write(false).await?,
            Some(molecule) => {
                let turn = self.take_turn(self.bundle.as_deref()).await;
                if let Some(signer) = &molecule.source_wallet {
                    Self::check_position_is_free(
                        self.bundle.as_deref().unwrap_or_default(),
                        signer,
                    )?;
                }
                // The next write relays from this molecule's remainder, once it is accepted
                self.remainder_wallet = molecule.remainder_wallet.clone();
                turn
            }
        };

        // No batch id given: claim the first shadow wallet of the token (JS claimShadowWallet).
        let batch_id = match batch_id {
            Some(batch_id) => batch_id.to_string(),
            None => first_shadow_batch_id(&self.query_wallets(None, Some(token)).await?)?,
        };

        // Create or use provided molecule (matches JS line 541: const _molecule = molecule || await this.createMolecule({}))
        let mol = match molecule {
            Some(m) => m,
            None => self.build_molecule(None, None, None, None).await?,
        };

        // Create mutation (matches JS line 543: const mutation = new mutationClass(this.client(), this, _molecule))
        let mut mutation = MutationClaimShadowWallet::from_molecule(mol);

        // Fill molecule with token and batchId (matches JS lines 1582-1585: query.fillMolecule({ token, batchId }))
        let params = ClaimShadowWalletParams {
            token: token.to_string(),
            batch_id: Some(batch_id.clone()),
        };

        // Create a wallet for fill_molecule (shadow wallet claims use a temporary wallet).
        // The claimed wallet MUST carry the batch_id so the validator matches/promotes the shadow
        // by (bundle, token, batch_id); without it the C-atom's batch_id is None and the claim
        // matches no shadow (matches JS Wallet.create({secret, token, batchId})).
        let secret = self.operation_secret().await?;
        let bundle = self.bundle.as_deref();
        let mut wallet = Wallet::create_with_ots_version(
            Some(&secret),
            bundle,
            token,
            None,
            None,
            Some(self.mlkem_parameter_set),
            self.ots_version,
        )?;
        wallet.batch_id = Some(batch_id);

        let checked = mutation.fill_molecule(params, &wallet);
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1587: return await this.executeQuery(query))
        self.execute_molecule_mutation(&mutation).await
    }

    /// Claim all shadow wallets for a token (equivalent to claimShadowWallets in JS)
    ///
    /// Matches JS claimShadowWallets({ token }) at lines 1598-1622
    ///
    /// # Parameters
    /// - `token`: Token slug to claim shadow wallets for
    ///
    /// # Returns
    /// Vector of responses from claiming each shadow wallet
    pub async fn claim_shadow_wallets(&mut self, token: &str) -> Result<Vec<Box<dyn Response>>> {
        self.log("info", &format!("KnishIOClient::claim_shadow_wallets() - Claiming all shadow wallets for token: {}...", token));

        // Query wallets for the token (matches JS line 1602: const shadowWallets = await this.queryWallets({ token }))
        let shadow_wallets = self.query_wallets(None, Some(token)).await?;

        // Validate we got wallets (matches JS lines 1603-1605: if (!shadowWallets || !Array.isArray(shadowWallets)) throw new WalletShadowException())
        if shadow_wallets.is_empty() {
            return Err(KnishIOError::WalletShadow);
        }

        // Validate all wallets are shadow wallets (matches JS lines 1607-1611: shadowWallets.forEach(shadowWallet => { if (!shadowWallet.isShadow()) throw new WalletShadowException() }))
        for wallet in &shadow_wallets {
            if !wallet.is_shadow() {
                return Err(KnishIOError::WalletShadow);
            }
        }

        // Claim each shadow wallet (matches JS lines 1615-1620: for (const shadowWallet of shadowWallets) { responses.push(await this.claimShadowWallet({token, batchId: shadowWallet.batchId})) })
        let mut responses = Vec::new();
        for shadow_wallet in shadow_wallets {
            let batch_id = shadow_wallet.batch_id.as_deref();
            let response = self.claim_shadow_wallet(token, batch_id, None).await?;
            responses.push(response);
        }

        Ok(responses)
    }

    /// Create rule
    ///
    /// Matches JS createRule({ metaType, metaId, rule, policy }) at lines 1219-1245
    ///
    /// # Parameters
    /// - `meta_type`: Type of metadata for the rule
    /// - `meta_id`: ID of metadata for the rule
    /// - `rule`: Rule definition, its objects signed in JS key order
    /// - `policy`: Optional policy (`None` = JS's default `{}`)
    ///
    /// # Returns
    /// Created rule response
    pub async fn create_rule(
        &mut self,
        meta_type: &str,
        meta_id: &str,
        rule: Vec<OrderedValue>,
        policy: Option<PolicyMap>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::create_rule::{CreateRuleParams, MutationCreateRule};

        let _turn = self.begin_write(false).await?;

        // Create the molecule from the identity's ContinuID head (matches JS createRule's
        // createMolecule({ secret }))
        let molecule = self.build_molecule(None, None, None, None).await?;

        // Create mutation (matches JS lines 1228-1235)
        let mut mutation = MutationCreateRule::from_molecule(molecule);

        // Fill molecule with rule data (matches JS lines 1237-1242)
        let checked = mutation.fill_molecule(CreateRuleParams {
            meta_type: meta_type.to_string(),
            meta_id: meta_id.to_string(),
            rule,
            policy,
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1244)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Create metadata
    ///
    /// Matches JS createMeta({ metaType, metaId, meta, policy }) at lines 1256-1284
    ///
    /// # Parameters
    /// - `meta_type`: Type of metadata
    /// - `meta_id`: ID of metadata
    /// - `meta`: Metadata, signed in this order (JS `initMeta` with a meta list)
    /// - `policy`: Optional policy (`None` or empty: no policy atom)
    ///
    /// # Returns
    /// Created metadata response
    pub async fn create_meta(
        &mut self,
        meta_type: &str,
        meta_id: &str,
        meta: Vec<MetaItem>,
        policy: Option<PolicyMap>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::create_meta::{CreateMetaParams, MutationCreateMeta};

        let _turn = self.begin_write(false).await?;

        // Create the molecule from the identity's ContinuID head (matches JS createMeta's
        // createMolecule({ secret }))
        let molecule = self.build_molecule(None, None, None, None).await?;

        // Create mutation (matches JS lines 1265-1272)
        let mut mutation = MutationCreateMeta::from_molecule(molecule);

        // Fill molecule with metadata (matches JS lines 1276-1281)
        let checked = mutation.fill_molecule(CreateMetaParams {
            meta_type: meta_type.to_string(),
            meta_id: meta_id.to_string(),
            meta,
            policy,
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1283)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Create identifier
    ///
    /// Matches JS createIdentifier({ type, contact, code }) at lines 1294-1313
    ///
    /// # Parameters
    /// - `identifier_type`: Type of identifier
    /// - `contact`: Contact information
    /// - `code`: Identifier code
    ///
    /// # Returns
    /// Created identifier response
    pub async fn create_identifier(
        &mut self,
        identifier_type: &str,
        contact: &str,
        code: &str,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::create_identifier::{
            CreateIdentifierParams, MutationCreateIdentifier,
        };

        let _turn = self.begin_write(false).await?;

        // Create the molecule from the identity's ContinuID head (matches JS createMoleculeMutation's
        // default createMolecule({}))
        let molecule = self.build_molecule(None, None, None, None).await?;
        let mut mutation = MutationCreateIdentifier::from_molecule(molecule);

        // Fill molecule with identifier data (matches JS lines 1306-1310)
        let checked = mutation.fill_molecule(CreateIdentifierParams {
            r#type: identifier_type.to_string(),
            contact: contact.to_string(),
            code: code.to_string(),
        });
        self.signed(mutation.molecule(), checked)?;

        // Execute mutation (matches JS line 1312)
        self.execute_molecule_mutation(&mutation).await
    }

    /// Link an identifier to a wallet bundle
    ///
    /// Matches TS linkIdentifier({ type, contact }) at lines 1731-1763
    ///
    /// # Parameters
    /// - `identifier_type`: Type of identifier
    /// - `contact`: Contact information to link
    ///
    /// # Returns
    /// Link identifier response
    pub async fn link_identifier(
        &mut self,
        identifier_type: &str,
        contact: &str,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::link_identifier::MutationLinkIdentifier;
        use crate::query::Query;

        self.log(
            "info",
            &format!(
                "KnishIOClient::link_identifier() - Linking identifier of type {}...",
                identifier_type
            ),
        );

        // Get bundle hash (matches TS line 1743)
        let bundle = self
            .get_bundle()
            .ok_or(KnishIOError::MissingBundle)?
            .to_string();

        // Create mutation (matches TS line 1740)
        let mutation = MutationLinkIdentifier::new();

        // Build variables (matches TS lines 1746-1750 equivalent)
        let variables = serde_json::json!({
            "bundle": bundle,
            "type": identifier_type,
            "content": contact
        });

        // Execute mutation (matches TS line 1756)
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;

        mutation.execute(client, Some(variables), None).await
    }

    /// Declare an active User Session with a given MetaAsset
    ///
    /// Matches JS activeSession({ bundle, metaType, metaId, ... }) at lines 1111-1135
    ///
    /// # Parameters
    /// - `bundle`: Bundle hash for the session
    /// - `meta_type`: Type of metadata
    /// - `meta_id`: Metadata ID
    /// - `ip_address`: Optional IP address
    /// - `browser`: Optional browser info
    /// - `os_cpu`: Optional OS/CPU info
    /// - `resolution`: Optional screen resolution
    /// - `time_zone`: Optional time zone
    /// - `json`: Additional JSON data
    ///
    /// # Returns
    /// Active session response
    pub async fn active_session(
        &mut self,
        bundle: &str,
        meta_type: &str,
        meta_id: &str,
        ip_address: Option<&str>,
        browser: Option<&str>,
        os_cpu: Option<&str>,
        resolution: Option<&str>,
        time_zone: Option<&str>,
        json: HashMap<String, Value>,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::active_session::MutationActiveSession;
        use crate::mutation::Mutation;

        // Create mutation instance (matches JS line 1122)
        let mutation = MutationActiveSession::new();

        // Build variables object (matches JS lines 1124-1134)
        let mut vars = serde_json::Map::new();
        vars.insert("bundleHash".to_string(), Value::String(bundle.to_string()));
        vars.insert("metaType".to_string(), Value::String(meta_type.to_string()));
        vars.insert("metaId".to_string(), Value::String(meta_id.to_string()));

        // Add optional parameters if provided
        if let Some(ip) = ip_address {
            vars.insert("ipAddress".to_string(), Value::String(ip.to_string()));
        }
        if let Some(b) = browser {
            vars.insert("browser".to_string(), Value::String(b.to_string()));
        }
        if let Some(os) = os_cpu {
            vars.insert("osCpu".to_string(), Value::String(os.to_string()));
        }
        if let Some(res) = resolution {
            vars.insert("resolution".to_string(), Value::String(res.to_string()));
        }
        if let Some(tz) = time_zone {
            vars.insert("timeZone".to_string(), Value::String(tz.to_string()));
        }

        // Stringify json parameter (matches JS: json: JSON.stringify(json))
        let json_str = serde_json::to_string(&json)?;
        vars.insert("json".to_string(), Value::String(json_str));

        // Execute mutation (matches JS line 1124: executeQuery)
        let client = self.client.as_ref().ok_or(KnishIOError::NoClient)?;

        mutation
            .execute(client, Some(Value::Object(vars)), None)
            .await
    }

    /// Create policy
    ///
    /// Matches JS createPolicy({ metaType, metaId, policy }) at lines 1324-1349
    ///
    /// # Parameters
    /// - `meta_type`: Type of metadata
    /// - `meta_id`: Metadata ID
    /// - `policy`: Policy definition
    ///
    /// # Returns
    /// Created policy response
    pub async fn create_policy(
        &mut self,
        meta_type: &str,
        meta_id: &str,
        policy: PolicyMap,
    ) -> Result<Box<dyn Response>> {
        use crate::mutation::propose_molecule::MutationProposeMolecule;

        // Ensure we have authentication (matches JS: client must be authenticated)
        let _turn = self.begin_write(true).await?;

        // The molecule from the identity's ContinuID head (JS createMolecule({}))
        let mut molecule = self.build_molecule(None, None, None, None).await?;

        // A policy-only R atom signed by the source wallet (JS addPolicyAtom({ metaType, metaId,
        // meta: {}, policy }))
        let policy = serde_json::to_string(&policy)?;
        molecule.add_policy_atom(meta_type, meta_id, Vec::new(), Some(&policy))?;

        // Add ContinuID atom (matches JS line 1337)
        molecule.add_continuid_atom()?;

        // Sign molecule (matches JS lines 1338-1340: sign({ bundle }) signs compressed)
        let bundle = self.bundle.clone();
        let checked = molecule.sign_checked(bundle, false);
        self.signed(&molecule, checked)?;

        // Create and execute ProposeMolecule mutation (matches JS lines 1344-1348)
        let mutation = MutationProposeMolecule::from_molecule(molecule);
        self.execute_molecule_mutation(&mutation).await
    }

    /// Request guest auth token
    ///
    /// Holds the auth-in-process flag while it runs, so `execute_query` does not start a second
    /// login, and restores the caller's value afterwards (JS `requestGuestAuthToken`).
    ///
    /// # Parameters
    /// - `cell_slug`: Optional cell slug
    ///
    /// # Returns
    /// Guest authentication token
    pub async fn request_guest_auth_token(
        &mut self,
        cell_slug: Option<&str>,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        let _auth = self.enter_auth();
        self.guest_auth_token(cell_slug, encrypt).await
    }

    async fn guest_auth_token(
        &mut self,
        cell_slug: Option<&str>,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        use crate::auth::AuthToken;
        use crate::crypto::generate_secret;
        use crate::mutation::request_authorization_guest::MutationRequestAuthorizationGuest;
        use crate::mutation::Mutation;

        // Set cell slug if provided (matches JS: this.setCellSlug(cellSlug))
        if let Some(slug) = cell_slug {
            self.cell_slug = Some(slug.to_string());
        }

        // Create wallet from fingerprint alternative
        // JS: generateSecret(await this.getFingerprint())
        // Rust: Use fixed seed since we don't have browser fingerprinting
        let secret = generate_secret("guest-default-seed");

        let wallet = Wallet::new_with_ots_version(
            Some(&secret),
            None,
            Some("AUTH"),
            None,
            None,
            None,
            None,
            Some(self.mlkem_parameter_set),
            self.ots_version,
        )?;

        // Create mutation
        if let Some(ref client) = self.client.clone() {
            let mutation = MutationRequestAuthorizationGuest::new();

            // Build variables (matches JS: { cellSlug, pubkey: wallet.pubkey, encrypt })
            let mut variables = serde_json::Map::new();

            if let Some(slug) = cell_slug {
                variables.insert("cellSlug".to_string(), serde_json::json!(slug));
            }

            variables.insert("pubkey".to_string(), serde_json::json!(wallet.pubkey));

            if let Some(enc) = encrypt {
                variables.insert("encrypt".to_string(), serde_json::json!(enc));
            }

            // Execute mutation
            let response = mutation
                .execute(client, Some(serde_json::Value::Object(variables)), None)
                .await?;

            // Check if successful (matches JS: if (response.success()))
            if response.success() {
                // Extract token data from response payload
                let payload = response.payload().ok_or(KnishIOError::InvalidResponse)?;

                let token_str = payload
                    .get("token")
                    .and_then(|t| t.as_str())
                    .ok_or(KnishIOError::InvalidResponse)?
                    .to_string();

                let pubkey = payload
                    .get("pubkey")
                    .and_then(|p| p.as_str())
                    .map(|s| s.to_string());

                // A pinned validator key is checked before anything from this sign-in is kept.
                client.check_validator_key(pubkey.as_deref())?;

                // Parse expires_at from payload
                let expires_at = payload.get("expiresAt").and_then(|e| e.as_i64());

                let encrypt_setting = payload.get("encrypt").and_then(|e| e.as_bool());

                // Create AuthToken (matches JS: AuthToken.create(response.payload(), wallet))
                let auth_token =
                    AuthToken::create(token_str, expires_at, encrypt_setting, pubkey, wallet);

                // Set in client (matches JS: this.setAuthToken(authToken))
                self.set_auth_token(auth_token.clone());

                Ok(auth_token)
            } else {
                let reason = response
                    .reason()
                    .unwrap_or_else(|| "Unknown reason".to_string());
                Err(KnishIOError::Custom(format!(
                    "KnishIOClient::request_guest_auth_token() - Authorization attempt rejected by ledger. Reason: {}",
                    reason
                )))
            }
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Request profile auth token (matches JS requestProfileAuthToken)
    ///
    /// A returning user's login is signed from the bundle's ContinuID pointer by the USER wallet
    /// registered there, so validator 0.5.0+ issues a proven token and the user keeps read and
    /// subscription access to permissioned and private cells. A first login (no pointer) is signed
    /// by a fresh AUTH wallet. A rejected pointer-signed login falls back to the AUTH login once,
    /// so one call sends at most two authorization molecules (testnet allows 3 auths/min/IP).
    ///
    /// Holds the auth-in-process flag while it runs and restores the caller's value afterwards
    /// (JS `requestProfileAuthToken`).
    ///
    /// # Errors
    ///
    /// `WalletCredential` when the bundle's pointer is a wallet that this secret does not derive
    /// under OTS version 1 or 2. Nothing is signed or sent: a login by another wallet would give
    /// an unproven session that could not write.
    ///
    /// # Parameters
    /// - `secret`: User secret for authentication
    /// - `encrypt`: Whether to encrypt the auth token
    ///
    /// # Returns
    /// Profile authentication token
    pub async fn request_profile_auth_token(
        &mut self,
        secret: &str,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        let bundle = crate::crypto::generate_bundle_hash(secret);
        let turn = self.take_turn(Some(&bundle)).await;
        let _auth = self.enter_auth();
        self.profile_auth_token(&turn, secret, encrypt).await
    }

    /// `profile_login`, and offer the session to the clones
    async fn profile_auth_token(
        &mut self,
        turn: &Turn,
        secret: &str,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        let auth_token = self.profile_login(turn, secret, encrypt).await?;
        lock(&turn.identity.state).session = Some((
            self.session_scope(encrypt.unwrap_or(false)),
            auth_token.clone(),
        ));
        Ok(auth_token)
    }

    async fn profile_login(
        &mut self,
        turn: &Turn,
        secret: &str,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        // Set secret and bundle in client
        let bundle = crate::crypto::generate_bundle_hash(secret);
        self.secret = Some(secret.to_string());
        self.bundle = Some(bundle);

        let pointer_attempted = match self.continu_id_signing_wallet(secret).await? {
            Some(pointer_wallet) => match self
                .propose_profile_authorization(turn, secret, pointer_wallet, encrypt)
                .await?
            {
                Ok(auth_token) => {
                    self.log("info", "KnishIOClient::request_profile_auth_token() - Auth token signed from the ContinuID pointer (proven login)");
                    return Ok(auth_token);
                }
                Err(reason) => {
                    self.log("warn", &format!(
                        "KnishIOClient::request_profile_auth_token() - Pointer-signed authorization rejected ({}); falling back once to a fresh AUTH wallet",
                        reason
                    ));
                    true
                }
            },
            None => false,
        };

        // Create AUTH wallet from secret
        let wallet = self.auth_wallet(secret)?;

        match self.propose_profile_authorization(turn, secret, wallet, encrypt).await? {
            Ok(auth_token) => {
                self.log("info", if pointer_attempted {
                    "KnishIOClient::request_profile_auth_token() - Auth token signed by a fresh AUTH wallet (fallback after a rejected pointer-signed login)"
                } else {
                    "KnishIOClient::request_profile_auth_token() - Auth token signed by a fresh AUTH wallet (no ContinuID pointer)"
                });
                Ok(auth_token)
            }
            Err(reason) => Err(KnishIOError::Custom(format!(
                "KnishIOClient::request_profile_auth_token() - Authorization attempt rejected by ledger. Reason: {}",
                reason
            ))),
        }
    }

    /// The USER wallet at the bundle's ContinuID pointer, derived from `secret` with the client's
    /// ML-KEM parameter set at the OTS version that derives the head's address (preferring the
    /// client version). `None` only when the bundle has no pointer (first login).
    ///
    /// # Errors
    ///
    /// A failed or unusable read, and `WalletCredential` when neither OTS version derives the
    /// head's address from `secret`.
    async fn continu_id_signing_wallet(&self, secret: &str) -> Result<Option<Wallet>> {
        let Some(mut head) = self.signing_head().await? else {
            return Ok(None);
        };
        let ots_version = self.bind_own_wallet_ots_version(secret, &mut head)?;

        let wallet = Wallet::new_with_ots_version(
            Some(secret),
            None,
            Some("USER"),
            None,
            head.position.as_deref(),
            None,
            None,
            Some(self.mlkem_parameter_set),
            ots_version,
        )?;

        Ok(Some(wallet))
    }

    /// Sign and propose a profile authorization molecule from `wallet` (the ContinuID pointer's
    /// USER wallet, or a fresh AUTH wallet). On acceptance the token is bound to `wallet` and
    /// propagated to the transport; a rejection returns the ledger's reason as the inner `Err`.
    async fn propose_profile_authorization(
        &mut self,
        turn: &Turn,
        secret: &str,
        wallet: Wallet,
        encrypt: Option<bool>,
    ) -> Result<std::result::Result<AuthToken, String>> {
        use crate::auth::AuthToken;
        use crate::mutation::request_authorization::MutationRequestAuthorization;

        // The molecule from `wallet` (JS createMolecule({ secret, sourceWallet: wallet })): its
        // USER remainder is the ContinuID head the I atom registers, never below the client's OTS
        // version. For an AUTH wallet the I atom's previousPosition is the bundle's current
        // ContinuID position; for the pointer's USER wallet it is the consumed pointer.
        let molecule = self
            .build_molecule(Some(secret.to_string()), None, Some(wallet.clone()), None)
            .await?;

        // Create mutation
        if let Some(ref client) = self.client.clone() {
            let mut mutation = MutationRequestAuthorization::from_molecule(molecule);

            // Fill molecule with encrypt meta, then walletPubkey (matches JS: authMeta =
            // { encrypt }, then authMeta.walletPubkey)
            let mut auth_meta = vec![MetaItem::new(
                "encrypt",
                encrypt.unwrap_or(false).to_string(),
            )];

            // PQ-transport: convey the source wallet's ML-KEM public key as a
            // SIGNED `walletPubkey` meta on the U-atom, so the validator can encrypt
            // CipherHash responses back to THIS wallet (the one holding the private
            // key that decrypts them). Signed → tamper-proof. Matches the JS reference
            // and the validator's `extract_enc_pubkey`. Only when present.
            if let Some(pk) = wallet.pubkey.as_ref() {
                auth_meta.push(MetaItem::new("walletPubkey", pk));
            }

            let checked = mutation.fill_molecule(
                crate::mutation::request_authorization::RequestAuthorizationParams {
                    meta: auth_meta,
                },
            );
            self.signed(mutation.molecule(), checked)?;

            // Execute mutation (JS calls query.execute directly here, not executeQuery). The
            // login is never the molecule a later create_molecule relays from (JS resets
            // lastMoleculeQuery after a login).
            turn.forget_head();
            let response =
                crate::mutation::Mutation::execute(&mutation, client, None, None).await?;

            // Check if successful
            if response.success() {
                // The ProposeMolecule response carries the auth payload as a STRINGIFIED JSON
                // string in its `payload` field, e.g.
                // "{\"token\":\"<JWT>\",\"expiresAt\":...,\"pubkey\":...}" — parse it before
                // extracting the token (matches JS, which JSON.parses response.payload()).
                let pm = response.payload().ok_or(KnishIOError::InvalidResponse)?;
                let payload_field = pm.get("payload").ok_or(KnishIOError::InvalidResponse)?;
                let payload: serde_json::Value = if payload_field.is_string() {
                    serde_json::from_str(payload_field.as_str().unwrap_or(""))
                        .map_err(|_| KnishIOError::InvalidResponse)?
                } else {
                    payload_field.clone()
                };

                let token_str = payload
                    .get("token")
                    .and_then(|t| t.as_str())
                    .ok_or(KnishIOError::InvalidResponse)?
                    .to_string();

                let expires_at = payload.get("expiresAt").and_then(|e| e.as_i64());

                let pubkey = payload
                    .get("pubkey")
                    .and_then(|p| p.as_str())
                    .map(|s| s.to_string());

                // A pinned validator key is checked before anything from this sign-in is kept.
                client.check_validator_key(pubkey.as_deref())?;

                // Create AuthToken (matches JS: AuthToken.create(response.payload(), wallet))
                let auth_token = AuthToken::create(token_str, expires_at, encrypt, pubkey, wallet);

                // Store the token and propagate the JWT, the validator's ML-KEM pubkey and the
                // signing wallet (AUTH, or the pointer's USER wallet) to the GraphQL client:
                // subsequent requests need the X-Auth-Token header, and the CipherHash transport
                // needs the key pair to encrypt requests and decrypt the replies addressed back
                // to this wallet.
                self.set_auth_token(auth_token.clone());

                Ok(Ok(auth_token))
            } else {
                Ok(Err(response
                    .reason()
                    .unwrap_or_else(|| "Unknown reason".to_string())))
            }
        } else {
            Err(KnishIOError::NoClient)
        }
    }

    /// Request auth token
    ///
    /// # Parameters
    /// - `secret`: Optional secret (uses client secret if None)
    /// - `cell_slug`: Optional cell slug
    ///
    /// # Returns
    /// Authentication token
    /// Request auth token with dual-path (profile or guest) authentication
    ///
    /// Matches JS requestAuthToken({ secret, seed, cellSlug, encrypt })
    ///
    /// # Parameters
    /// - `secret`: Optional user secret for profile auth
    /// - `seed`: Optional seed to generate secret from
    /// - `cell_slug`: Optional cell slug for guest auth
    /// - `encrypt`: Optional encryption setting
    ///
    /// # Returns
    /// Authentication token (profile or guest)
    pub async fn request_auth_token(
        &mut self,
        secret: Option<&str>,
        seed: Option<&str>,
        cell_slug: Option<&str>,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        use crate::crypto::{generate_bundle_hash, generate_secret};

        // Generate a secret from the seed if it has been passed (matches JS line 2124-2127)
        let secret = match (secret, seed) {
            (Some(secret), _) => Some(secret.to_string()),
            (None, Some(seed)) => Some(generate_secret(seed)),
            (None, None) => self.stored_secret().await,
        };
        let bundle = secret.as_deref().map(generate_bundle_hash);
        let turn = self.take_turn(bundle.as_deref()).await;
        self.sign_in(&turn, secret, cell_slug, encrypt).await
    }

    /// The secret the storage provider holds for the client's bundle
    async fn stored_secret(&self) -> Option<String> {
        let (storage, bundle) = self.secret_storage.as_ref().zip(self.bundle.as_ref())?;
        storage
            .retrieve_secret(bundle, Default::default())
            .await
            .ok()
            .flatten()
    }

    /// `request_auth_token` within the write turn of the identity of `secret` (`None`: guest)
    async fn sign_in(
        &mut self,
        turn: &Turn,
        secret: Option<String>,
        cell_slug: Option<&str>,
        encrypt: Option<bool>,
    ) -> Result<AuthToken> {
        // SDK versions 2 and below do not utilize an authorization token (matches JS line 2118-2122)
        if self.server_sdk_version < 3 {
            self.log("warn", "KnishIOClient::request_auth_token() - Server SDK version does not require an authorization...");
            return Err(KnishIOError::Custom(
                "Server SDK version does not require authorization token".to_string(),
            ));
        }

        // Set cell slug if it has been passed (matches JS line 2129-2132)
        if let Some(slug) = cell_slug {
            self.cell_slug = Some(slug.to_string());
        }

        // Auth in process (matches JS line 2135)
        let _auth = self.enter_auth();

        // Dual-path authentication (matches JS line 2140-2152)
        let auth_token = match secret {
            // Authorized user - use profile auth
            Some(secret) => self.profile_auth_token(turn, &secret, encrypt).await?,
            // Guest - use guest auth
            None => self.guest_auth_token(cell_slug, encrypt).await?,
        };
        self.log(
            "info",
            "KnishIOClient::request_auth_token() - Successfully retrieved auth token",
        );

        // Switch encryption mode if it has been changed (matches JS line 2158)
        self.switch_encryption(encrypt.unwrap_or(false));

        Ok(auth_token)
    }

    /// Switch encryption mode
    ///
    /// Matches JS switchEncryption(encrypt)
    ///
    /// # Parameters
    /// - `encrypt`: Whether to enable encryption
    ///
    /// # Returns
    /// true if encryption mode was changed, false if already set
    pub fn switch_encryption(&mut self, encrypt: bool) -> bool {
        // Check if encrypt is already set to that value (matches JS line 204-206)
        if self.encrypt == encrypt {
            return false;
        }

        // Log the change (matches JS line 207)
        self.log(
            "info",
            &format!(
                "KnishIOClient::switch_encryption() - Forcing encryption {} to match node...",
                if encrypt { "on" } else { "off" }
            ),
        );

        // Set encryption (matches JS line 210)
        self.encrypt = encrypt;

        // Set encryption on GraphQL client (matches JS line 211)
        if let Some(ref mut client) = self.client {
            client.set_encryption(encrypt);
        }

        true
    }
}

/// URI parameter enum to support both single URI and multiple URIs
pub enum UriParam {
    Single(String),
    Multiple(Vec<String>),
}

impl From<String> for UriParam {
    fn from(uri: String) -> Self {
        UriParam::Single(uri)
    }
}

impl From<&str> for UriParam {
    fn from(uri: &str) -> Self {
        UriParam::Single(uri.to_string())
    }
}

impl From<Vec<String>> for UriParam {
    fn from(uris: Vec<String>) -> Self {
        UriParam::Multiple(uris)
    }
}

impl From<Vec<&str>> for UriParam {
    fn from(uris: Vec<&str>) -> Self {
        UriParam::Multiple(uris.into_iter().map(|s| s.to_string()).collect())
    }
}

// Include all the parameter structs and trait definitions from the original file...
// (These remain unchanged)

// Implement Clone for KnishIOClient (required for authentication methods)
impl Clone for KnishIOClient {
    fn clone(&self) -> Self {
        KnishIOClient {
            uris: self.uris.clone(),
            current_uri_index: self.current_uri_index,
            cell_slug: self.cell_slug.clone(),
            secret: self.secret.clone(),
            bundle: self.bundle.clone(),
            auth_token: self.auth_token.clone(),
            auth_token_objects: self.auth_token_objects.clone(),
            auth_in_process: Arc::new(AtomicBool::new(self.is_auth_in_progress())),
            server_sdk_version: self.server_sdk_version,
            encrypt: self.encrypt,
            logging: self.logging,
            client: self.client.clone(),
            remainder_wallet: self.remainder_wallet.clone(),
            identities: self.identities.clone(),
            secret_storage: self.secret_storage.clone(),
            abort_controllers: Arc::new(Mutex::new(HashMap::new())), // Create new Arc for clone
            mlkem_parameter_set: self.mlkem_parameter_set,
            ots_version: self.ots_version,
        }
    }
}

/// The batch id of the first shadow wallet in `wallets` (JS claimShadowWallet: `queryWallets`
/// filtered to `isShadow()`); regular wallets listed before it are skipped.
fn first_shadow_batch_id(wallets: &[Wallet]) -> Result<String> {
    wallets
        .iter()
        .find(|wallet| wallet.is_shadow())
        .and_then(|wallet| wallet.batch_id.clone())
        .ok_or(KnishIOError::WalletShadow)
}

// Implement Debug for KnishIOClient (required for some operations)
impl std::fmt::Debug for KnishIOClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KnishIOClient")
            .field("uris", &self.uris)
            .field("cell_slug", &self.cell_slug)
            .field("has_secret", &self.has_secret())
            .field("has_bundle", &self.has_bundle())
            .field("server_sdk_version", &self.server_sdk_version)
            .field("encrypt", &self.encrypt)
            .field("logging", &self.logging)
            .finish()
    }
}

#[cfg(test)]
mod signing_tests;

#[cfg(test)]
mod tests {
    use super::KnishIOClient;
    use crate::types::PolicyMap;
    use std::collections::HashMap;

    /// `set_encrypt` must reach the GraphQL transport, not just the client's own flag:
    /// `GraphQLClient::send` decides encryption from ITS copy, so a client-only assignment
    /// authenticates as an encrypted session and then sends plaintext.
    #[tokio::test]
    async fn set_encrypt_reaches_the_transport() {
        let mut client = KnishIOClient::new(
            "http://localhost:8081/graphql",
            None,
            None,
            None,
            None,
            Some(false),
        );

        client.set_encrypt(true);
        let stats = client.client.as_ref().expect("transport").get_stats().await;
        assert!(
            stats.encryption_enabled,
            "set_encrypt(true) must enable encryption on the GraphQL transport, not only on the client"
        );

        client.set_encrypt(false);
        let stats = client.client.as_ref().expect("transport").get_stats().await;
        assert!(
            !stats.encryption_enabled,
            "set_encrypt(false) must disable it again"
        );
    }

    // ── Profile login: ContinuID-pointer signing ─────────────────────────────────────────────
    //
    // A loopback HTTP stub stands in for the validator: it records every GraphQL body, answers
    // ContinuId with a fixed head, and answers each ProposeMolecule with the next verdict.

    use crate::crypto::{generate_bundle_hash, generate_secret};
    use crate::wallet::Wallet;
    use serde_json::{json, Value};
    use std::error::Error;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

    type TestResult = std::result::Result<(), Box<dyn Error>>;
    type StubResult<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

    const POINTER: &str = "7c3f9a21e4b8d05f6a1c2e3d4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978";

    struct StubValidator {
        url: String,
        received: UnboundedReceiver<Value>,
        requests: Vec<Value>,
    }

    impl StubValidator {
        /// Every GraphQL body received so far, in order. The stub records a request before it
        /// replies, so all of a finished call's requests are already queued.
        fn requests(&mut self) -> &[Value] {
            while let Ok(request) = self.received.try_recv() {
                self.requests.push(request);
            }
            &self.requests
        }

        fn continu_id_queries(&mut self) -> Vec<Value> {
            self.requests()
                .iter()
                .filter(|r| r["query"].as_str().unwrap_or("").contains("ContinuId"))
                .cloned()
                .collect()
        }

        /// The molecules proposed, in order.
        fn proposals(&mut self) -> Vec<Value> {
            self.requests()
                .iter()
                .filter(|r| {
                    r["query"]
                        .as_str()
                        .unwrap_or("")
                        .contains("ProposeMolecule")
                })
                .map(|r| r["variables"]["molecule"].clone())
                .collect()
        }
    }

    async fn read_request_body(socket: &mut TcpStream) -> StubResult<Vec<u8>> {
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
                return Err("client closed the connection mid-request".into());
            }
            buffer.extend_from_slice(&chunk[..n]);
        }
    }

    /// Answer one request. A failure here drops the connection, which fails the client call.
    async fn answer(
        mut socket: TcpStream,
        continu_id: &Value,
        wallets: &Value,
        verdicts: &mut std::vec::IntoIter<bool>,
        recorder: &UnboundedSender<Value>,
    ) -> StubResult<()> {
        let request: Value = serde_json::from_slice(&read_request_body(&mut socket).await?)?;
        let query = request["query"].as_str().unwrap_or("");
        let reply = if query.contains("ContinuId") {
            json!({ "data": { "ContinuId": continu_id } })
        } else if query.contains("Wallet(") {
            json!({ "data": { "Wallet": wallets } })
        } else if verdicts.next().unwrap_or(false) {
            json!({ "data": { "ProposeMolecule": {
                "molecularHash": request["variables"]["molecule"]["molecularHash"],
                "status": "accepted",
                "reason": null,
                "payload": "{\"token\":\"stub-jwt\",\"expiresAt\":4102444800,\"pubkey\":null}",
            } } })
        } else {
            json!({ "data": { "ProposeMolecule": {
                "molecularHash": request["variables"]["molecule"]["molecularHash"],
                "status": "rejected",
                "reason": "stub rejection",
                "payload": null,
            } } })
        };
        recorder.send(request)?;
        let body = reply.to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket.write_all(response.as_bytes()).await?;
        socket.shutdown().await?;
        Ok(())
    }

    async fn stub_validator(
        continu_id: Value,
        verdicts: Vec<bool>,
    ) -> std::result::Result<StubValidator, Box<dyn Error>> {
        stub_validator_with_wallets(continu_id, json!([]), verdicts).await
    }

    /// As `stub_validator`, and it answers every `Wallet(…)` list query with `wallets`.
    async fn stub_validator_with_wallets(
        continu_id: Value,
        wallets: Value,
        verdicts: Vec<bool>,
    ) -> std::result::Result<StubValidator, Box<dyn Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/graphql", listener.local_addr()?);
        let (recorder, received) = unbounded_channel();
        tokio::spawn(async move {
            let mut verdicts = verdicts.into_iter();
            while let Ok((socket, _)) = listener.accept().await {
                if answer(socket, &continu_id, &wallets, &mut verdicts, &recorder)
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(StubValidator {
            url,
            received,
            requests: Vec::new(),
        })
    }

    fn client_for(stub: &StubValidator) -> KnishIOClient {
        KnishIOClient::new(
            stub.url.as_str(),
            Some("public".to_string()),
            None,
            None,
            None,
            Some(false),
        )
    }

    fn v1_client_for(stub: &StubValidator) -> KnishIOClient {
        let mut c = client_for(stub);
        c.set_ots_version(crate::wallet::OtsVersion::V1);
        c
    }

    fn meta_value(atom: &Value, key: &str) -> Option<String> {
        atom["meta"]
            .as_array()?
            .iter()
            .find(|m| m["key"] == key)
            .and_then(|m| m["value"].as_str())
            .map(str::to_string)
    }

    /// The USER wallet the secret registers at `position`.
    fn user_wallet_at(secret: &str, position: &str) -> crate::error::Result<Wallet> {
        Wallet::new(
            Some(secret),
            None,
            Some("USER"),
            None,
            Some(position),
            None,
            None,
            None,
        )
    }

    fn continu_id_head(secret: &str, token: &str, address: Option<String>) -> Value {
        json!({
            "address": address,
            "bundleHash": generate_bundle_hash(secret),
            "tokenSlug": token,
            "position": POINTER,
            "batchId": null,
            "characters": "BASE64",
            "pubkey": null,
            "amount": "0",
            "createdAt": "1700000000000",
        })
    }

    /// The login queries the bundle's USER ContinuID. A login signed by a fresh AUTH wallet
    /// queries it a second time, to name the current position as the I atom's previousPosition
    /// (JS createMolecule for a non-USER source wallet).
    fn assert_queried_user_continu_id(
        stub: &mut StubValidator,
        secret: &str,
        auth_wallet_login: bool,
    ) {
        let queries = stub.continu_id_queries();
        assert_eq!(
            queries.len(),
            if auth_wallet_login { 2 } else { 1 },
            "ContinuID queries of the login"
        );
        for query in &queries {
            assert_eq!(
                query["variables"]["token"], "USER",
                "the ContinuID query must filter on token USER"
            );
            assert_eq!(
                query["variables"]["bundle"],
                generate_bundle_hash(secret).as_str()
            );
        }
    }

    /// A returning user: the login is signed from the ContinuID pointer by the USER wallet
    /// registered there, and its I-atom moves the pointer to a fresh USER position.
    #[tokio::test]
    async fn profile_login_signs_from_the_continuid_pointer() -> TestResult {
        let secret = generate_secret("phase-b-pointer-login");
        let signer = user_wallet_at(&secret, POINTER)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = v1_client_for(&stub);

        let token = client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        assert_queried_user_continu_id(&mut stub, &secret, false);
        let proposals = stub.proposals();
        assert_eq!(
            proposals.len(),
            1,
            "an accepted pointer-signed login proposes exactly one molecule"
        );
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_eq!(atoms[0]["isotope"], "U");
        assert_eq!(atoms[0]["token"], "USER");
        assert_eq!(atoms[0]["position"], POINTER);
        assert_eq!(
            atoms[0]["walletAddress"].as_str(),
            signer.address.as_deref()
        );
        assert_eq!(meta_value(&atoms[0], "walletPubkey"), signer.pubkey.clone());
        assert_eq!(atoms[1]["isotope"], "I");
        assert_eq!(atoms[1]["token"], "USER");
        assert_eq!(
            meta_value(&atoms[1], "previousPosition").as_deref(),
            Some(POINTER)
        );
        assert_ne!(
            atoms[1]["position"], POINTER,
            "the I-atom must register a fresh USER position"
        );
        let head_position = atoms[1]["position"].as_str().ok_or("I-atom position")?;
        assert_eq!(
            atoms[1]["walletAddress"].as_str(),
            user_wallet_at(&secret, head_position)?.address.as_deref()
        );

        let bound = token.get_wallet().ok_or("token is not bound to a wallet")?;
        assert_eq!(
            bound.token, "USER",
            "the token is bound to the pointer wallet"
        );
        assert_eq!(bound.address, signer.address);
        Ok(())
    }

    /// No pointer (genesis): a fresh-AUTH login, one molecule, whose I atom names a fresh
    /// position as the previous one.
    #[tokio::test]
    async fn profile_login_without_a_pointer_signs_with_a_fresh_auth_wallet() -> TestResult {
        let secret = generate_secret("phase-b-no-pointer-login");
        let mut stub = stub_validator(Value::Null, vec![true]).await?;
        let mut client = client_for(&stub);

        let token = client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        assert_queried_user_continu_id(&mut stub, &secret, true);
        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1, "exactly one molecule");
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_eq!(atoms[0]["isotope"], "U");
        assert_eq!(atoms[0]["token"], "AUTH", "signed by a fresh AUTH wallet");
        let previous = meta_value(atom_with_isotope(atoms, "I")?, "previousPosition")
            .ok_or("I atom has no previousPosition")?;
        assert_eq!(previous.len(), 64, "a fresh position");
        assert_eq!(token.get_wallet().map(|w| w.token.as_str()), Some("AUTH"));
        Ok(())
    }

    /// A well-formed USER head that this secret does not derive refuses the login: no molecule is
    /// built or sent, and there is no AUTH fallback, whichever OTS version the client prefers.
    #[tokio::test]
    async fn profile_login_refuses_a_pointer_the_secret_does_not_derive() -> TestResult {
        let secret = generate_secret("phase-b-foreign-pointer");
        let head = continu_id_head(&secret, "USER", Some("f".repeat(64)));
        let mut stub = stub_validator(head, vec![true, true]).await?;
        for mut client in [client_for(&stub), v1_client_for(&stub)] {
            let login = client
                .request_profile_auth_token(&secret, Some(false))
                .await;
            assert!(
                matches!(login, Err(KnishIOError::WalletCredential)),
                "{login:?}"
            );
            assert!(client.get_remainder_wallet().is_none(), "nothing is built");
            assert!(client.get_auth_token().is_none());
        }
        assert!(stub.proposals().is_empty(), "nothing is sent");
        Ok(())
    }

    /// A rejected pointer-signed login falls back to the AUTH login exactly once, so a login
    /// sends at most two authorization molecules.
    #[tokio::test]
    async fn rejected_pointer_login_falls_back_once_to_a_fresh_auth_wallet() -> TestResult {
        let secret = generate_secret("phase-b-fallback-login");
        let signer = user_wallet_at(&secret, POINTER)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![false, true],
        )
        .await?;
        let mut client = client_for(&stub);

        let token = client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 2, "pointer attempt + one AUTH fallback");
        assert_eq!(proposals[0]["atoms"][0]["token"], "USER");
        assert_eq!(proposals[0]["atoms"][0]["position"], POINTER);
        assert_eq!(proposals[1]["atoms"][0]["token"], "AUTH");
        assert_ne!(proposals[1]["atoms"][0]["position"], POINTER);
        assert_eq!(token.get_wallet().map(|w| w.token.as_str()), Some("AUTH"));
        Ok(())
    }

    /// When the AUTH fallback is rejected too, the login fails with today's rejection error and
    /// no third molecule is sent.
    #[tokio::test]
    async fn rejected_fallback_raises_the_authorization_rejection() -> TestResult {
        let secret = generate_secret("phase-b-double-rejection");
        let signer = user_wallet_at(&secret, POINTER)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![false, false],
        )
        .await?;
        let mut client = client_for(&stub);

        let result = client
            .request_profile_auth_token(&secret, Some(false))
            .await;

        assert!(
            matches!(&result, Err(e) if e.to_string().contains("Authorization attempt rejected by ledger. Reason: stub rejection")),
            "expected the ledger rejection, got {result:?}"
        );
        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 2, "no second pointer attempt, no retry");
        assert_eq!(proposals[0]["atoms"][0]["token"], "USER");
        assert_eq!(proposals[1]["atoms"][0]["token"], "AUTH");
        assert!(client.get_auth_token().is_none());
        Ok(())
    }

    // ── Pre-submit check (contract 9.7) and claim batch-id resolution ────────────────────────

    use crate::error::KnishIOError;
    use crate::molecule::{Molecule, DROP_CONTINUID_ATOM};
    use crate::types::MetaItem;

    /// A molecule signed by the USER wallet at POINTER, with a fresh USER remainder.
    fn user_molecule(secret: &str) -> crate::error::Result<Molecule> {
        let source = user_wallet_at(secret, POINTER)?;
        let mut molecule = Molecule::new();
        molecule.remainder_wallet = Some(source.create_remainder(secret)?);
        molecule.secret = Some(secret.to_string());
        molecule.bundle = Some(generate_bundle_hash(secret));
        molecule.source_wallet = Some(source);
        Ok(molecule)
    }

    /// While alive, the builders add no ContinuID atom (a stubbed broken builder).
    struct BrokenContinuIdBuilder;

    impl BrokenContinuIdBuilder {
        fn install() -> Self {
            DROP_CONTINUID_ATOM.with(|drop| drop.set(true));
            BrokenContinuIdBuilder
        }
    }

    impl Drop for BrokenContinuIdBuilder {
        fn drop(&mut self) {
            DROP_CONTINUID_ATOM.with(|drop| drop.set(false));
        }
    }

    /// A high-level operation whose built molecule fails the SDK's own check (a USER-signed claim
    /// without its I atom) is refused with AtomsMissing, and no request reaches the ledger. It was
    /// not signed either.
    #[tokio::test]
    async fn operation_whose_molecule_fails_the_check_sends_nothing() -> TestResult {
        let secret = generate_secret("phase-b-presubmit-refused");
        let mut stub = stub_validator(Value::Null, vec![true]).await?;
        let mut client = client_for(&stub);
        client.set_secret(secret.as_str());
        let molecule = user_molecule(&secret)?;

        let result = {
            let _broken = BrokenContinuIdBuilder::install();
            client
                .claim_shadow_wallet("PBTOK", Some("batch-1"), Some(molecule))
                .await
        };

        assert!(
            matches!(&result, Err(KnishIOError::AtomsMissing)),
            "expected AtomsMissing, got {:?}",
            result.as_ref().err()
        );
        assert!(
            stub.requests().is_empty(),
            "a refused molecule must not be sent: {:?}",
            stub.requests()
        );
        assert!(client.unresolved_molecules().is_empty());
        Ok(())
    }

    /// The raw propose path is not checked: a USER-signed M-only molecule (which the SDK's check
    /// refuses) is sent exactly as built, so negative tests can reach the validator.
    #[tokio::test]
    async fn raw_propose_sends_a_user_signed_m_only_molecule_unchanged() -> TestResult {
        let secret = generate_secret("phase-b-presubmit-raw");
        let mut stub = stub_validator(Value::Null, vec![true]).await?;
        let mut client = client_for(&stub);
        let mut molecule = user_molecule(&secret)?;
        {
            let _broken = BrokenContinuIdBuilder::install();
            molecule.init_meta(
                vec![MetaItem::new("appRole", "admin")],
                "walletBundle",
                &generate_bundle_hash(&secret),
                None,
            )?;
        }
        molecule.sign(None, false, true)?;
        assert!(
            matches!(molecule.check(None), Err(KnishIOError::AtomsMissing)),
            "precondition: the SDK's check refuses it"
        );
        let expected = molecule.to_json(crate::types::MoleculeJsonOptions::default())?;

        client.propose_molecule(molecule).await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1, "the raw path sends the molecule");
        assert_eq!(proposals[0], expected, "the raw path sends it unchanged");
        assert_eq!(
            proposals[0]["atoms"].as_array().map(Vec::len),
            Some(1),
            "M only, no I atom"
        );
        Ok(())
    }

    fn listed_wallet(
        secret: &str,
        address: Option<&str>,
        position: Option<&str>,
        batch_id: &str,
    ) -> Value {
        json!({
            "address": address,
            "bundleHash": generate_bundle_hash(secret),
            "tokenSlug": "PBTOK",
            "batchId": batch_id,
            "position": position,
            "amount": "10",
            "characters": "BASE64",
            "pubkey": null,
            "createdAt": "1700000000000",
            "tokenUnits": [],
        })
    }

    /// claim_shadow_wallet without a batch id claims the first SHADOW wallet of the token, skipping
    /// a regular wallet listed before it; with no shadow wallet it fails with WalletShadow and
    /// proposes nothing.
    #[tokio::test]
    async fn claim_without_batch_id_claims_the_first_shadow_wallet() -> TestResult {
        let secret = generate_secret("phase-b-claim-resolve");
        let signer = user_wallet_at(&secret, POINTER)?;
        let regular = listed_wallet(
            &secret,
            Some(&"a".repeat(64)),
            Some(&"b".repeat(64)),
            "regular-batch",
        );
        let shadow = listed_wallet(&secret, None, None, "shadow-batch");

        let mut stub = stub_validator_with_wallets(
            continu_id_head(&secret, "USER", signer.address.clone()),
            json!([regular.clone(), shadow]),
            vec![true],
        )
        .await?;
        let mut client = client_for(&stub);
        client.set_secret(secret.as_str());

        client.claim_shadow_wallet("PBTOK", None, None).await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1, "one claim molecule");
        let claim = &proposals[0]["atoms"][0];
        assert_eq!(claim["isotope"], "C");
        assert_eq!(
            claim["batchId"], "shadow-batch",
            "the shadow wallet's batch id, not the regular one's"
        );
        assert_eq!(
            meta_value(claim, "walletBatchId").as_deref(),
            Some("shadow-batch")
        );

        let mut stub = stub_validator_with_wallets(
            continu_id_head(&secret, "USER", signer.address.clone()),
            json!([regular]),
            vec![true],
        )
        .await?;
        let mut client = client_for(&stub);
        client.set_secret(secret.as_str());

        let result = client.claim_shadow_wallet("PBTOK", None, None).await;

        assert!(
            matches!(&result, Err(KnishIOError::WalletShadow)),
            "got {:?}",
            result.as_ref().err()
        );
        assert!(
            stub.proposals().is_empty(),
            "no claim is proposed without a shadow wallet"
        );
        Ok(())
    }

    /// The default remainder of `create_molecule` keeps the source wallet's OTS version.
    #[tokio::test]
    async fn create_molecule_remainder_keeps_the_source_wallet_ots_version() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-v2-remainder");
        let mut stub = stub_validator(Value::Null, vec![]).await?;
        let mut client = client_for(&stub);
        let source = Wallet::new_with_ots_version(
            Some(&secret),
            None,
            Some("USER"),
            None,
            Some(POINTER),
            None,
            None,
            None,
            OtsVersion::V2,
        )?;
        let molecule = client
            .create_molecule(Some(secret.clone()), None, Some(source), None)
            .await?;
        let remainder = molecule
            .remainder_wallet
            .as_ref()
            .ok_or("remainder wallet")?;
        assert_eq!(remainder.ots_version, OtsVersion::V2);
        assert_eq!(
            client
                .remainder_wallet
                .as_ref()
                .ok_or("client remainder")?
                .ots_version,
            OtsVersion::V2
        );
        assert!(
            stub.requests().is_empty(),
            "an explicit source wallet must not query the ledger"
        );
        Ok(())
    }

    fn v2_client(stub: &StubValidator) -> KnishIOClient {
        let mut client = client_for(stub);
        client.set_ots_version(crate::wallet::OtsVersion::V2);
        client
    }

    fn wallet_at(
        secret: &str,
        token: &str,
        position: &str,
        version: crate::wallet::OtsVersion,
    ) -> crate::error::Result<Wallet> {
        Wallet::new_with_ots_version(
            Some(secret),
            None,
            Some(token),
            None,
            Some(position),
            None,
            None,
            None,
            version,
        )
    }

    #[tokio::test]
    async fn ots_version_defaults_to_v2_and_is_settable() -> TestResult {
        use crate::wallet::OtsVersion;
        let stub = stub_validator(Value::Null, vec![]).await?;
        let mut client = client_for(&stub);
        assert_eq!(client.ots_version(), OtsVersion::V2);
        client.set_ots_version(OtsVersion::V1);
        assert_eq!(client.ots_version(), OtsVersion::V1);
        assert_eq!(client.clone().ots_version(), OtsVersion::V1);
        Ok(())
    }

    /// A v2 client keys the no-ContinuID source wallet at v2.
    #[tokio::test]
    async fn a_v2_client_keys_the_fallback_source_wallet_at_v2() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-v2-client-fallback");
        let stub = stub_validator(Value::Null, vec![]).await?;
        let mut client = v2_client(&stub);
        client.set_secret(secret.as_str());
        let source = client.get_source_wallet().await?;
        assert_eq!(source.ots_version, OtsVersion::V2);
        assert_eq!(source.key.as_deref().map(str::len), Some(8192));
        let position = source.position.as_deref().ok_or("position")?;
        assert_eq!(
            source.address,
            wallet_at(&secret, "USER", position, OtsVersion::V2)?.address
        );
        Ok(())
    }

    /// A v2 client signs a first login with a v2 AUTH wallet and binds the session to it.
    #[tokio::test]
    async fn a_v2_client_signs_a_first_login_with_a_v2_auth_wallet() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-v2-client-auth");
        let mut stub = stub_validator(Value::Null, vec![true]).await?;
        let mut client = v2_client(&stub);
        let token = client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        let bound = token.get_wallet().ok_or("token is not bound to a wallet")?;
        assert_eq!(bound.token, "AUTH");
        assert_eq!(bound.ots_version, OtsVersion::V2);
        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        let position = atoms[0]["position"].as_str().ok_or("position")?;
        assert_eq!(
            atoms[0]["walletAddress"].as_str(),
            wallet_at(&secret, "AUTH", position, OtsVersion::V2)?
                .address
                .as_deref()
        );
        Ok(())
    }

    /// A v1 client signs from a ContinuID head that the secret derives at v2, at v2.
    #[tokio::test]
    async fn a_v1_client_binds_a_v2_continuid_head_to_v2() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-v2-detect-head");
        let head = wallet_at(&secret, "USER", POINTER, OtsVersion::V2)?;
        let stub = stub_validator(
            continu_id_head(&secret, "USER", head.address.clone()),
            vec![],
        )
        .await?;
        let mut client = v1_client_for(&stub);
        client.set_secret(secret.as_str());

        let source = client.get_source_wallet().await?;
        assert_eq!(source.ots_version, OtsVersion::V2);
        assert_eq!(source.key, head.key);
        assert_eq!(source.address, head.address);
        Ok(())
    }

    /// A ContinuID head that neither OTS version derives from the secret is refused.
    #[tokio::test]
    async fn an_underivable_continuid_head_is_refused() -> TestResult {
        let secret = generate_secret("ots-v2-detect-foreign");
        let stub = stub_validator(
            continu_id_head(&secret, "USER", Some("f".repeat(64))),
            vec![],
        )
        .await?;
        let mut client = client_for(&stub);
        client.set_secret(secret.as_str());
        let err = client
            .get_source_wallet()
            .await
            .err()
            .ok_or("an underivable head must be refused")?;
        assert!(matches!(err, KnishIOError::WalletCredential), "{err}");
        Ok(())
    }

    /// A ledger wallet re-derived for signing takes the version that derives its address.
    #[tokio::test]
    async fn own_wallet_at_binds_the_detected_version() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-v2-own-wallet");
        let stub = stub_validator(Value::Null, vec![]).await?;
        let mut client = client_for(&stub);
        client.set_secret(secret.as_str());
        let registered = wallet_at(&secret, "OTSV2", POINTER, OtsVersion::V2)?;
        let mut queried = Wallet::create(
            None,
            registered.bundle.as_deref(),
            "OTSV2",
            Some(POINTER),
            None,
            None,
        )?;
        queried.address = registered.address.clone();

        let own = client.own_wallet_at(&secret, &queried)?;
        assert_eq!(own.ots_version, OtsVersion::V2);
        assert_eq!(own.address, registered.address);
        assert_eq!(own.key, registered.key);

        queried.address = Some("f".repeat(64));
        assert!(matches!(
            client.own_wallet_at(&secret, &queried),
            Err(KnishIOError::WalletCredential)
        ));
        Ok(())
    }

    /// A v1 client logs in from a v2 ContinuID pointer at v2, and its remainder stays v2.
    #[tokio::test]
    async fn a_v1_client_signs_a_login_from_a_v2_pointer() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-v2-detect-pointer");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V2)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = v1_client_for(&stub);

        let token = client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        let bound = token.get_wallet().ok_or("token is not bound to a wallet")?;
        assert_eq!(bound.token, "USER");
        assert_eq!(bound.ots_version, OtsVersion::V2);
        assert_eq!(bound.address, signer.address);
        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_eq!(
            atoms[0]["walletAddress"].as_str(),
            signer.address.as_deref()
        );
        let remainder_position = atoms[1]["position"].as_str().ok_or("remainder position")?;
        assert_eq!(
            atoms[1]["walletAddress"].as_str(),
            wallet_at(&secret, "USER", remainder_position, OtsVersion::V2)?
                .address
                .as_deref()
        );
        Ok(())
    }

    /// The proposed atom with `isotope`, never found by index.
    fn atom_with_isotope<'a>(
        atoms: &'a [Value],
        isotope: &str,
    ) -> std::result::Result<&'a Value, Box<dyn Error>> {
        Ok(atoms
            .iter()
            .find(|atom| atom["isotope"] == isotope)
            .ok_or(format!("no {isotope} atom"))?)
    }

    /// Asserts the signer atom is `signer_address` and the I-atom registers a USER head derived at
    /// `head_version` at its own position.
    fn assert_signer_and_head(
        atoms: &[Value],
        secret: &str,
        signer_address: Option<&str>,
        head_version: crate::wallet::OtsVersion,
    ) -> TestResult {
        assert_eq!(
            atoms[0]["walletAddress"].as_str(),
            signer_address,
            "the signer atom stays on the ledger head"
        );
        let head = atom_with_isotope(atoms, "I")?;
        let position = head["position"].as_str().ok_or("I-atom position")?;
        assert_ne!(position, POINTER);
        assert_eq!(
            head["walletAddress"].as_str(),
            wallet_at(secret, "USER", position, head_version)?
                .address
                .as_deref()
        );
        Ok(())
    }

    /// A v2 client signing in from a v1 ContinuID pointer registers a v2 head.
    #[tokio::test]
    async fn a_v2_client_signing_in_from_a_v1_pointer_registers_a_v2_head() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-login");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V1)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = v2_client(&stub);

        let token = client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_signer_and_head(atoms, &secret, signer.address.as_deref(), OtsVersion::V2)?;
        assert_eq!(
            token
                .get_wallet()
                .ok_or("token is not bound to a wallet")?
                .ots_version,
            OtsVersion::V1
        );
        Ok(())
    }

    /// A v2 client signing from a v1 ContinuID head registers a v2 head.
    #[tokio::test]
    async fn a_v2_client_signing_from_a_v1_head_registers_a_v2_head() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-meta");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V1)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = v2_client(&stub);
        client.set_secret(secret.as_str());

        client
            .create_meta("ots", "migrate", vec![MetaItem::new("k", "v")], None)
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_eq!(atoms[0]["isotope"], "M");
        assert_signer_and_head(atoms, &secret, signer.address.as_deref(), OtsVersion::V2)
    }

    /// A v1 client signing from a v2 ContinuID head keeps a v2 head.
    #[tokio::test]
    async fn a_v1_client_signing_from_a_v2_head_keeps_a_v2_head() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-keep");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V2)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = v1_client_for(&stub);
        client.set_secret(secret.as_str());

        client
            .create_meta("ots", "keep", vec![MetaItem::new("k", "v")], None)
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_signer_and_head(atoms, &secret, signer.address.as_deref(), OtsVersion::V2)
    }

    /// A client at the default SDK version signs unversioned atoms, as the other SDKs do.
    #[tokio::test]
    async fn create_meta_signs_unversioned_atoms_by_default() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("atom-version-default");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V1)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = client_for(&stub);
        client.set_secret(secret.as_str());

        client
            .create_meta("parity", "default", vec![MetaItem::new("k", "v")], None)
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert!(!atoms.is_empty());
        for atom in atoms {
            assert_eq!(
                atom["version"],
                Value::Null,
                "atom {} is versioned",
                atom["isotope"]
            );
        }
        Ok(())
    }

    /// A client at SDK version 4 signs every atom with version "4".
    #[tokio::test]
    async fn create_meta_signs_version_4_atoms_when_the_client_uses_sdk_version_4() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("atom-version-4");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V1)?;
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true],
        )
        .await?;
        let mut client = KnishIOClient::new(
            stub.url.as_str(),
            Some("public".to_string()),
            None,
            None,
            Some(4),
            Some(false),
        );
        client.set_secret(secret.as_str());

        client
            .create_meta("parity", "v4", vec![MetaItem::new("k", "v")], None)
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1);
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert!(!atoms.is_empty());
        for atom in atoms {
            assert_eq!(atom["version"], "4", "atom {}", atom["isotope"]);
        }
        Ok(())
    }

    /// Asserts the last proposal is signed by the ledger's v1 USER head and registers a v1 head.
    fn assert_last_proposal_signed_from_head(
        stub: &mut StubValidator,
        secret: &str,
        signer_address: Option<&str>,
        proposals: usize,
    ) -> TestResult {
        let sent = stub.proposals();
        assert_eq!(sent.len(), proposals);
        let atoms = sent[proposals - 1]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert!(
            atoms[0]["otsFragment"]
                .as_str()
                .is_some_and(|f| !f.is_empty()),
            "the molecule is signed"
        );
        assert_signer_and_head(atoms, secret, signer_address, crate::wallet::OtsVersion::V1)
    }

    /// A v1 client holding a secret, a stub whose ContinuID head is that secret's v1 USER wallet,
    /// and the head's address.
    async fn signed_op_fixture(
        label: &str,
        verdicts: Vec<bool>,
    ) -> std::result::Result<(StubValidator, KnishIOClient, String, Option<String>), Box<dyn Error>>
    {
        let secret = generate_secret(label);
        let signer = wallet_at(&secret, "USER", POINTER, crate::wallet::OtsVersion::V1)?;
        let stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            verdicts,
        )
        .await?;
        let mut client = v1_client_for(&stub);
        client.set_secret(secret.as_str());
        Ok((stub, client, secret, signer.address))
    }

    #[tokio::test]
    async fn create_wallet_signs_from_the_continuid_head() -> TestResult {
        let (mut stub, mut client, secret, signer) =
            signed_op_fixture("signed-create-wallet", vec![true]).await?;
        client.create_wallet("TKN").await?;
        assert_last_proposal_signed_from_head(&mut stub, &secret, signer.as_deref(), 1)
    }

    #[tokio::test]
    async fn create_identifier_signs_from_the_continuid_head() -> TestResult {
        let (mut stub, mut client, secret, signer) =
            signed_op_fixture("signed-create-identifier", vec![true]).await?;
        client
            .create_identifier("email", "user@example.com", "1234")
            .await?;
        assert_last_proposal_signed_from_head(&mut stub, &secret, signer.as_deref(), 1)
    }

    #[tokio::test]
    async fn create_rule_signs_from_the_continuid_head() -> TestResult {
        let (mut stub, mut client, secret, signer) =
            signed_op_fixture("signed-create-rule", vec![true]).await?;
        let rule = json!({
            "condition": [{ "key": "status", "value": "active", "comparison": "==" }],
            "callback": [{ "action": "reject" }],
        });
        client
            .create_rule("ots", "rule", vec![rule.into()], None)
            .await?;
        assert_last_proposal_signed_from_head(&mut stub, &secret, signer.as_deref(), 1)
    }

    /// The token query (answered from the verdict queue) and the request.
    #[tokio::test]
    async fn request_tokens_signs_from_the_continuid_head() -> TestResult {
        let (mut stub, mut client, secret, signer) =
            signed_op_fixture("signed-request-tokens", vec![true, true]).await?;
        // The stub's head never moves, so a login would use up the only position
        client.set_auth_token(crate::auth::AuthToken::create(
            "stub-jwt".to_string(),
            Some(4_102_444_800),
            Some(false),
            None,
            wallet_at(&secret, "USER", POINTER, crate::wallet::OtsVersion::V1)?,
        ));
        client
            .request_tokens("TKN", None, Some(10.0), vec![], vec![], None)
            .await?;
        assert_last_proposal_signed_from_head(&mut stub, &secret, signer.as_deref(), 1)
    }

    /// `create_remainder_with_min_ots_version` takes the higher of the wallet's OTS version and
    /// the floor; `create_remainder` keeps the wallet's.
    #[test]
    fn create_remainder_takes_the_higher_ots_version() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-remainder");
        let v1 = wallet_at(&secret, "TKN", POINTER, OtsVersion::V1)?;
        let v2 = wallet_at(&secret, "TKN", POINTER, OtsVersion::V2)?;
        assert_eq!(v1.create_remainder(&secret)?.ots_version, OtsVersion::V1);
        assert_eq!(
            v1.create_remainder_with_min_ots_version(&secret, OtsVersion::V2)?
                .ots_version,
            OtsVersion::V2
        );
        assert_eq!(
            v2.create_remainder_with_min_ots_version(&secret, OtsVersion::V1)?
                .ots_version,
            OtsVersion::V2
        );
        assert_eq!(v2.create_remainder(&secret)?.ots_version, OtsVersion::V2);
        assert_eq!(OtsVersion::V1.at_least(OtsVersion::V1), OtsVersion::V1);
        assert_eq!(OtsVersion::V1.at_least(OtsVersion::V2), OtsVersion::V2);
        assert_eq!(OtsVersion::V2.at_least(OtsVersion::V1), OtsVersion::V2);
        Ok(())
    }

    /// A molecule creates its signer wallets at the higher of the signing version and
    /// `min_ots_version`.
    #[test]
    fn a_molecule_creates_signer_wallets_at_the_successor_ots_version() -> TestResult {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-molecule");
        let mut source = wallet_at(&secret, "TKN", POINTER, OtsVersion::V1)?;
        source.balance = "10".to_string();
        let mut molecule = Molecule::with_params_and_min_ots_version(
            Some(secret.clone()),
            None,
            Some(source.clone()),
            None,
            None,
            None,
            OtsVersion::V2,
        );
        assert_eq!(molecule.signing_ots_version(), OtsVersion::V1);
        assert_eq!(molecule.successor_ots_version(), OtsVersion::V2);
        assert_eq!(
            molecule
                .remainder_wallet
                .as_ref()
                .ok_or("remainder wallet")?
                .ots_version,
            OtsVersion::V2
        );

        molecule.init_deposit_buffer(4.0, HashMap::new())?;
        let buffer = molecule
            .atoms
            .iter()
            .find(|atom| atom.isotope == crate::types::Isotope::B)
            .ok_or("no buffer atom")?;
        assert_eq!(
            Some(buffer.wallet_address.as_str()),
            wallet_at(&secret, "TKN", &buffer.position, OtsVersion::V2)?
                .address
                .as_deref()
        );

        molecule.add_continuid_atom()?;
        let remainder = molecule
            .remainder_wallet
            .as_ref()
            .ok_or("remainder wallet")?;
        assert_eq!(remainder.token, "USER");
        assert_eq!(remainder.ots_version, OtsVersion::V2);

        let default =
            Molecule::with_params(Some(secret.clone()), None, Some(source), None, None, None);
        assert_eq!(default.successor_ots_version(), OtsVersion::V1);
        assert_eq!(
            default
                .remainder_wallet
                .as_ref()
                .ok_or("remainder wallet")?
                .ots_version,
            OtsVersion::V1
        );
        Ok(())
    }

    /// A v2 client transferring from a v1 token wallet creates a v2 remainder.
    #[tokio::test]
    async fn a_v2_client_transferring_from_a_v1_token_wallet_creates_a_v2_remainder() -> TestResult
    {
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-transfer");
        let signer = wallet_at(&secret, "USER", POINTER, OtsVersion::V1)?;
        let token_position = "d".repeat(64);
        let mut token_wallet = wallet_at(&secret, "TKN", &token_position, OtsVersion::V1)?;
        token_wallet.balance = "100".to_string();
        let mut stub = stub_validator(
            continu_id_head(&secret, "USER", signer.address.clone()),
            vec![true, true],
        )
        .await?;
        let mut client = v2_client(&stub);
        client
            .request_profile_auth_token(&secret, Some(false))
            .await?;

        let recipient = generate_bundle_hash(&generate_secret("ots-migration-recipient"));
        client
            .transfer_token(
                &recipient,
                "TKN",
                Some(10.0),
                vec![],
                None,
                Some(token_wallet.clone()),
            )
            .await?;

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 2, "login + transfer");
        let atoms = proposals[1]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_eq!(
            atoms[0]["walletAddress"].as_str(),
            token_wallet.address.as_deref()
        );
        let remainder = atoms
            .iter()
            .skip(1)
            .find(|atom| {
                atom["isotope"] == "V"
                    && atom["token"] == "TKN"
                    && atom["position"].as_str().is_some_and(|p| !p.is_empty())
            })
            .ok_or("no remainder atom")?;
        let position = remainder["position"].as_str().ok_or("remainder position")?;
        assert_ne!(position, token_position);
        assert_eq!(
            remainder["walletAddress"].as_str(),
            wallet_at(&secret, "TKN", position, OtsVersion::V2)?
                .address
                .as_deref()
        );
        Ok(())
    }

    /// A ledger wallet rebuilt with the secret is keyed at the version its address was derived
    /// at, and is keyless when neither version derives it.
    #[test]
    fn a_ledger_wallet_rebuilt_with_the_secret_takes_the_detected_ots_version() -> TestResult {
        use crate::response::ResponseWalletList;
        use crate::wallet::OtsVersion;
        let secret = generate_secret("ots-migration-rebuild");
        let registered = wallet_at(&secret, "TKN", POINTER, OtsVersion::V2)?;
        let data = |address: &str| {
            json!({
                "address": address,
                "bundleHash": generate_bundle_hash(&secret),
                "tokenSlug": "TKN",
                "position": POINTER,
                "batchId": null,
                "characters": null,
                "pubkey": null,
                "amount": "5",
                "tokenUnits": [],
                "tradeRates": [],
                "createdAt": "0",
            })
        };
        let address = registered.address.clone().ok_or("address")?;

        let rebuilt = ResponseWalletList::wallet_from_data(&data(&address), Some(&secret))
            .ok_or("rebuilt wallet")?;
        assert_eq!(rebuilt.ots_version, OtsVersion::V2);
        assert_eq!(rebuilt.address, registered.address);
        assert_eq!(rebuilt.key, registered.key);
        assert_eq!(rebuilt.pubkey, registered.pubkey);

        let unrelated = "f".repeat(64);
        let keyless = ResponseWalletList::wallet_from_data(&data(&unrelated), Some(&secret))
            .ok_or("keyless wallet")?;
        assert!(keyless.key.is_none());
        assert_eq!(keyless.address.as_deref(), Some(unrelated.as_str()));
        assert_eq!(keyless.position.as_deref(), Some(POINTER));
        Ok(())
    }

    // ── Client operations build through create_molecule and submit through execute_query ──────

    const OPS_CELL: &str = "cell-ops";

    /// A v1 client at server SDK version 4 with cell slug `OPS_CELL` and a current auth token (so
    /// no login is proposed), and a stub whose ContinuID head is the secret's v1 USER wallet.
    async fn ops_fixture(
        secret: &str,
        verdicts: usize,
    ) -> std::result::Result<(StubValidator, KnishIOClient), Box<dyn Error>> {
        use crate::wallet::OtsVersion;
        let signer = wallet_at(secret, "USER", POINTER, OtsVersion::V1)?;
        let stub = stub_validator(
            continu_id_head(secret, "USER", signer.address.clone()),
            vec![true; verdicts],
        )
        .await?;
        let mut client = KnishIOClient::new(
            stub.url.as_str(),
            Some(OPS_CELL.to_string()),
            None,
            None,
            Some(4),
            Some(false),
        );
        client.set_ots_version(crate::wallet::OtsVersion::V1);
        client.set_auth_token(crate::auth::AuthToken::create(
            "stub-jwt".to_string(),
            Some(4_102_444_800),
            Some(false),
            None,
            signer,
        ));
        Ok((stub, client))
    }

    /// The secret's v1 wallet of `token` at `position`, holding `balance`.
    fn funded_wallet(
        secret: &str,
        token: &str,
        position: &str,
        balance: &str,
    ) -> crate::error::Result<Wallet> {
        let mut wallet = wallet_at(secret, token, position, crate::wallet::OtsVersion::V1)?;
        wallet.balance = balance.to_string();
        Ok(wallet)
    }

    /// What is wrong with the molecule `name` proposed as proposal number `sent`: it must carry
    /// the client's cell slug and version "4", and be signed with a compressed OTS fragment.
    fn ops_molecule_defects(stub: &mut StubValidator, sent: usize, name: &str) -> Vec<String> {
        let proposals = stub.proposals();
        if proposals.len() != sent {
            return vec![format!(
                "{name}: {} proposals sent, expected {sent}",
                proposals.len()
            )];
        }
        let molecule = &proposals[sent - 1];
        let mut defects = Vec::new();
        if molecule["cellSlug"] != OPS_CELL {
            defects.push(format!("{name}: cellSlug {}", molecule["cellSlug"]));
        }
        if molecule["version"] != "4" {
            defects.push(format!("{name}: version {}", molecule["version"]));
        }
        let fragment = molecule["atoms"][0]["otsFragment"].as_str().unwrap_or("");
        if fragment.is_empty() || fragment.chars().all(|c| c.is_ascii_hexdigit()) {
            defects.push(format!(
                "{name}: OTS fragment is not compressed ({} chars)",
                fragment.len()
            ));
        }
        defects
    }

    /// Every molecule-building operation carries the client's cell slug and version "4" and signs
    /// compressed, as JS `createMolecule` + `sign({})` do.
    #[tokio::test]
    async fn client_operations_carry_cell_slug_version_and_compressed_signatures() -> TestResult {
        use crate::token_unit::TokenUnit;
        let recipient = generate_bundle_hash(&generate_secret("client-ops-recipient"));
        let mut defects = Vec::new();

        // The stub's head never moves and a key signs once: every operation is one identity's only
        macro_rules! operate {
            ($name:literal, |$client:ident, $secret:ident| $call:expr) => {{
                let $secret = generate_secret(concat!("client-ops-", $name));
                let (mut stub, mut $client) = ops_fixture(&$secret, 4).await?;
                $client.set_secret($secret.as_str());
                match $call.await {
                    Ok(_) => defects.extend(ops_molecule_defects(&mut stub, 1, $name)),
                    Err(e) => defects.push(format!("{}: {e}", $name)),
                }
            }};
        }
        let token = |secret: &str| funded_wallet(secret, "TKN", &"d".repeat(64), "100");
        let stackable = |secret: &str| {
            let mut wallet = funded_wallet(secret, "STK", &"c".repeat(64), "3")?;
            wallet.batch_id = Some("b".repeat(64));
            wallet.token_units = ["u1", "u2", "u3"]
                .iter()
                .map(|id| TokenUnit::new(id.to_string(), id.to_string(), None))
                .collect();
            crate::error::Result::Ok(wallet)
        };

        operate!("create_token", |client, secret| client.create_token(
            "NEWTKN",
            Some(1000.0),
            vec![],
            None,
            vec![]
        ));
        operate!("transfer_token", |client, secret| client.transfer_token(
            &recipient,
            "TKN",
            Some(10.0),
            vec![],
            None,
            Some(token(&secret)?),
        ));
        let recipients = vec![super::TransferRecipient {
            bundle_hash: recipient.clone(),
            amount: Some(10.0),
            units: vec![],
            batch_id: None,
        }];
        operate!("transfer_tokens", |client, secret| client.transfer_tokens(
            "TKN",
            recipients,
            Some(token(&secret)?)
        ));
        operate!("burn_tokens", |client, secret| client.burn_tokens(
            "TKN",
            Some(5.0),
            vec![],
            Some(token(&secret)?)
        ));
        operate!("replenish_token", |client, secret| client.replenish_token(
            "STK",
            None,
            vec!["u4".to_string()],
            Some(stackable(&secret)?)
        ));
        operate!("fuse_token", |client, secret| client.fuse_token(
            &generate_bundle_hash(&secret),
            "STK",
            TokenUnit::new("n1".to_string(), "n1".to_string(), None),
            vec!["u1".to_string(), "u2".to_string()],
            Some(stackable(&secret)?),
        ));
        operate!("deposit_buffer_token", |client, secret| client
            .deposit_buffer_token(
                "TKN",
                5.0,
                HashMap::new(),
                Some(token(&secret)?)
            ));
        operate!("withdraw_buffer_token", |client, secret| client
            .withdraw_buffer_token("TKN", 5.0, Some(token(&secret)?)));
        operate!("create_policy", |client, secret| client.create_policy(
            "wallet",
            "policy-id",
            PolicyMap::new()
        ));
        operate!("request_profile_auth_token", |client, secret| client
            .request_profile_auth_token(&secret, Some(false)));

        assert!(defects.is_empty(), "{defects:#?}");
        Ok(())
    }

    /// With only a secret storage provider (no in-memory secret), a transfer reads the secret
    /// from the provider, succeeds, and leaves the client without a cleartext secret.
    #[tokio::test]
    async fn transfer_with_secret_storage_only_keeps_the_secret_out_of_the_client() -> TestResult {
        let secret = generate_secret("client-ops-storage-only");
        let bundle = generate_bundle_hash(&secret);
        let (mut stub, mut client) = ops_fixture(&secret, 4).await?;
        let storage = std::sync::Arc::new(crate::storage::MemorySecretStorageProvider::new());
        storage.store_secret_sync(&bundle, &secret, Default::default())?;
        client.set_secret_storage(storage, Some(bundle));
        let recipient = generate_bundle_hash(&generate_secret("client-ops-storage-recipient"));
        let token = funded_wallet(&secret, "TKN", &"d".repeat(64), "100")?;

        let result = client
            .transfer_token(&recipient, "TKN", Some(10.0), vec![], None, Some(token))
            .await;

        assert!(
            result.is_ok(),
            "transfer with secret storage only failed: {:?}",
            result.err()
        );
        assert_eq!(stub.proposals().len(), 1);
        assert!(
            client.secret.is_none(),
            "the secret read from storage was cached on the client"
        );
        Ok(())
    }

    /// After an accepted molecule the next one is signed by its USER remainder without a
    /// ContinuID query. After a rejected one the head is queried again, and while it has not
    /// moved nothing is signed: its key signed the rejected molecule.
    #[tokio::test]
    async fn an_accepted_molecule_relays_its_remainder_to_the_next() -> TestResult {
        let meta = || vec![MetaItem::new("k", "v")];
        let (mut stub, mut client, _secret, _signer) =
            signed_op_fixture("relay-remainder", vec![true, true]).await?;
        client.create_meta("relay", "one", meta(), None).await?;
        let remainder = client
            .remainder_wallet
            .clone()
            .ok_or("no remainder wallet")?;
        client.create_meta("relay", "two", meta(), None).await?;
        assert_eq!(stub.continu_id_queries().len(), 1);
        assert_eq!(
            stub.proposals()[1]["atoms"][0]["position"].as_str(),
            remainder.position.as_deref()
        );

        let (mut stub, mut client, _secret, _signer) =
            signed_op_fixture("relay-rejected", vec![false, true]).await?;
        client.create_meta("relay", "one", meta(), None).await?;
        let next = client.create_meta("relay", "two", meta(), None).await;
        assert!(matches!(next, Err(KnishIOError::UnknownOutcome(_))));
        assert_eq!(stub.continu_id_queries().len(), 2);
        assert_eq!(stub.proposals().len(), 1);
        Ok(())
    }

    /// `request_authorization` reads the secret from the storage provider when the client holds
    /// none (JS `retrieveSecret`), proposes one U molecule and keeps the secret out of the client.
    #[tokio::test]
    async fn request_authorization_with_secret_storage_only() -> TestResult {
        let secret = generate_secret("request-authorization-storage-only");
        let bundle = generate_bundle_hash(&secret);
        let mut stub = stub_validator(Value::Null, vec![true]).await?;
        let mut client = v1_client_for(&stub);
        let storage = std::sync::Arc::new(crate::storage::MemorySecretStorageProvider::new());
        storage.store_secret_sync(&bundle, &secret, Default::default())?;
        client.set_secret_storage(storage, Some(bundle));
        assert!(client.secret.is_none());

        let accepted = client.request_authorization(Vec::new()).await?;

        assert!(accepted);
        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1, "one authorization molecule");
        assert_eq!(proposals[0]["atoms"][0]["isotope"], "U");
        assert!(
            client.secret.is_none(),
            "the secret read from storage was cached on the client"
        );
        Ok(())
    }

    /// `request_authorization` builds its molecule with `create_molecule`, as the authorize step
    /// of JS `requestProfileAuthToken` does (`createMolecule({ secret, sourceWallet })`): the I
    /// atom's previousPosition is the bundle's ContinuID head, the molecule carries the cell
    /// slug, the USER remainder is kept, and the login is never relayed from.
    #[tokio::test]
    async fn request_authorization_builds_its_molecule_with_create_molecule() -> TestResult {
        let secret = generate_secret("request-authorization-create-molecule");
        let address = user_wallet_at(&secret, POINTER)?.address;
        let mut stub =
            stub_validator(continu_id_head(&secret, "USER", address), vec![true]).await?;
        let mut client = v1_client_for(&stub);
        client.set_secret(secret.clone());

        assert!(client.request_authorization(Vec::new()).await?);

        let proposals = stub.proposals();
        assert_eq!(proposals.len(), 1, "one authorization molecule");
        let atoms = proposals[0]["atoms"]
            .as_array()
            .ok_or("proposal has no atoms")?;
        assert_eq!(
            meta_value(atom_with_isotope(atoms, "I")?, "previousPosition").as_deref(),
            Some(POINTER)
        );
        assert_eq!(proposals[0]["cellSlug"], "public");
        assert_eq!(stub.continu_id_queries().len(), 1, "one ContinuID query");
        let identity = client.identity(client.get_bundle());
        assert!(
            crate::recovery::lock(&identity.state).head.is_none(),
            "the login is relayed from"
        );
        assert!(client.remainder_wallet.is_some(), "no USER remainder kept");
        Ok(())
    }

    /// An expired token does not start a second login while one is in process (JS
    /// `executeQuery` checks `$__authInProcess`): the query goes out alone.
    #[tokio::test]
    async fn an_expired_token_is_not_refreshed_while_auth_is_in_process() -> TestResult {
        let secret = generate_secret("expired-token-auth-in-process");
        let mut stub = stub_validator(Value::Null, vec![true, true, true]).await?;
        let mut client = v1_client_for(&stub);
        let wallet = Wallet::new(
            Some(&secret),
            None,
            Some("AUTH"),
            None,
            None,
            None,
            None,
            None,
        )?;
        client.set_auth_token(crate::auth::AuthToken::create(
            "stale-jwt".to_string(),
            Some(1),
            Some(false),
            None,
            wallet,
        ));
        let _auth = client.enter_auth();

        let _ = client
            .execute_query(&crate::query::balance::QueryBalance::new(), None)
            .await;

        let queries: Vec<String> = stub
            .requests()
            .iter()
            .map(|r| r["query"].as_str().unwrap_or("").to_string())
            .collect();
        assert_eq!(
            queries.len(),
            1,
            "only the Balance query is sent: {queries:#?}"
        );
        assert!(queries[0].contains("Balance"), "{queries:#?}");
        Ok(())
    }

    /// The guest and profile logins hold the in-process flag while they run and restore the
    /// caller's value afterwards (JS `requestGuestAuthToken` / `requestProfileAuthToken`).
    #[tokio::test]
    async fn logins_restore_the_auth_in_process_flag() -> TestResult {
        let secret = generate_secret("auth-in-process-restore");
        for in_process in [false, true] {
            let stub = stub_validator(Value::Null, vec![true]).await?;
            let mut client = client_for(&stub);
            let _auth = in_process.then(|| client.enter_auth());
            client
                .request_profile_auth_token(&secret, Some(false))
                .await?;
            assert_eq!(client.is_auth_in_progress(), in_process, "profile login");

            let stub = stub_validator(Value::Null, vec![true]).await?;
            let mut client = client_for(&stub);
            let _auth = in_process.then(|| client.enter_auth());
            let _ = client
                .request_guest_auth_token(Some("guest-cell"), Some(false))
                .await;
            assert_eq!(client.is_auth_in_progress(), in_process, "guest login");
        }
        Ok(())
    }

    /// `create_meta` signs the caller's metas in the caller's order (JS `initMeta` with a list).
    #[tokio::test]
    async fn create_meta_signs_the_metas_in_caller_order() -> TestResult {
        let (mut stub, mut client, _secret, _signer) =
            signed_op_fixture("create-meta-order", vec![true; 20]).await?;
        for round in 0..20 {
            let meta = vec![
                MetaItem::new("z", "1"),
                MetaItem::new("10", "2"),
                MetaItem::new("2", "3"),
                MetaItem::new("a", "4"),
            ];
            client
                .create_meta("probeType", "probe-1", meta, None)
                .await?;
            let proposals = stub.proposals();
            let keys: Vec<String> = proposals[round]["atoms"][0]["meta"]
                .as_array()
                .ok_or("M atom metas")?
                .iter()
                .map(|m| m["key"].as_str().unwrap_or("").to_string())
                .collect();
            assert_eq!(keys, ["z", "10", "2", "a"], "round {round}");
        }
        Ok(())
    }

    /// A pinned validator key is checked at sign-in, before anything from it is kept: the stub
    /// advertises no ML-KEM key, so the login fails and no token reaches client or transport.
    #[tokio::test]
    async fn profile_login_with_a_pinned_key_refuses_a_missing_key() -> TestResult {
        let secret = generate_secret("pinned-validator-key-login");
        let stub = stub_validator(Value::Null, vec![true]).await?;
        let mut client = client_for(&stub);
        client.set_validator_key_fingerprint(Some(
            "2580b8f4d43523776340a2895a99bcb943f42f6aa46ff7d35692ac7b2113aa8a".to_string(),
        ))?;

        let err = match client
            .request_profile_auth_token(&secret, Some(false))
            .await
        {
            Ok(token) => return Err(format!("login kept despite the pin: {token:?}").into()),
            Err(err) => err,
        };
        assert_eq!(
            err.to_string(),
            crate::error::KnishIOError::custom(
                "Validator sent no ML-KEM key; a fingerprint is pinned"
            )
            .to_string()
        );
        assert!(client.get_auth_token().is_none(), "no token is kept");
        assert!(
            client
                .client
                .as_ref()
                .ok_or("transport")?
                .get_auth_token()
                .is_none(),
            "no token reaches the transport"
        );
        Ok(())
    }
}
