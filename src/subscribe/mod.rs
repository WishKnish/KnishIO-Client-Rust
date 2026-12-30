//! Subscription system for real-time KnishIO events
//!
//! Every subscription of a client travels over one WebSocket (`graphql-transport-ws`) owned by its
//! [`GraphQLClient`]. The classes here hold the subscription documents of the validator's feeds
//! and hand each event's field object to a callback, as the JavaScript SDK does.

use crate::error::Result;
use crate::graphql::{create_subscription_request, GraphQLClient};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::sync::Arc;

pub use crate::graphql::SubscriptionHandle;

// Specific subscription implementations (matching JavaScript)
pub mod active_session_subscribe;
pub mod active_wallet_subscribe;
pub mod create_molecule_subscribe;
pub mod wallet_status_subscribe;

// Re-export subscription types
pub use active_session_subscribe::ActiveSessionSubscribe;
pub use active_wallet_subscribe::ActiveWalletSubscribe;
pub use create_molecule_subscribe::CreateMoleculeSubscribe;
pub use wallet_status_subscribe::WalletStatusSubscribe;

/// Base subscription trait matching JavaScript Subscribe class
#[async_trait]
pub trait Subscribe {
    /// Create new subscription instance (JavaScript constructor pattern)
    fn new(graphql_client: Arc<GraphQLClient>) -> Self;

    /// Get the GraphQL subscription query string
    fn get_subscription_query(&self) -> &'static str;

    /// Execute subscription with variables and closure (JavaScript execute() pattern)
    async fn execute(
        &self,
        variables: Value,
        closure: Box<dyn Fn(Value) + Send + Sync>,
    ) -> Result<SubscriptionHandle>;

    /// Compile variables for the subscription (JavaScript compiledVariables() pattern)
    fn compiled_variables(&self, variables: Option<Value>) -> Value {
        variables.unwrap_or_else(|| Value::Object(serde_json::Map::new()))
    }
}

/// Subscription event data matching JavaScript callback pattern
///
/// `data` is the subscribed field's object. When a subscription fails (the validator refused it,
/// or its socket was lost and could not be reopened) the last event carries
/// `{ "errors": [{ "message": … }] }` instead: see [`SubscriptionEvent::errors`].
#[derive(Debug, Clone)]
pub struct SubscriptionEvent {
    pub operation_name: String,
    pub data: Value,
}

impl SubscriptionEvent {
    pub fn new(operation_name: String, data: Value) -> Self {
        Self {
            operation_name,
            data,
        }
    }

    /// The errors of an event that reports a failure instead of data
    pub fn errors(&self) -> Option<&Vec<Value>> {
        self.data.get("errors")?.as_array()
    }
}

/// Subscription control for managing subscription lifecycle
#[derive(Debug, Clone)]
pub enum SubscriptionControl {
    Stop,
    Pause,
    Resume,
}

/// Subscription status matching JavaScript patterns
#[derive(Debug, Clone, PartialEq)]
pub enum SubscriptionStatus {
    Inactive,
    Active,
    Paused,
    Error,
}

/// The subscriptions of a [`GraphQLClient`] and its clones, which share one registry
#[derive(Clone)]
pub struct SubscriptionManager {
    graphql_client: Arc<GraphQLClient>,
}

impl SubscriptionManager {
    pub fn new(graphql_client: Arc<GraphQLClient>) -> Self {
        Self { graphql_client }
    }

    /// Create subscription request matching JavaScript createSubscribe() pattern
    pub fn create_subscribe_request(&self, query: &str, variables: Value) -> SubscribeRequest {
        SubscribeRequest {
            query: query.to_string(),
            variables,
            fetch_policy: "no-cache".to_string(),
        }
    }

    /// Subscribe, and call `closure` with the subscribed field's object of every event, or with
    /// `{ "errors": […] }` for an event that has errors and no data, such as the last one of a
    /// subscription that failed. Returns once the validator acknowledged the connection and the
    /// request left.
    ///
    /// # Errors
    ///
    /// No socket is configured, encryption is on without the plaintext opt-in, or the socket could
    /// not be opened.
    pub async fn subscribe<F>(
        &self,
        request: SubscribeRequest,
        closure: F,
    ) -> Result<SubscriptionHandle>
    where
        F: Fn(Value) + Send + Sync + 'static,
    {
        let request = create_subscription_request(request.query, Some(request.variables), None);
        self.graphql_client
            .subscribe(request, move |response| {
                let event = match response.data {
                    Some(Value::Object(fields)) => fields.into_iter().next().map(|(_, v)| v),
                    _ => None,
                };
                match (event.filter(|event| !event.is_null()), response.errors) {
                    (Some(event), _) => closure(event),
                    (None, Some(errors)) => closure(json!({ "errors": errors })),
                    (None, None) => {}
                }
            })
            .await
    }

    /// End the subscription with this id (a handle's `operation_name`)
    pub async fn unsubscribe(&self, operation_name: &str) {
        self.graphql_client.unsubscribe(operation_name);
    }

    /// End every subscription; the socket stays open
    pub async fn unsubscribe_all(&self) {
        self.graphql_client.unsubscribe_all();
    }

    /// Open the socket and wait for the validator's acknowledgement
    pub async fn connect(&self) -> Result<()> {
        self.graphql_client.connect_socket().await
    }

    /// End every subscription and close the socket
    pub async fn disconnect(&self) -> Result<()> {
        self.graphql_client.disconnect_socket().await;
        Ok(())
    }

    /// Whether the socket is open and acknowledged
    pub async fn is_connected(&self) -> bool {
        self.graphql_client.is_socket_connected()
    }

    /// Stop all subscriptions (JavaScript unsubscribeAll() pattern)
    pub async fn stop_all(&self) -> Result<()> {
        self.unsubscribe_all().await;
        Ok(())
    }

    /// Get active subscription count (JavaScript Map.size pattern)
    pub async fn active_count(&self) -> usize {
        self.graphql_client.subscription_ids().len()
    }

    /// List all subscription ids (JavaScript Map.keys() pattern)
    pub async fn list_subscriptions(&self) -> Vec<String> {
        self.graphql_client.subscription_ids()
    }

    /// Check if subscription exists by ID (JavaScript Map.has() pattern)
    pub async fn get_subscription(&self, id: &str) -> Option<String> {
        self.graphql_client
            .subscription_ids()
            .into_iter()
            .find(|active| active == id)
    }
}

/// Subscription request structure matching JavaScript pattern
#[derive(Debug, Clone)]
pub struct SubscribeRequest {
    pub query: String,
    pub variables: Value,
    pub fetch_policy: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_create_subscribe_request() {
        let client = Arc::new(GraphQLClient::new("ws://localhost:8080"));
        let manager = SubscriptionManager::new(client);

        let request =
            manager.create_subscribe_request("subscription { test }", json!({"bundle": "test123"}));

        assert_eq!(request.query, "subscription { test }");
        assert_eq!(request.fetch_policy, "no-cache");
    }
}
