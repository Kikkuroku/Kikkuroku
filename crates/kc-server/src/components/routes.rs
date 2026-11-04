use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use kc_model::{ProviderId, RealmContext};
use kc_storage::TenantTransaction;
use serde_json::Value;

/// An HTTP request to a component's routes; `path` is below `…/realms/{realm}/ext/{name}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The user and client of the request's valid access token of the realm.
    pub subject: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Why a component gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteFailure {
    /// Something it depends on is unavailable; a later request may pass.
    Unavailable(String),
    TimedOut(String),
    Failed(String),
}

impl fmt::Display for RouteFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(reason) | Self::TimedOut(reason) | Self::Failed(reason) => {
                f.write_str(reason)
            }
        }
    }
}

/// A component answering requests below `…/realms/{realm}/ext/{name}`.
#[async_trait]
pub trait RouteHandler: Send + Sync {
    async fn handle(
        &self,
        realm: RealmContext,
        request: RouteRequest,
    ) -> Result<RouteResponse, RouteFailure>;
}

/// The routes realms install themselves, found by name with the request's transaction.
#[async_trait]
pub trait RealmRoutes: Send + Sync {
    /// The routes `realm` runs as `name`; `None` when it installed none of that name, or a
    /// disabled one, or one that answers no requests.
    async fn routes(
        &self,
        tx: &dyn TenantTransaction,
        realm: RealmContext,
        name: &ProviderId,
    ) -> Result<Option<Arc<dyn RouteHandler>>, RouteFailure>;
}
