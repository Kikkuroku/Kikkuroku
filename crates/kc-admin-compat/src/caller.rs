//! What a Keycloak-style request says about its caller, for the native calls made for it.

use std::convert::Infallible;
use std::future::{Future, ready};
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::header::{AUTHORIZATION, HOST};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap};

/// The facts about a request that the native routes read from its extensions instead of its
/// headers (how it reached the server, its client's address). The server knows which those
/// are; a native call made without them is answered as a request of unknown origin.
pub trait Carried: Send + Sync {
    /// The extensions of a native call made for the request with the extensions `request`.
    fn carried(&self, request: &Extensions) -> Extensions;
}

/// The server's [`Carried`], on the requests of the Keycloak-style routes.
#[derive(Clone)]
pub(crate) struct Carrier(pub(crate) Arc<dyn Carried>);

/// The caller of a Keycloak-style request: its credentials and host, and what the server
/// established about its connection.
#[derive(Clone, Default)]
pub(crate) struct Caller {
    pub(crate) headers: HeaderMap,
    pub(crate) carried: Extensions,
}

impl Caller {
    pub(crate) fn of(parts: &Parts) -> Self {
        Self {
            headers: [AUTHORIZATION, HOST]
                .into_iter()
                .filter_map(|name| parts.headers.get(&name).map(|value| (name, value.clone())))
                .collect(),
            carried: parts
                .extensions
                .get::<Carrier>()
                .map(|Carrier(carried)| carried.carried(&parts.extensions))
                .unwrap_or_default(),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Caller {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        _: &S,
    ) -> impl Future<Output = Result<Self, Infallible>> + Send {
        ready(Ok(Self::of(parts)))
    }
}
