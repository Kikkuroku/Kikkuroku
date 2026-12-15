//! Admin requests whose body is read and worked on with no transaction held: the caller is
//! authorized in a transaction that is closed again, and authorized once more when the request
//! is opened for writing.

use std::future::Future;
use std::marker::PhantomData;

use axum::extract::{FromRequest, FromRequestParts, Request};
use axum::http::request::Parts;

use kc_openapi::Guard;

use crate::error::AdminError;
use crate::request::{AdminRequest, TenantRequest};
use crate::state::AdminState;

/// An authorized request holding a transaction that can be ended without a change.
pub(crate) trait Held: FromRequestParts<AdminState, Rejection = AdminError> + Send {
    fn closed(self) -> impl Future<Output = Result<(), AdminError>> + Send;
}

impl<P> Held for AdminRequest<P>
where
    Self: FromRequestParts<AdminState, Rejection = AdminError>,
    P: Send,
{
    fn closed(self) -> impl Future<Output = Result<(), AdminError>> + Send {
        self.close()
    }
}

impl<P, S> Held for TenantRequest<P, S>
where
    Self: FromRequestParts<AdminState, Rejection = AdminError>,
    P: Send,
    S: Send,
{
    fn closed(self) -> impl Future<Output = Result<(), AdminError>> + Send {
        self.close()
    }
}

/// The body `B` of a request the caller was allowed to make as `R`, read after the transaction
/// that authorized it was closed. [`Unheld::split`] gives the body and what opens `R` again.
pub(crate) struct Unheld<R, B> {
    body: B,
    reopening: Reopening<R>,
}

/// What authorizes a request again and opens its transaction.
pub(crate) struct Reopening<R> {
    pub(crate) state: AdminState,
    parts: Parts,
    request: PhantomData<fn() -> R>,
}

/// The route is guarded as `R` guards it: the caller is authorized before the body is read.
impl<R: Guard, B> Guard for Unheld<R, B> {
    type Requirement = R::Requirement;
    const REQUIREMENT: R::Requirement = R::REQUIREMENT;
}

impl<R, B> FromRequest<AdminState> for Unheld<R, B>
where
    R: Held,
    B: FromRequest<AdminState, Rejection = AdminError> + Send,
{
    type Rejection = AdminError;

    async fn from_request(request: Request, state: &AdminState) -> Result<Self, AdminError> {
        let (mut parts, body) = request.into_parts();
        let kept = parts.clone();
        R::from_request_parts(&mut parts, state)
            .await?
            .closed()
            .await?;
        let body = B::from_request(Request::from_parts(parts, body), state).await?;
        Ok(Self {
            body,
            reopening: Reopening {
                state: state.clone(),
                parts: kept,
                request: PhantomData,
            },
        })
    }
}

impl<R, B> Unheld<R, B> {
    pub(crate) fn split(self) -> (B, Reopening<R>) {
        (self.body, self.reopening)
    }
}

impl<R: Held> Reopening<R> {
    /// What `E` extracts from the head of the request.
    pub(crate) async fn extract<E>(&self) -> Result<E, AdminError>
    where
        E: FromRequestParts<AdminState, Rejection = AdminError>,
    {
        E::from_request_parts(&mut self.parts.clone(), &self.state).await
    }

    /// The request with a new transaction, after authenticating and authorizing its caller
    /// again: what was allowed when the request arrived may have been withdrawn since.
    pub(crate) async fn open(self) -> Result<R, AdminError> {
        let Self {
            state, mut parts, ..
        } = self;
        R::from_request_parts(&mut parts, &state).await
    }
}
