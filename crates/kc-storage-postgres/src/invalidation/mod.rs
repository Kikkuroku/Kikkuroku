mod payload;
mod reconnect;

use std::future;

use async_trait::async_trait;
use futures::stream::{self, BoxStream, StreamExt};
use kc_cache::{BusError, Invalidation, InvalidationBus};
use sea_query::{Func, Query, SelectStatement};
use sqlx::PgPool;
use sqlx::postgres::PgListener;

use crate::schema::Function;
use crate::sql::Run;
use crate::vocabulary::channel;

/// [`InvalidationBus`] over PostgreSQL `LISTEN/NOTIFY` in the store's database.
///
/// Publishing sends one notification per invalidation on [`channel::CACHE_INVALIDATION`]
/// right after the commit. A subscription holds one connection of the pool; when that
/// connection is lost it reconnects with exponential backoff and, as after the first
/// connect, yields [`Invalidation::All`]. It ends when the pool is closed.
#[derive(Debug, Clone)]
pub struct PgInvalidationBus {
    pool: PgPool,
}

impl PgInvalidationBus {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl InvalidationBus for PgInvalidationBus {
    async fn publish(&self, invalidations: &[Invalidation]) -> Result<(), BusError> {
        let payloads = invalidations
            .iter()
            .map(|&invalidation| payload::encode(invalidation))
            .collect::<Result<Vec<_>, _>>()
            .map_err(BusError::rejected)?;
        match payloads.as_slice() {
            [] => Ok(()),
            payloads => notify(payloads)
                .run_on_pool(&self.pool)
                .await
                .map(|_| ())
                .map_err(bus_error),
        }
    }

    fn subscribe(&self) -> BoxStream<'static, Invalidation> {
        let pool = self.pool.clone();
        stream::unfold(Subscription::Disconnected { attempt: 0 }, move |state| {
            state.next(pool.clone())
        })
        .filter_map(future::ready)
        .boxed()
    }
}

/// `SELECT pg_notify(channel, payload), …`
fn notify(payloads: &[String]) -> SelectStatement {
    Query::select()
        .exprs(payloads.iter().map(|payload| {
            Func::cust(Function::PgNotify)
                .arg(channel::CACHE_INVALIDATION)
                .arg(payload.as_str())
        }))
        .to_owned()
}

fn bus_error(error: sqlx::Error) -> BusError {
    match error {
        sqlx::Error::Database(_) => BusError::rejected(error),
        error => BusError::unavailable(error),
    }
}

enum Subscription {
    /// The next connection attempt waits [`reconnect::delay`] of `attempt`.
    Disconnected {
        attempt: u32,
    },
    Listening(Box<PgListener>),
}

impl Subscription {
    /// The next state and what it yields, or `None` once the pool is closed.
    async fn next(self, pool: PgPool) -> Option<(Option<Invalidation>, Self)> {
        match self {
            Self::Disconnected { attempt } => {
                tokio::time::sleep(reconnect::delay(attempt)).await;
                match listen(&pool).await {
                    Ok(listener) => Some((Some(Invalidation::All), Self::Listening(listener))),
                    Err(sqlx::Error::PoolClosed) => None,
                    Err(error) => {
                        tracing::warn!(%error, attempt, "cannot listen for cache invalidations");
                        Some((
                            None,
                            Self::Disconnected {
                                attempt: attempt.saturating_add(1),
                            },
                        ))
                    }
                }
            }
            Self::Listening(listener) => received(listener).await,
        }
    }
}

async fn received(mut listener: Box<PgListener>) -> Option<(Option<Invalidation>, Subscription)> {
    let lost = Subscription::Disconnected {
        attempt: reconnect::FIRST_RETRY,
    };
    match listener.try_recv().await {
        Ok(Some(notification)) => {
            let invalidation = payload::decode(notification.payload()).unwrap_or_else(|error| {
                tracing::warn!(%error, "unreadable cache invalidation; flushing the cache");
                Invalidation::All
            });
            Some((Some(invalidation), Subscription::Listening(listener)))
        }
        Ok(None) => {
            tracing::warn!("lost the connection listening for cache invalidations");
            Some((None, lost))
        }
        Err(sqlx::Error::PoolClosed) => None,
        Err(error) => {
            tracing::warn!(%error, "listening for cache invalidations failed");
            Some((None, lost))
        }
    }
}

async fn listen(pool: &PgPool) -> Result<Box<PgListener>, sqlx::Error> {
    subscribed(Box::new(PgListener::connect_with(pool).await?)).await
}

/// `listener` on the invalidation channel, reporting lost connections instead of reconnecting
/// by itself.
async fn subscribed(mut listener: Box<PgListener>) -> Result<Box<PgListener>, sqlx::Error> {
    listener.eager_reconnect(false);
    listener
        .listen(channel::CACHE_INVALIDATION)
        .await
        .map(|()| listener)
}
