mod payload;
mod reconnect;

use std::future;
use std::time::Duration;

use async_trait::async_trait;
use futures::stream::{self, BoxStream, StreamExt};
use kc_cache::{BusError, BusNotice, Invalidation, InvalidationBus};
use sea_query::{Func, Query, SelectStatement};
use sqlx::PgPool;
use sqlx::postgres::{PgListener, PgPoolOptions};

use crate::invalidation::payload::Notice;
use crate::invalidation::reconnect::Attempt;
use crate::schema::Function;
use crate::sql::Run;
use crate::vocabulary::{channel, session};

/// [`InvalidationBus`] over PostgreSQL `LISTEN/NOTIFY` in the store's database.
///
/// Publishing sends one notification per invalidation on [`channel::CACHE_INVALIDATION`]
/// right after the commit. A subscription holds one connection of the pool; when that
/// connection is lost it yields [`BusNotice::Lost`], reconnects with exponential backoff and,
/// as after the first connect, yields [`Invalidation::All`]. While it listens it sends a
/// heartbeat on the channel every [`Liveness::heartbeat_every`]; when nothing at all arrived for
/// [`Liveness::silence_limit`], the connection went silent without breaking (a network
/// partition, a frozen server) and it is dropped and replaced. It ends when the pool is closed.
#[derive(Debug, Clone)]
pub struct PgInvalidationBus {
    pool: PgPool,
    liveness: Liveness,
}

/// How a subscription tells a live connection from one that went silent. A silent connection
/// may have missed invalidations, so the silence limit bounds how long the cache may serve
/// what another instance changed meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Liveness {
    pub heartbeat_every: Duration,
    /// Longer than a few heartbeats, so a slow one is not taken for a dead connection.
    pub silence_limit: Duration,
}

impl Default for Liveness {
    fn default() -> Self {
        Self {
            heartbeat_every: Duration::from_secs(2),
            silence_limit: Duration::from_secs(6),
        }
    }
}

impl PgInvalidationBus {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            liveness: Liveness::default(),
        }
    }

    #[must_use]
    pub fn with_liveness(self, liveness: Liveness) -> Self {
        Self { liveness, ..self }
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

    fn subscribe(&self) -> BoxStream<'static, BusNotice> {
        let pool = self.pool.clone();
        let liveness = self.liveness;
        stream::unfold(Subscription::Disconnected(Attempt::INITIAL), move |state| {
            state.next(pool.clone(), liveness)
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
    Disconnected(Attempt),
    Listening(Box<PgListener>, Heartbeat),
}

impl Subscription {
    /// The next state and what it yields, or `None` once the pool is closed.
    async fn next(self, pool: PgPool, liveness: Liveness) -> Option<(Option<BusNotice>, Self)> {
        match self {
            Self::Disconnected(attempt) => {
                tokio::time::sleep(attempt.delay()).await;
                match listen(&pool).await {
                    Ok(listener) => Some((
                        Some(BusNotice::Invalidated(Invalidation::All)),
                        Self::Listening(listener, Heartbeat::start(pool, liveness.heartbeat_every)),
                    )),
                    Err(sqlx::Error::PoolClosed) => None,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            attempt = attempt.number(),
                            "cannot listen for cache invalidations"
                        );
                        Some((None, Self::Disconnected(attempt.next())))
                    }
                }
            }
            Self::Listening(listener, heartbeat) => {
                received(listener, heartbeat, liveness.silence_limit).await
            }
        }
    }
}

/// What arrives on `listener` within `silence_limit`. A listener that heard nothing for that
/// long is dropped mid-read, never read again.
async fn received(
    mut listener: Box<PgListener>,
    heartbeat: Heartbeat,
    silence_limit: Duration,
) -> Option<(Option<BusNotice>, Subscription)> {
    let lost = Some((
        Some(BusNotice::Lost),
        Subscription::Disconnected(Attempt::RECONNECT),
    ));
    match tokio::time::timeout(silence_limit, listener.try_recv()).await {
        Ok(Ok(Some(notification))) => {
            let invalidation = match payload::decode(notification.payload()) {
                Ok(Notice::Invalidation(invalidation)) => Some(invalidation),
                Ok(Notice::Heartbeat) => None,
                Err(error) => {
                    tracing::warn!(%error, "unreadable cache invalidation; flushing the cache");
                    Some(Invalidation::All)
                }
            };
            Some((
                invalidation.map(BusNotice::Invalidated),
                Subscription::Listening(listener, heartbeat),
            ))
        }
        Ok(Ok(None)) => {
            tracing::warn!("lost the connection listening for cache invalidations");
            lost
        }
        Ok(Err(sqlx::Error::PoolClosed)) => None,
        Ok(Err(error)) => {
            tracing::warn!(%error, "listening for cache invalidations failed");
            lost
        }
        Err(_) => {
            tracing::warn!(
                silent_secs = silence_limit.as_secs(),
                "the connection listening for cache invalidations went silent; reconnecting"
            );
            lost
        }
    }
}

/// Sends a heartbeat on the invalidation channel at every interval while it lives.
struct Heartbeat(tokio::task::AbortHandle);

impl Heartbeat {
    fn start(pool: PgPool, every: Duration) -> Self {
        let beats = async move {
            let mut ticks = tokio::time::interval(every);
            loop {
                ticks.tick().await;
                let sent = match payload::heartbeat() {
                    Ok(beat) => notify(&[beat]).run_on_pool(&pool).await.map(|_| ()),
                    Err(error) => Err(sqlx::Error::Encode(Box::new(error))),
                };
                if let Err(error) = sent {
                    tracing::debug!(%error, "cache invalidation heartbeat not sent");
                }
            }
        };
        Self(tokio::spawn(beats).abort_handle())
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A listener on a connection of its own, opened with `pool`'s options. It holds no connection
/// of `pool`, and a listener dropped mid-read takes its connection along instead of handing it
/// back to `pool`.
async fn listen(pool: &PgPool) -> Result<Box<PgListener>, sqlx::Error> {
    let options = PgPool::connect_options(pool).as_ref().clone();
    let name = [
        options
            .get_application_name()
            .unwrap_or(session::APPLICATION_NAME),
        session::LISTENER_SUFFIX,
    ]
    .concat();
    let own = PgPoolOptions::new()
        .max_connections(LISTENER_CONNECTIONS)
        .connect_with(options.application_name(&name))
        .await?;
    subscribed(Box::new(PgListener::connect_with(&own).await?)).await
}

/// The connections of a listener's own pool: the one it listens on.
const LISTENER_CONNECTIONS: u32 = 1;

/// `listener` on the invalidation channel, reporting lost connections instead of reconnecting
/// by itself.
async fn subscribed(mut listener: Box<PgListener>) -> Result<Box<PgListener>, sqlx::Error> {
    listener.eager_reconnect(false);
    listener
        .listen(channel::CACHE_INVALIDATION)
        .await
        .map(|()| listener)
}
