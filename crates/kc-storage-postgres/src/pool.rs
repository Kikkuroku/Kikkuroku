//! The pool of connections to the database and the limits each session runs under.

use std::io;
use std::str::FromStr;
use std::time::Duration;

use kc_storage::{StorageError, StorageResult};
use sea_query::{Func, Query};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool, Row};

use crate::error::backend;
use crate::schema::Function;
use crate::sql::Run;
use crate::vocabulary::session;

/// How the store connects: the pool's size and timeouts, and the server-side limits of every
/// session, which end what would otherwise hold connections and locks without end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSettings {
    pub max_connections: u32,
    /// Connections kept open while idle.
    pub min_connections: u32,
    /// How long a unit of work waits for a connection before it fails as unavailable.
    pub acquire_timeout: Duration,
    /// How long an idle connection stays open.
    pub idle_timeout: Duration,
    /// How long a connection lives at most, so connections follow a failover.
    pub max_lifetime: Duration,
    /// How long a statement may run before the server cancels it (`statement_timeout`).
    pub statement_timeout: Duration,
    /// How long a statement waits for a lock before it fails as a conflict (`lock_timeout`).
    pub lock_timeout: Duration,
    /// How long a transaction may wait between statements before the server ends its session
    /// (`idle_in_transaction_session_timeout`), releasing its locks.
    pub idle_in_transaction_timeout: Duration,
    /// Names the sessions in `pg_stat_activity`.
    pub application_name: String,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            max_connections: 40,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(600),
            max_lifetime: Duration::from_secs(1800),
            statement_timeout: Duration::from_secs(60),
            lock_timeout: Duration::from_secs(10),
            idle_in_transaction_timeout: Duration::from_secs(60),
            application_name: session::APPLICATION_NAME.to_owned(),
        }
    }
}

impl PoolSettings {
    /// The server settings of every session: the limits, and TCP keepalives through which the
    /// server notices a client that vanished and ends its session.
    fn session_options(&self) -> [(&'static str, String); 6] {
        let millis = |duration: Duration| {
            [
                duration.as_millis().to_string(),
                session::MILLISECONDS.to_owned(),
            ]
            .concat()
        };
        [
            (session::STATEMENT_TIMEOUT, millis(self.statement_timeout)),
            (session::LOCK_TIMEOUT, millis(self.lock_timeout)),
            (
                session::IDLE_IN_TRANSACTION_TIMEOUT,
                millis(self.idle_in_transaction_timeout),
            ),
            (
                session::TCP_KEEPALIVES_IDLE,
                session::KEEPALIVE_IDLE_SECS.to_string(),
            ),
            (
                session::TCP_KEEPALIVES_INTERVAL,
                session::KEEPALIVE_INTERVAL_SECS.to_string(),
            ),
            (
                session::TCP_KEEPALIVES_COUNT,
                session::KEEPALIVE_COUNT.to_string(),
            ),
        ]
    }
}

/// A pool of connections to `url` with `settings`, connected once; a database that cannot be
/// reached now is `Unavailable`. Connections that lead to a standby are closed as they open,
/// and the pool connects again until `url` leads to the primary.
pub(crate) async fn connect(url: &str, settings: &PoolSettings) -> StorageResult<PgPool> {
    let options = PgConnectOptions::from_str(url)
        .map_err(StorageError::backend)?
        .application_name(&settings.application_name)
        .options(settings.session_options());
    PgPoolOptions::new()
        .max_connections(settings.max_connections)
        .min_connections(settings.min_connections)
        .acquire_timeout(settings.acquire_timeout)
        .idle_timeout(settings.idle_timeout)
        .max_lifetime(settings.max_lifetime)
        .test_before_acquire(true)
        .after_connect(|conn, _| Box::pin(refusing_standby(conn)))
        .connect_with(options)
        .await
        .map_err(backend)
}

async fn refusing_standby(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    let recovering: bool = Query::select()
        .expr(Func::cust(Function::PgIsInRecovery))
        .fetch_one(conn)
        .await?
        .try_get(0)?;
    if recovering {
        Err(sqlx::Error::Io(io::Error::other(STANDBY)))
    } else {
        Ok(())
    }
}

const STANDBY: &str = "the server is a standby, which takes no writes";
