//! Serving a router on a listener with bounded connections: how many are open at once, how
//! long one may take to send a request's head and how long a body may pause between chunks.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::{Extension, Router};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tower::ServiceBuilder;
use tower_http::timeout::RequestBodyTimeoutLayer;

use crate::config::ConnectionConfig;

/// How long accepting pauses after it failed, for instance without file descriptors left.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

/// The bounds on a listener's connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// How long a connection may take to send a request's head; also how long it may idle
    /// before its first and between two requests.
    pub header_timeout: Duration,
    /// How long a request's body may pause between two chunks.
    pub body_timeout: Duration,
    /// Connections open at once; further ones wait to be accepted.
    pub max_connections: usize,
}

impl From<&ConnectionConfig> for ConnectionLimits {
    fn from(config: &ConnectionConfig) -> Self {
        Self {
            header_timeout: Duration::from_secs(config.header_timeout_secs.get()),
            body_timeout: Duration::from_secs(config.body_timeout_secs.get()),
            max_connections: config.max.get(),
        }
    }
}

/// Serves `router` on `listener` within `limits` until `shutdown` is cancelled, then stops
/// accepting, closes idle connections and returns once the requests in flight are answered.
/// Handlers find the peer's address as [`ConnectInfo`].
pub async fn serve(
    listener: TcpListener,
    router: Router,
    limits: ConnectionLimits,
    shutdown: CancellationToken,
) {
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout);
    let open = GracefulShutdown::new();
    while let Some((stream, peer, permit)) = accepted(&listener, &permits, &shutdown).await {
        let service = ServiceBuilder::new()
            .layer(Extension(ConnectInfo(peer)))
            .layer(RequestBodyTimeoutLayer::new(limits.body_timeout))
            .service(router.clone());
        let connection = open
            .watch(http.serve_connection(TokioIo::new(stream), TowerToHyperService::new(service)));
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "connection ended with an error");
            }
            drop(permit);
        });
    }
    open.shutdown().await;
}

/// The next connection, once one more may be open; `None` when `shutdown` is cancelled first.
async fn accepted(
    listener: &TcpListener,
    permits: &Arc<Semaphore>,
    shutdown: &CancellationToken,
) -> Option<(TcpStream, SocketAddr, OwnedSemaphorePermit)> {
    let permit = tokio::select! {
        permit = Arc::clone(permits).acquire_owned() => permit.ok()?,
        () = shutdown.cancelled() => return None,
    };
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            () = shutdown.cancelled() => return None,
        };
        match accepted {
            Ok((stream, peer)) => return Some((stream, peer, permit)),
            Err(error) => {
                tracing::warn!(%error, "accepting a connection failed");
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_come_from_the_configuration_in_seconds() {
        let limits = ConnectionLimits::from(&ConnectionConfig::default());
        assert_eq!(limits.header_timeout, Duration::from_secs(30));
        assert_eq!(limits.body_timeout, Duration::from_secs(30));
        assert_eq!(limits.max_connections, 10_000);
    }
}
