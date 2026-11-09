//! Outbound HTTP of the port adapters.

use std::time::Duration;

use futures::TryStreamExt;
use kc_net::Destinations;
use reqwest::redirect::Policy;

pub(crate) const HTTPS: &str = "https";
const USER_AGENT: &str = concat!(env!("CARGO_PKG_NAME"), "/", env!("CARGO_PKG_VERSION"));

/// `request` with the trace context of the current span, when spans are exported.
pub(crate) fn traced(request: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    #[cfg(feature = "otel")]
    let request = request.headers(crate::telemetry::otel::trace_headers());
    request
}

/// Why the body of an answer was not read.
#[derive(Debug)]
pub(crate) enum BodyError {
    Transport(reqwest::Error),
    /// The body is longer than allowed.
    TooLarge,
}

/// The body of `response`, refused once it grows past `limit` bytes. Each chunk is appended
/// once, whatever the number of chunks the server sends.
pub(crate) async fn limited_body(
    response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, BodyError> {
    response
        .bytes_stream()
        .map_err(BodyError::Transport)
        .try_fold(Vec::new(), |mut body, chunk| async move {
            if body.len().saturating_add(chunk.len()) > limit {
                return Err(BodyError::TooLarge);
            }
            body.extend_from_slice(&chunk);
            Ok(body)
        })
        .await
}

/// A client that never follows redirects and gives up on a request after `timeout`.
pub(crate) fn client(timeout: Duration) -> reqwest::Result<reqwest::Client> {
    builder(timeout).build()
}

/// A [`client`] for requests on realms' behalf, connecting only to the addresses
/// `destinations` allow.
pub(crate) fn confined(
    timeout: Duration,
    destinations: &Destinations,
) -> reqwest::Result<reqwest::Client> {
    destinations.confine(builder(timeout)).build()
}

/// A [`client`] that trusts `roots` for servers' certificates besides the system's.
#[cfg(feature = "postgres")]
pub(crate) fn client_trusting(
    timeout: Duration,
    roots: Vec<reqwest::Certificate>,
) -> reqwest::Result<reqwest::Client> {
    builder(timeout).tls_certs_merge(roots).build()
}

/// The builder of [`client`], for clients that follow some redirects.
pub(crate) fn builder(timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(timeout)
        .user_agent(USER_AGENT)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use axum::Router;
    use axum::body::Body;
    use axum::routing::get;
    use futures::stream;
    use tokio::net::TcpListener;

    use super::*;

    /// One byte each, as a server trickling its answer sends them.
    const CHUNKS: usize = 1000;
    const TIMEOUT: Duration = Duration::from_secs(5);

    async fn trickling() -> String {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new().route(
            "/",
            get(|| async {
                Body::from_stream(stream::iter(
                    (0..CHUNKS).map(|_| Ok::<_, std::io::Error>(vec![b'x'])),
                ))
            }),
        );
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{address}/")
    }

    #[tokio::test]
    async fn bodies_are_read_chunk_by_chunk_up_to_their_limit() {
        let url = trickling().await;
        let answer = || async { client(TIMEOUT).unwrap().get(&url).send().await.unwrap() };
        assert_eq!(
            limited_body(answer().await, CHUNKS).await.unwrap().len(),
            CHUNKS
        );
        assert!(matches!(
            limited_body(answer().await, CHUNKS - 1).await,
            Err(BodyError::TooLarge)
        ));
    }
}
