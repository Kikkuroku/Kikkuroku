//! The listeners' bounds on connections: how long a request's head and the chunks of its body
//! may take, how many connections are open at once, and that stopping lets requests finish.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::routing::get;
use kc_server::listener::{ConnectionLimits, serve};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// The timeouts under test.
const TIMEOUT: Duration = Duration::from_millis(300);
/// Longer than any timeout under test; a connection still open after it stays open.
const PATIENCE: Duration = Duration::from_secs(3);
/// A timeout that does not end during a test.
const NEVER: Duration = Duration::from_secs(600);
const MANY: usize = 100;
const SLOW: &str = "slow";
const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n";
const SLOW_REQUEST: &[u8] = b"GET /slow HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n";
const HALF_A_HEAD: &[u8] = b"GET / HT";
const HALF_A_BODY: &[u8] =
    b"POST / HTTP/1.1\r\nhost: test\r\ncontent-length: 10\r\nconnection: close\r\n\r\nabc";
const OK: &str = "HTTP/1.1 200";
const CLIENT_ERROR: &str = "HTTP/1.1 4";

struct Server {
    address: SocketAddr,
    shutdown: CancellationToken,
    served: JoinHandle<()>,
}

async fn server(limits: ConnectionLimits) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let router = Router::new()
        .route(
            "/",
            get(|| async { "ok" }).post(|body: Bytes| async move { body.len().to_string() }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(TIMEOUT).await;
                SLOW
            }),
        );
    let shutdown = CancellationToken::new();
    let served = tokio::spawn(serve(listener, router, limits, shutdown.clone()));
    Server {
        address,
        shutdown,
        served,
    }
}

fn limits(timeout: Duration, max_connections: usize) -> ConnectionLimits {
    ConnectionLimits {
        header_timeout: timeout,
        body_timeout: timeout,
        max_connections,
    }
}

/// A connection to `server` that has sent `bytes`.
async fn sent(server: &Server, bytes: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(server.address).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    stream
}

/// What the server sends before it closes the connection, or `None` when the connection is
/// still open after `patience`.
async fn until_closed(stream: &mut TcpStream, patience: Duration) -> Option<String> {
    let mut answer = Vec::new();
    let _ended = tokio::time::timeout(patience, stream.read_to_end(&mut answer))
        .await
        .ok()?;
    Some(String::from_utf8_lossy(&answer).into_owned())
}

#[tokio::test]
async fn a_connection_stalling_in_its_request_head_is_closed() {
    let server = server(limits(TIMEOUT, MANY)).await;
    let mut stalled = sent(&server, HALF_A_HEAD).await;
    let answer = until_closed(&mut stalled, PATIENCE).await;
    assert!(
        answer.is_some_and(|answer| !answer.starts_with(OK)),
        "still open after the header timeout"
    );
    let mut idle = sent(&server, &[]).await;
    assert!(
        until_closed(&mut idle, PATIENCE).await.is_some(),
        "a connection that sends nothing"
    );
}

#[tokio::test]
async fn a_request_whose_body_stalls_is_answered_as_failed() {
    let server = server(limits(TIMEOUT, MANY)).await;
    let mut stalled = sent(&server, HALF_A_BODY).await;
    let answer = until_closed(&mut stalled, PATIENCE).await;
    assert!(
        answer
            .as_deref()
            .is_some_and(|answer| answer.starts_with(CLIENT_ERROR)),
        "{answer:?}"
    );
}

#[tokio::test]
async fn connections_beyond_the_cap_wait_for_one_to_close() {
    let server = server(limits(NEVER, 1)).await;
    let holding = sent(&server, HALF_A_HEAD).await;
    let mut waiting = sent(&server, REQUEST).await;
    assert_eq!(
        until_closed(&mut waiting, TIMEOUT).await,
        None,
        "served although the only connection allowed is open"
    );
    drop(holding);
    let answer = until_closed(&mut waiting, PATIENCE).await;
    assert!(
        answer
            .as_deref()
            .is_some_and(|answer| answer.starts_with(OK)),
        "{answer:?}"
    );
}

#[tokio::test]
async fn requests_in_flight_finish_when_the_listener_stops() {
    let server = server(limits(NEVER, MANY)).await;
    let mut slow = sent(&server, SLOW_REQUEST).await;
    let idle = sent(&server, &[]).await;
    tokio::time::sleep(TIMEOUT / 3).await;
    server.shutdown.cancel();
    let answer = until_closed(&mut slow, PATIENCE).await;
    assert!(
        answer
            .as_deref()
            .is_some_and(|answer| answer.starts_with(OK) && answer.ends_with(SLOW)),
        "{answer:?}"
    );
    tokio::time::timeout(PATIENCE, server.served)
        .await
        .expect("the listener stops although a connection idles")
        .unwrap();
    drop(idle);
}
